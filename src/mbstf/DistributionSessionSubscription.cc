/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: Distribution Session Subscription class
 ******************************************************************************
 * Copyright: (C)2024-2025 British Broadcasting Corporation
 * Author(s): David Waring <david.waring2@bbc.co.uk>
 * License: 5G-MAG Public License v1
 *
 * Licensed under the License terms and conditions for use, reproduction, and
 * distribution of 5G-MAG software (the “License”).  You may not use this file
 * except in compliance with the License.  You may obtain a copy of the License at
 * https://www.5g-mag.com/reference-tools.  Unless required by applicable law or
 * agreed to in writing, software distributed under the License is distributed on
 * an “AS IS” BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express
 * or implied.
 *
 * See the License for the specific language governing permissions and limitations
 * under the License.
 */

#include <cctype>
#include <chrono>
#include <limits>
#include <utility>
#include <list>
#include <map>
#include <memory>
#include <optional>
#include <sstream>
#include <string>

#include <uuid/uuid.h>

#include "ogs-sbi.h" // include before "common.hh" to ensure correct logging domain

#include "common.hh"
#include "App.hh"
#include "DistributionSession.hh"
#include "DistributionSessionNotificationEvent.hh"
#include "JsonPatch.hh"
#include "LocalEvents.hh"
#include "Open5GSNetworkFunction.hh"
#include "Open5GSTimer.hh"
#include "TimerFunc.hh"
#include "openapi/model/DistSessionSubscription.h"
#include "openapi/model/DistSessionEventReport.h"
#include "openapi/model/DistSessionEventReportList.h"
#include "openapi/model/StatusNotifyReqData.h"
#include "utilities.hh"

#include "DistributionSessionSubscription.hh"

using reftools::mbstf::DistSessionEventReport;
using reftools::mbstf::DistSessionEventReportList;
using reftools::mbstf::DistSessionEventType;
using reftools::mbstf::DistSessionSubscription;
using reftools::mbstf::StatusNotifyReqData;
using fiveg_mag_reftools::CJson;
using fiveg_mag_reftools::ModelException;

MBSTF_NAMESPACE_START

namespace {

/* Fires once a DistributionSessionSubscription's expiryTime passes. Carries only plain string ids,
 * not a pointer or reference to the DistributionSession or the subscription, so it depends on
 * neither object's lifetime.
 *
 * trigger() does not call DistributionSession::removeSubscription() directly: this callback runs
 * from the timer owned by the very DistributionSessionSubscription that would be erased, so
 * removing it here would destroy this TimerFunc, and the Open5GSTimer executing it, while trigger()
 * is still on the stack. It pushes a LocalEvents::SUBSCRIPTION_EXPIRED event instead and lets
 * DistributionSession::processEvent() perform the removal off this call stack, the same deferred
 * dispatch LocalEvents::SEND_NOTIFICATION and RELEASE_SUBSCRIPTION_SVC already use. */
/* Pushes LocalEvents::NOTIFICATION_RETRY when the wait after a 5xx has elapsed, so the events that
 * notification carried are offered again.
 *
 * Holds the two identifiers by value for the same reason SubscriptionExpiryTimerFunc below does:
 * neither object's lifetime is depended on. It pushes an event rather than calling
 * sendNotifications() directly, so the send happens off this timer's call stack and the timer is not
 * executing while the subscription that owns it is used. */
class NotificationRetryTimerFunc : public TimerFunc {
public:
    NotificationRetryTimerFunc(const std::string &dist_session_id, const std::string &subscription_id)
        :TimerFunc(), distSessionId(dist_session_id), subscriptionId(subscription_id) {};
    NotificationRetryTimerFunc(NotificationRetryTimerFunc &&) = delete;
    NotificationRetryTimerFunc(const NotificationRetryTimerFunc &) = delete;
    NotificationRetryTimerFunc &operator=(NotificationRetryTimerFunc &&) = delete;
    NotificationRetryTimerFunc &operator=(const NotificationRetryTimerFunc &) = delete;
    virtual ~NotificationRetryTimerFunc() {};

    virtual void trigger()
    {
        ogs_debug("Subscription %s notification retry timer fired", subscriptionId.c_str());
        std::shared_ptr<Open5GSEvent> event(new Open5GSEvent(new ogs_event_t));
        event->ogsEvent()->id = LocalEvents::NOTIFICATION_RETRY;
        event->setSbiData(new std::pair<std::string, std::string>(distSessionId, subscriptionId));
        try {
            App::self().ogsApp()->pushEvent(event);
        } catch (std::exception &ex) {
            ogs_error("Failed to push NOTIFICATION_RETRY event for subscription %s: %s",
                      subscriptionId.c_str(), ex.what());
        }
    }

    std::string distSessionId;
    std::string subscriptionId;
};

class SubscriptionExpiryTimerFunc : public TimerFunc {
public:
    SubscriptionExpiryTimerFunc(const std::string &dist_session_id, const std::string &subscription_id)
        :TimerFunc(), distSessionId(dist_session_id), subscriptionId(subscription_id) {};
    SubscriptionExpiryTimerFunc(SubscriptionExpiryTimerFunc &&) = delete;
    SubscriptionExpiryTimerFunc(const SubscriptionExpiryTimerFunc &) = delete;
    SubscriptionExpiryTimerFunc &operator=(SubscriptionExpiryTimerFunc &&) = delete;
    SubscriptionExpiryTimerFunc &operator=(const SubscriptionExpiryTimerFunc &) = delete;
    virtual ~SubscriptionExpiryTimerFunc() {};

    virtual void trigger()
    {
        ogs_debug("Subscription %s expiry timer fired", subscriptionId.c_str());
        std::shared_ptr<Open5GSEvent> event(new Open5GSEvent(new ogs_event_t));
        event->ogsEvent()->id = LocalEvents::SUBSCRIPTION_EXPIRED;
        event->setSbiData(new std::pair<std::string, std::string>(distSessionId, subscriptionId));
        try {
            App::self().ogsApp()->pushEvent(event);
        } catch (std::exception &ex) {
            ogs_error("Failed to push SUBSCRIPTION_EXPIRED event for subscription %s: %s",
                      subscriptionId.c_str(), ex.what());
        }
    }

    std::string distSessionId;
    std::string subscriptionId;
};

}

static int __notify_client_cb(int status, ogs_sbi_response_t *response, void *data);
static std::optional<std::chrono::system_clock::time_point> parse_expiry_time(const std::optional<std::string> &expiry_time);

namespace {
    struct RequestData {
        ~RequestData() {};
        const DistributionSessionSubscription *subscription;
        std::shared_ptr<Open5GSSBIRequest> request;
        /* True when this request is itself the result of following a redirect. One hop is followed and
           no more: the clause asks that the request be reissued to the new URI, and licenses nothing
           about chasing a chain of them, so a second redirect is logged and dropped rather than
           bounded by a hop count this project would have to invent (RULES.md rule 12). */
        bool redirected = false;
        /* What lastReportedEventTimes held before makeReportList() advanced it, so a 5xx can put the
           events back rather than let a rejected notification take them with it. */
        DistributionSessionEvents reportedBefore;
    };
    /* The notifications sent for a session being deleted, with the client each travels on. The subscription, and its
       client, go with the session, so a client is kept here until the answer arrives and is released with it. Only the
       event thread creates, looks up and removes entries. Held by pointer, and emptied by
       DistributionSessionSubscription::releaseFinalNotifications() before the leak check at shutdown: an object with
       static storage would be destroyed after the allocator it uses has been torn down. */
    typedef std::map<const RequestData*, std::unique_ptr<Open5GSSBIClient>> FinalNotifications;
    FinalNotifications *s_finalNotifications = nullptr;
}

/* Constructors and Destructor */
DistributionSessionSubscription::DistributionSessionSubscription(const std::weak_ptr<DistributionSession> &dist_session,
                                                                 CJson &json, bool as_request)
    :m_distributionSession(dist_session)
    ,m_subscriptionId()
    ,m_eventTypes(0)
    ,m_distSessionSubscription(json, as_request)
    ,m_expiryTime()
    ,m_cache(new DistributionSessionSubscription::CacheType{})
{
    _setSubscriptionId();
    _setEventFlags();
    try {
        _setExpiryTime();
    } catch (...) {
        /* the destructor does not run for an object that is not constructed */
        delete m_cache;
        m_cache = nullptr;
        throw;
    }
    _scheduleExpiryTimer();
}

DistributionSessionSubscription::DistributionSessionSubscription(const std::weak_ptr<DistributionSession> &dist_session,
                                                                 const std::shared_ptr<DistSessionSubscription> &dist_session_subsc)
    :m_distributionSession(dist_session)
    ,m_subscriptionId()
    ,m_eventTypes(0)
    ,m_distSessionSubscription(*dist_session_subsc)
    ,m_expiryTime()
    ,m_cache(new DistributionSessionSubscription::CacheType{})
{
    _setSubscriptionId();
    _setEventFlags();
    try {
        _setExpiryTime();
    } catch (...) {
        /* the destructor does not run for an object that is not constructed */
        delete m_cache;
        m_cache = nullptr;
        throw;
    }
    _scheduleExpiryTimer();
}

DistributionSessionSubscription::DistributionSessionSubscription(DistributionSessionSubscription &&other)
    :m_distributionSession(std::move(other.m_distributionSession))
    ,m_subscriptionId(std::move(other.m_subscriptionId))
    ,m_eventTypes(std::move(other.m_eventTypes))
    ,m_distSessionSubscription(std::move(other.m_distSessionSubscription))
    ,m_expiryTime(std::move(other.m_expiryTime))
    ,m_expiryTimer(std::move(other.m_expiryTimer))
    ,m_expiryTimerFunc(std::move(other.m_expiryTimerFunc))
    ,m_cache(other.m_cache)
{
    other.m_cache = nullptr;
}

DistributionSessionSubscription::DistributionSessionSubscription(const DistributionSessionSubscription &other)
    :m_distributionSession(other.m_distributionSession)
    ,m_subscriptionId(other.m_subscriptionId)
    ,m_eventTypes(other.m_eventTypes)
    ,m_distSessionSubscription(other.m_distSessionSubscription)
    ,m_expiryTime(other.m_expiryTime)
    ,m_cache(new DistributionSessionSubscription::CacheType(*other.m_cache))
{
    /* A timer's callback is keyed to one subscription object, so the copy gets its own rather
       than sharing other's. */
    _scheduleExpiryTimer();
}

DistributionSessionSubscription::~DistributionSessionSubscription()
{
    _cancelExpiryTimer();
    if (m_cache) {
        delete m_cache;
        m_cache = nullptr;
    }
}

/* operators */
DistributionSessionSubscription &DistributionSessionSubscription::operator=(DistributionSessionSubscription &&other)
{
    _cancelExpiryTimer();
    m_distributionSession = std::move(other.m_distributionSession);
    m_subscriptionId = std::move(other.m_subscriptionId);
    m_eventTypes = std::move(other.m_eventTypes);
    m_distSessionSubscription = std::move(other.m_distSessionSubscription);
    m_expiryTime = std::move(other.m_expiryTime);
    m_expiryTimer = std::move(other.m_expiryTimer);
    m_expiryTimerFunc = std::move(other.m_expiryTimerFunc);
    if (m_cache) delete m_cache;
    m_cache = other.m_cache;
    other.m_cache = nullptr;
    return *this;
}

DistributionSessionSubscription &DistributionSessionSubscription::operator=(const DistributionSessionSubscription &other)
{
    _cancelExpiryTimer();
    m_distributionSession = other.m_distributionSession;
    m_subscriptionId = other.m_subscriptionId;
    m_eventTypes = other.m_eventTypes;
    m_distSessionSubscription = other.m_distSessionSubscription;
    m_expiryTime = other.m_expiryTime;
    *m_cache = *other.m_cache;
    /* see the copy constructor: an independent timer, not a shared one */
    _scheduleExpiryTimer();
    return *this;
}

bool DistributionSessionSubscription::operator==(const DistributionSessionSubscription &other) const
{
    //if (m_distributionSession != other.m_distributionSession) return false;
    if (m_subscriptionId != other.m_subscriptionId) return false;
    if (m_eventTypes != other.m_eventTypes) return false;
    if (m_distSessionSubscription != other.m_distSessionSubscription) return false;
    return true;
}

const std::string &DistributionSessionSubscription::notifyUri() const
{
    /* a reference, not a copy: the string that is returned is the one of the model, which outlives the call */
    const auto &notify_uri = m_distSessionSubscription.getNotifyUri();
    if (!notify_uri) {
        static const std::string empty{};
        return empty;
    }
    return notify_uri.value();
}

const std::optional<std::string> &DistributionSessionSubscription::correlationId() const
{
    return m_distSessionSubscription.getNotifyCorrelationId();
}

const std::optional<std::string> &DistributionSessionSubscription::nfcInstanceId() const
{
    return m_distSessionSubscription.getNfcInstanceId();
}

DistributionSessionSubscription &DistributionSessionSubscription::update(CJson &json, bool as_request)
{
    // The patch document is applied, with all its operations or none, to the representation of the subscription, and the subscription that it
    // gives replaces this one once it has been read: a patch that fails at one of its operations leaves the subscription as it was.
    // Basis: 3GPP TS 29.581 V19.3.0, clause 6.1.3.5.3.2.
    CJson document = m_distSessionSubscription.toJSON(true);
    const auto &subscription_uri = m_distSessionSubscription.getDistSessionSubscUri();
    if (subscription_uri) document.set("distSessionSubscUri", CJson::wrap(subscription_uri.value()));
    CJson patched_json = JsonPatch::apply(document, json);
    DistSessionSubscription patched(patched_json, true);
    /* the Read-Only subscription URI is not part of a request, so it is taken from the document */
    {
        CJson patched_uri = patched_json.getObjectItemCaseSensitive("distSessionSubscUri");
        /* A patch that gives the read-only subscription URI another value, or takes it away, is refused, as it modifies an IE that may not be modified: the clause names
           the notification URI and the expiration time as what a patch changes. Basis: 3GPP TS 29.581 V19.3.0, clause 5.2.2.6.3. */
        const std::string held_uri(subscription_uri ? subscription_uri.value() : std::string());
        const std::string patched_uri_value(patched_uri.isString() ? std::string(patched_uri.stringValue()) : std::string());
        if (patched_uri_value != held_uri) {
            throw ModelException("Cannot change distSessionSubscUri: it is read-only", "DistSessionSubscription", "distSessionSubscUri",
                                 fiveg_mag_reftools::ProblemCause::MODIFICATION_NOT_ALLOWED);
        }
        if (patched_uri.isString()) patched.setDistSessionSubscUri(std::string(patched_uri.stringValue()));
    }
    const auto expiry_time = parse_expiry_time(patched.getExpiryTime());
    m_distSessionSubscription = std::move(patched);
    m_expiryTime = expiry_time;
    _setEventFlags();
    _scheduleExpiryTimer();
    return *this;
}

/* OpenAPI type constructors */
std::shared_ptr<DistSessionEventReportList> DistributionSessionSubscription::makeReportList() const
{
    std::shared_ptr<DistSessionEventReportList> result(new DistSessionEventReportList);
    std::shared_ptr<DistributionSession> dist_session(m_distributionSession.lock());

    if (m_cache && dist_session) {
        /* get list of registered events from the DistributionSession */
        const auto &dist_sess_event_timestamps = dist_session->eventTimestamps();
        int bitmasks = m_eventTypes & dist_sess_event_timestamps.updatedSince(m_cache->lastReportedEventTimes);
        /* compare list to cached times for last reported event and add any that are newer to the result list */
#define ADD_LIST_EVENT(EVT,FIELD) \
    do { \
        if (bitmasks & DistributionSessionEvents::EVT) { \
            DistSessionEventReport::EventTypeType evt_type(new DistSessionEventReport::EventTypeType::element_type); \
            *evt_type = DistSessionEventType::VAL_ ## EVT; \
            std::shared_ptr<DistSessionEventReport> report(new DistSessionEventReport); \
            report->setEventType(std::move(evt_type)); \
            report->setTimeStamp(time_point_to_iso8601_utc_str(dist_sess_event_timestamps.FIELD.value())); \
            result->addEventReportList(report); \
            m_cache->lastReportedEventTimes.FIELD = dist_sess_event_timestamps.FIELD; \
        } \
    } while (0)

        ADD_LIST_EVENT(DATA_INGEST_FAILURE, dataIngestFailure);
        ADD_LIST_EVENT(SESSION_DEACTIVATED, sessionDeactivated);
        ADD_LIST_EVENT(SESSION_ACTIVATED, sessionActivated);
        ADD_LIST_EVENT(SERVICE_MANAGEMENT_FAILURE, serviceManagementFailure);
        ADD_LIST_EVENT(DATA_INGEST_SESSION_ESTABLISHED, dataIngestSessionEstablished);
        ADD_LIST_EVENT(DATA_INGEST_SESSION_TERMINATED, dataIngestSessionTerminated);

#undef ADD_LIST_EVENT

        /* add correlation Id if we have it */
        result->setNotifyCorrelationId(m_distSessionSubscription.getNotifyCorrelationId());
    }

    return result;
}

void DistributionSessionSubscription::startRetryTimer(int delay_seconds)
{
    std::shared_ptr<DistributionSession> dist_session(m_distributionSession.lock());
    if (!dist_session) return;  /* nothing to notify for */

    /* Replaced rather than reused, because a TimerFunc is keyed to one subscription and one pending
       retry; the previous one has fired by the time a further 5xx can arrive. */
    m_retryTimerFunc.reset(new NotificationRetryTimerFunc(dist_session->distributionSessionId(), m_subscriptionId));
    m_retryTimer = App::self().ogsApp()->addTimer(*m_retryTimerFunc);
    if (m_retryTimer) {
        m_retryTimer->start(static_cast<int>(delay_seconds) * 1000);
    } else {
        ogs_error("Could not schedule a notification retry for subscription %s; its events will be "
                  "offered on the next notification instead", m_subscriptionId.c_str());
    }
}

void DistributionSessionSubscription::pushNotificationsEvent(const std::string &dist_session_id) const
{
    std::shared_ptr<Open5GSEvent> event(new DistributionSessionNotificationEvent(dist_session_id, m_subscriptionId));
    App::self().ogsApp()->pushEvent(event);
}

void DistributionSessionSubscription::sendFinalNotifications() const
{
    if (!m_cache) return;
    const auto &notify_uri = m_distSessionSubscription.getNotifyUri();
    if (!notify_uri) return;
    auto report_list = makeReportList();
    if (report_list->getEventReportList().empty()) return;
    std::shared_ptr<StatusNotifyReqData> status_notify_req_data(new StatusNotifyReqData);
    status_notify_req_data->setReportList(report_list);
    std::string body(status_notify_req_data->toJSON(true).serialise());
    ogs_debug("DistributionSessionSubscription[%p]: sending: %s", this, body.c_str());
    std::shared_ptr<Open5GSSBIRequest> request(newStatusNotifyRequest(notify_uri.value(), body));
    if (!s_finalNotifications) s_finalNotifications = new FinalNotifications;
    std::unique_ptr<Open5GSSBIClient> client(new Open5GSSBIClient(notify_uri.value()));
    /* No subscription: nothing is left to account the answer to, and a refusal or redirect is not followed. */
    RequestData *data = new RequestData{nullptr, request, false, DistributionSessionEvents()};
    Open5GSSBIClient &client_ref = *client;
    (*s_finalNotifications)[data] = std::move(client);
    client_ref.sendRequest(__notify_client_cb, request, data);
}

const char *DistributionSessionSubscription::callbackType()
{
    return "Nmbstf_DistSession_statusNotification";
}

std::shared_ptr<Open5GSSBIRequest> DistributionSessionSubscription::newStatusNotifyRequest(const std::string &uri, const std::string &body)
{
    static const std::string post_method(OGS_SBI_HTTP_METHOD_POST);
    static const std::string api_version(std::format("{}/{}", StatusNotifyReqData::apiName, StatusNotifyReqData::apiVersion));
    std::shared_ptr<Open5GSSBIRequest> request(new Open5GSSBIRequest(post_method, uri, api_version, body, OGS_SBI_CONTENT_JSON_TYPE));
    // The notification says what kind of callback it is: the receiver may be reached through an SCP or a SEPP, and tells it from other notifications by this.
    // Basis: 3GPP TS 29.500 V19.7.1, clause 5.2.3.2.1 and annex B.
    ogs_sbi_header_set(request->ogsSBIRequest()->http.headers, "3gpp-Sbi-Callback", callbackType());
    return request;
}

bool DistributionSessionSubscription::discardFinalNotificationResponse(const Open5GSEvent &event)
{
    if (!s_finalNotifications || event.id() != OGS_EVENT_SBI_CLIENT) return false;
    RequestData *req_data = reinterpret_cast<RequestData*>(event.sbiData());
    auto it = s_finalNotifications->find(req_data);
    if (it == s_finalNotifications->end()) return false;
    ogs_debug("Answer [%d] to the notification to %s for a deleted session", event.sbiState(), req_data->request->uri());
    if (event.sbiState() == OGS_OK) auto resp = event.sbiResponse(true); // takes the response, freed here
    req_data->request.reset();
    s_finalNotifications->erase(it); // releases the client
    delete req_data;
    return true;
}

void DistributionSessionSubscription::releaseFinalNotifications()
{
    if (!s_finalNotifications) return;
    for (auto &entry : *s_finalNotifications) {
        RequestData *req_data = const_cast<RequestData*>(entry.first);
        req_data->request.reset();
        delete req_data;
    }
    delete s_finalNotifications;
    s_finalNotifications = nullptr;
}

void DistributionSessionSubscription::sendNotifications() const
{
    if (!m_cache) return; /* being destroyed or this DistributionSessionSubscription has been moved to another */

    //ogs_debug("DistributionSessionSubscription[%p]: Sending notifications", this);
    const auto &notify_uri = m_distSessionSubscription.getNotifyUri();
    if (notify_uri) {
        //ogs_debug("DistributionSessionSubscription[%p]: notify URL = %s", this, notify_uri.value().c_str());
        /* Taken before makeReportList(), which advances lastReportedEventTimes as it builds. */
        const auto reported_before = m_cache->lastReportedEventTimes;
        auto report_list = makeReportList();
        const auto &reports = report_list->getEventReportList();
        if (!reports.empty()) {
            //ogs_debug("DistributionSessionSubscription[%p]: have events to send", this);
            if (!m_cache->client) {
                //ogs_debug("DistributionSessionSubscription[%p]: create new client", this);
                m_cache->client.reset(new Open5GSSBIClient(notify_uri.value()));
            }
            //ogs_debug("DistributionSessionSubscription[%p]: building notify request", this);
            std::shared_ptr<StatusNotifyReqData> status_notify_req_data(new StatusNotifyReqData);
            status_notify_req_data->setReportList(report_list);
            CJson json = status_notify_req_data->toJSON(true);
            std::string body(json.serialise());
            ogs_debug("DistributionSessionSubscription[%p]: sending: %s", this, body.c_str());
            std::shared_ptr<Open5GSSBIRequest> request(newStatusNotifyRequest(notify_uri.value(), body));
            RequestData *data = new RequestData{this, request, false, reported_before};
            m_cache->client->sendRequest(__notify_client_cb, request, data);
        }
    }
}

bool DistributionSessionSubscription::processClientResponse(const Open5GSEvent &event)
{
    switch (event.id()) {
    case OGS_EVENT_SBI_CLIENT:
    {
        RequestData *req_data = reinterpret_cast<RequestData*>(event.sbiData());
        if (req_data && req_data->subscription == this) {
            if (event.sbiState() == OGS_OK) {
                auto resp = event.sbiResponse(true);
                const int status = resp.status();
                ogs_debug("Got %i response from notification(s) to %s", status, req_data->request->uri());

                if (status == OGS_SBI_HTTP_STATUS_TEMPORARY_REDIRECT ||
                    status == OGS_SBI_HTTP_STATUS_PERMANENT_REDIRECT) {
                    /* Both say the notification is to be reissued elsewhere; they differ in whether the
                       move is permanent, and so in whether the stored notification URI changes.

                       RFC 9110 section 15.4: “Redirects that indicate this resource might be available at a different URI, as provided by the Location header field, as in the status codes 301 (Moved Permanently), 302 (Found), 307 (Temporary Redirect), and 308 (Permanent Redirect).”

                       RFC 7538 section 3: “The 308 (Permanent Redirect) status code indicates that the target resource has been assigned a new permanent URI and any future references to this resource ought to use one of the enclosed URIs.”
                       The next sentence is why the stored URI is rewritten rather than the hop merely followed.
                       RFC 7538 section 3: “Clients with link editing capabilities ought to automatically re-link references to the effective request URI (Section 5.5 of [RFC7230]) to one or more of the new references sent by the server, where possible.”
                       A 307 is therefore followed without touching what is stored. */
                    const std::string location(resp.headerValue("Location", std::string()));
                    if (location.empty()) {
                        ogs_warn("Notification to %s answered %i with no Location header; dropped",
                                 req_data->request->uri(), status);
                    } else if (req_data->redirected) {
                        ogs_warn("Notification redirected more than once, to %s; dropped",
                                 location.c_str());
                    } else {
                        if (status == OGS_SBI_HTTP_STATUS_PERMANENT_REDIRECT) {
                            ogs_info("Notification URI permanently moved to %s", location.c_str());
                            m_distSessionSubscription.setNotifyUri(location);
                            m_cache->client.reset(new Open5GSSBIClient(location));
                        }
                        std::string body(req_data->request->content() ? req_data->request->content() : "");
                        std::shared_ptr<Open5GSSBIRequest> retry(newStatusNotifyRequest(location, body));
                        RequestData *retry_data = new RequestData{this, retry, true};
                        Open5GSSBIClient *client = nullptr;
                        if (status == OGS_SBI_HTTP_STATUS_PERMANENT_REDIRECT) {
                            client = m_cache->client.get();
                        } else {
                            m_cache->redirectClient.reset(new Open5GSSBIClient(location));
                            client = m_cache->redirectClient.get();
                        }
                        if (client) client->sendRequest(__notify_client_cb, retry, retry_data);
                    }
                } else if (status >= 400 && status <= 499) {
                    /* RFC 9110 section 15: “4xx (Client Error): The request contains bad syntax or cannot be fulfilled”
                       Repeating it unchanged would fail the same way, so it is not repeated. */
                    ogs_warn("Notification to %s rejected %i; not repeated", req_data->request->uri(), status);
                    // A receiver that says that the subscription is unknown to it is not notified again: the subscription is ended.
                    // Basis: 3GPP TS 29.500 V19.7.1, clause 6.2.3.
                    const std::string problem(resp.content() ? resp.content() : "", resp.content() ? resp.contentLength() : 0);
                    if (answerEndsSubscription(status, problem)) {
                        ogs_warn("Notification to %s: the receiver does not know the subscription; ending subscription %s",
                                 req_data->request->uri(), m_subscriptionId.c_str());
                        terminate();
                    }
                } else if (status >= 500 && status <= 599) {
                    /* RFC 9110 section 15: “5xx (Server Error): The server failed to fulfill an apparently valid request”
                       The same notification may therefore succeed later, so its events are put back
                       rather than lost. makeReportList() marks each event reported while building the
                       list, which happens before the POST, so restoring the timestamps it advanced
                       leaves those events newer than what is recorded as reported and the next
                       notification offers them again.

                       Bounded by mbstf.notifyRetryAttempts so a consumer that keeps failing does not
                       hold its events for ever. No timer is involved: they are re-offered on the next
                       notification this subscription sends, not on a schedule of their own. */
                    const int budget = App::self().context()->notifyRetryAttempts;
                    if (m_cache->notifyAttempts < budget) {
                        m_cache->notifyAttempts++;
                        m_cache->lastReportedEventTimes = req_data->reportedBefore;
                        const int delay_s = App::self().context()->notifyRetryDelay;
                        if (delay_s > 0) startRetryTimer(delay_s);
                        ogs_warn("Notification to %s failed %i; its events will be offered again "
                                 "%s (attempt %i of %i)", req_data->request->uri(), status,
                                 delay_s > 0 ? "after the retry delay" : "on the next notification",
                                 m_cache->notifyAttempts, budget);
                    } else {
                        m_cache->notifyAttempts = 0;
                        ogs_error("Notification to %s failed %i and the %i-attempt budget is spent; "
                                  "its events are dropped", req_data->request->uri(), status, budget);
                    }
                } else if (status >= 200 && status <= 299) {
                    /* Accepted, so the budget applies to the next set of events rather than these. */
                    m_cache->notifyAttempts = 0;
                }
            } else {
                ogs_debug("Problem sending notification(s) to %s", req_data->request->uri());
            }
            req_data->request.reset();
            delete req_data;
            return true;
        }
        break;
    }
    default:
        break;
    }
    return false;
}

bool DistributionSessionSubscription::answerEndsSubscription(int status, const std::string &content)
{
    if (status != OGS_SBI_HTTP_STATUS_BAD_REQUEST && status != OGS_SBI_HTTP_STATUS_NOT_FOUND) return false;
    try {
        const CJson cause = CJson::parse(content).getObjectItemCaseSensitive("cause");
        if (!cause.isString()) return false;
        const std::string name(cause.stringValue());
        return (status == OGS_SBI_HTTP_STATUS_BAD_REQUEST && name == "RESOURCE_CONTEXT_NOT_FOUND") ||
               (status == OGS_SBI_HTTP_STATUS_NOT_FOUND && name == "SUBSCRIPTION_NOT_FOUND");
    } catch (const std::exception &) {
        return false; // no ProblemDetails in the answer
    }
}

void DistributionSessionSubscription::terminate() const
{
    const std::shared_ptr<DistributionSession> dist_session(m_distributionSession.lock());
    if (!dist_session) return;
    /* The answer is handled while the subscriptions of the session are walked, so the removal is left to the event thread afterwards, by
       the event that removes an expired subscription. */
    std::shared_ptr<Open5GSEvent> event(new Open5GSEvent(new ogs_event_t));
    event->ogsEvent()->id = LocalEvents::SUBSCRIPTION_EXPIRED;
    event->setSbiData(new std::pair<std::string, std::string>(dist_session->distributionSessionId(), m_subscriptionId));
    try {
        App::self().ogsApp()->pushEvent(event);
    } catch (std::exception &ex) {
        ogs_error("Failed to push the removal of subscription %s: %s", m_subscriptionId.c_str(), ex.what());
    }
}

void DistributionSessionSubscription::_setEventFlags()
{
    m_eventTypes = 0;
    const auto &event_list = m_distSessionSubscription.getEventList();
    for (const auto &dist_session_event_type : event_list) {
        if (dist_session_event_type) {
            switch (dist_session_event_type.value()->getValue()) {
            case DistSessionEventType::VAL_DATA_INGEST_FAILURE:
                m_eventTypes |= DistributionSessionEvents::DATA_INGEST_FAILURE;
                break;
            case DistSessionEventType::VAL_SESSION_DEACTIVATED:
                m_eventTypes |= DistributionSessionEvents::SESSION_DEACTIVATED;
                break;
            case DistSessionEventType::VAL_SESSION_ACTIVATED:
                m_eventTypes |= DistributionSessionEvents::SESSION_ACTIVATED;
                break;
            case DistSessionEventType::VAL_SERVICE_MANAGEMENT_FAILURE:
                m_eventTypes |= DistributionSessionEvents::SERVICE_MANAGEMENT_FAILURE;
                break;
            case DistSessionEventType::VAL_DATA_INGEST_SESSION_ESTABLISHED:
                m_eventTypes |= DistributionSessionEvents::DATA_INGEST_SESSION_ESTABLISHED;
                break;
            case DistSessionEventType::VAL_DATA_INGEST_SESSION_TERMINATED:
                m_eventTypes |= DistributionSessionEvents::DATA_INGEST_SESSION_TERMINATED;
                break;
            default:
                ogs_warn("Ignoring unknown DistSessionEventType: %s", dist_session_event_type.value()->getString().c_str());
                break;
            }
        }
    }
}

/* The expiryTime of a subscription is an OpenAPI date-time, which is an RFC 3339 date-time: its time zone is "Z" or an offset from UTC written
 * as +hh:mm or -hh:mm. The time is the time of day of the date and time less the offset. A value that is not such a time, which the pattern of
 * the model lets through when a date or a time of day does not exist, is refused as an optional IE with a value that is not correct.
 * Basis: 3GPP TS 29.571 V19.8.0, clause 5.2.2.
 */
static std::chrono::system_clock::time_point parse_expiry_time(const std::string &expiry_time)
{
    const auto refuse = [&expiry_time]() {
        return ModelException(std::string("The expiryTime \"") + expiry_time + "\" is not an RFC 3339 date-time", "DistSessionSubscription",
                              "expiryTime", fiveg_mag_reftools::ProblemCause::OPTIONAL_IE_INCORRECT);
    };
    const auto digit = [&expiry_time](std::string::size_type pos) {
        return pos < expiry_time.size() && std::isdigit(static_cast<unsigned char>(expiry_time[pos]));
    };

    std::string local(expiry_time);
    std::chrono::minutes offset{0};
    if (!local.empty() && local.back() == 'Z') {
        local.pop_back();
    } else if (local.size() > 6) {
        const auto zone = local.size() - 6;
        if ((local[zone] != '+' && local[zone] != '-') || !digit(zone + 1) || !digit(zone + 2) || local[zone + 3] != ':' ||
            !digit(zone + 4) || !digit(zone + 5)) {
            throw refuse();
        }
        const int hours = (local[zone + 1] - '0') * 10 + (local[zone + 2] - '0');
        const int minutes = (local[zone + 4] - '0') * 10 + (local[zone + 5] - '0');
        if (hours > 23 || minutes > 59) throw refuse();
        offset = std::chrono::minutes(hours * 60 + minutes);
        if (local[zone] == '-') offset = -offset;
        local.erase(zone);
    } else {
        throw refuse();
    }

    /* the clock reads at most nine digits of a fraction of a second, and a date-time can give more */
    const auto point = local.find('.');
    if (point != std::string::npos) {
        const auto end = local.find_first_not_of("0123456789", point + 1);
        const auto digits_end = end == std::string::npos ? local.size() : end;
        if (digits_end - (point + 1) > 9) local.erase(point + 10, digits_end - (point + 10));
    }

    std::chrono::utc_clock::time_point utc_time;
    std::istringstream is{local};
    is.imbue(std::locale("C"));
    is >> std::chrono::parse("%FT%T", utc_time);
    if (is.fail() || is.peek() != std::istringstream::traits_type::eof()) throw refuse();
    return std::chrono::utc_clock::to_sys(utc_time) - offset;
}

static std::optional<std::chrono::system_clock::time_point> parse_expiry_time(const std::optional<std::string> &expiry_time)
{
    if (!expiry_time) return std::nullopt;
    return parse_expiry_time(expiry_time.value());
}

void DistributionSessionSubscription::_setExpiryTime()
{
    m_expiryTime = parse_expiry_time(m_distSessionSubscription.getExpiryTime());
}

void DistributionSessionSubscription::_scheduleExpiryTimer()
{
    _cancelExpiryTimer();

    if (!m_expiryTime) return; /* no expiryTime set, nothing to enforce */

    std::shared_ptr<DistributionSession> dist_session(m_distributionSession.lock());
    if (!dist_session) return; /* no parent DistributionSession to key the timer to */

    const auto now = std::chrono::system_clock::now();
    long long delay_ms = 0;
    if (m_expiryTime.value() > now) {
        delay_ms = std::chrono::duration_cast<std::chrono::milliseconds>(m_expiryTime.value() - now).count();
    }
    if (delay_ms > std::numeric_limits<int>::max()) delay_ms = std::numeric_limits<int>::max();

    m_expiryTimerFunc.reset(new SubscriptionExpiryTimerFunc(dist_session->distributionSessionId(), m_subscriptionId));
    m_expiryTimer = App::self().ogsApp()->addTimer(*m_expiryTimerFunc);
    if (m_expiryTimer) {
        m_expiryTimer->start(static_cast<int>(delay_ms));
    } else {
        ogs_error("Failed to create expiry timer for subscription %s", m_subscriptionId.c_str());
        m_expiryTimerFunc.reset();
    }
}

void DistributionSessionSubscription::_cancelExpiryTimer()
{
    if (m_expiryTimer) {
        App::self().ogsApp()->removeTimer(m_expiryTimer);
        m_expiryTimer.reset();
    }
    m_expiryTimerFunc.reset();
}

void DistributionSessionSubscription::_setSubscriptionId()
{
    uuid_t uuid;
    uuid_generate_random(uuid);
    char uuid_str[37];
    uuid_unparse(uuid, uuid_str);
    m_subscriptionId = uuid_str;
}

static int __notify_client_cb(int status, ogs_sbi_response_t *response, void *data)
{
    ogs_event_t *e = ogs_event_new(OGS_EVENT_SBI_CLIENT);
    int rv;
    RequestData *req_data = reinterpret_cast<RequestData*>(data);

    ogs_assert(e);
    e->sbi.request = req_data->request->ogsSBIRequest();
    e->sbi.response = response;
    e->sbi.data = data;
    e->sbi.state = status;

    if (status != OGS_OK) {
        ogs_log_message(status == OGS_DONE ? OGS_LOG_DEBUG : OGS_LOG_WARN, 0,
                        "MBS Distribution Session Notification failed [%d]", status);
    } else {
        ogs_assert(response);
    }

    rv = ogs_queue_push(ogs_app()->queue, e);
    if (rv != OGS_OK) {
        ogs_error("ogs_queue_push() failed:%d", (int)rv);
        ogs_sbi_response_free(response);
        ogs_event_free(e);
        return OGS_ERROR;
    }

    return OGS_OK;
}

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
