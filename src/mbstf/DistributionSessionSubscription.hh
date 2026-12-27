#ifndef _MBS_TF_DISTRIBUTION_SESSION_SUBSCRIPTION_HH_
#define _MBS_TF_DISTRIBUTION_SESSION_SUBSCRIPTION_HH_
/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: Distribution Session Subscription class
 ******************************************************************************
 * Copyright: (C)2025 British Broadcasting Corporation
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

#include <chrono>
#include <list>
#include <memory>
#include <optional>
#include <string>

#include "common.hh"
#include "DistributionSessionEvents.hh"
#include "Open5GSSBIClient.hh"
#include "openapi/model/DistSessionSubscription.h"

namespace fiveg_mag_reftools {
    class CJson;
}

namespace reftools::mbstf {
    class DistSessionEventReportList;
}

MBSTF_NAMESPACE_START

class DistributionSession;
class Open5GSEvent;
class Open5GSSBIRequest;
class Open5GSTimer;
class TimerFunc;

class DistributionSessionSubscription {
public:
    using DateTime = std::chrono::system_clock::time_point;

    /* Constructors and Destructor */
    DistributionSessionSubscription(const std::weak_ptr<DistributionSession> &dist_session, fiveg_mag_reftools::CJson &json,
                                    bool as_request);
    DistributionSessionSubscription(const std::weak_ptr<DistributionSession> &dist_session,
                                    const std::shared_ptr<reftools::mbstf::DistSessionSubscription> &dist_session_subsc);
    DistributionSessionSubscription() = delete;
    DistributionSessionSubscription(DistributionSessionSubscription &&other);
    DistributionSessionSubscription(const DistributionSessionSubscription &other);

    virtual ~DistributionSessionSubscription();

    /* operators */
    DistributionSessionSubscription &operator=(DistributionSessionSubscription &&other);
    DistributionSessionSubscription &operator=(const DistributionSessionSubscription &other);
    bool operator==(const DistributionSessionSubscription &other) const;
    bool operator!=(const DistributionSessionSubscription &other) const { return !(*this == other); };

    /* Getters */
    const std::string &subscriptionId() const { return m_subscriptionId; };
    const int eventTypes() const { return m_eventTypes; }; /* returns ORed DistributionSessionEvents::EventTypeBitMask */
    const std::string &notifyUri() const;
    const std::optional<std::string> &correlationId() const;
    const std::optional<DateTime> &expiryTime() const { return m_expiryTime; };
    const std::optional<std::string> &nfcInstanceId() const;

    /* Setters */
    DistributionSessionSubscription &update(fiveg_mag_reftools::CJson &json, bool as_request=false);

    /* OpenAPI type constructors */
    const reftools::mbstf::DistSessionSubscription &distSessionSubscription() const { return m_distSessionSubscription; };
    std::shared_ptr<reftools::mbstf::DistSessionEventReportList> makeReportList() const;

    /** Push local SEND_NOTIFICATIONS event
     * This will push an event onto the event queue which will call sendNotifications() from the event thread
     */
    void pushNotificationsEvent(const std::string &dist_session_id) const;

    /** Send Notifications to client
     * This will find the current report list and if not empty will open a client connection and send the report list to the
     * notifyUri location.
     */
    void sendNotifications() const;

    /** Schedule a re-offer of the events a 5xx-rejected notification carried, after @p delay_seconds. */
    void startRetryTimer(int delay_seconds);

    bool processClientResponse(const Open5GSEvent &event);

    /** Whether the answer of a receiver to a notification says that the subscription is no longer valid: "400 Bad Request" with the application
     * error RESOURCE_CONTEXT_NOT_FOUND, or "404 Not Found" with the application error SUBSCRIPTION_NOT_FOUND, the cause being that of the
     * ProblemDetails in @p content.
     */
    static bool answerEndsSubscription(int status, const std::string &content);

    /** Remove this subscription from its Distribution Session, as an expired one is removed: by an event that the event thread handles, so that
     * the subscription may be destroyed by it.
     */
    void terminate() const;

    /** Send the pending events for a session that is about to be deleted
     * The subscription goes with the session, so the notification travels on a client of its own, which is released
     * when the answer arrives (discardFinalNotificationResponse()).
     */
    void sendFinalNotifications() const;

    /** Release the answer to a notification sent by sendFinalNotifications()
     * @return true if the event was such an answer
     */
    static bool discardFinalNotificationResponse(const Open5GSEvent &event);

    /** Release what is still held for notifications sent for deleted sessions (at shutdown) */
    static void releaseFinalNotifications();

    /** The 3gpp-Sbi-Callback type of the notification that this MBSTF sends: Nmbstf_DistSession_statusNotification */
    static const char *callbackType();

    /** The POST request that carries a status notification to @p uri, with @p body (StatusNotifyReqData as JSON)
     * All the notifications of the MBSTF are built here: the first one of a subscription, the one that follows a redirection and the
     * final one of a deleted session.
     */
    static std::shared_ptr<Open5GSSBIRequest> newStatusNotifyRequest(const std::string &uri, const std::string &body);

private:
    void _setEventFlags();
    void _setExpiryTime();
    /** (Re)schedule, or cancel when no expiryTime is set, the timer that removes this
     * subscription once its expiryTime passes. Call after any change to m_expiryTime. */
    void _scheduleExpiryTimer();
    /** Cancel and release any currently scheduled expiry timer. */
    void _cancelExpiryTimer();
    void _setSubscriptionId();

    std::weak_ptr<DistributionSession> m_distributionSession; /* Parent distribution session */

    std::string m_subscriptionId;
    int m_eventTypes; /* ORed EventTypeBitMask */
    reftools::mbstf::DistSessionSubscription m_distSessionSubscription;
    std::optional<DateTime> m_expiryTime;
    /* Timer that removes this subscription once m_expiryTime passes; absent when no expiryTime is
       set. TS 29.581's DistSessionSubscription carries expiryTime, and without this the value is
       parsed and stored but never acted on. */
    std::shared_ptr<Open5GSTimer> m_expiryTimer;
    std::unique_ptr<TimerFunc> m_expiryTimerFunc;
    /* Waits out mbstf.notifyRetryDelay before a 5xx-rejected notification is offered again. Its own
       timer rather than the expiry one, which must keep running while a retry is pending. */
    std::shared_ptr<Open5GSTimer> m_retryTimer;
    std::unique_ptr<TimerFunc> m_retryTimerFunc;
    std::optional<std::string> m_subscriptionLocation;

    struct CacheType {
        CacheType() : lastReportedEventTimes(), client() {};
        CacheType(const CacheType &other) : lastReportedEventTimes(other.lastReportedEventTimes), client() {};
        CacheType(CacheType &&other) : lastReportedEventTimes(std::move(other.lastReportedEventTimes)), client(std::move(other.client)) {};
        CacheType &operator=(const CacheType &other) {lastReportedEventTimes = other.lastReportedEventTimes; client.reset(); return *this; };
        CacheType &operator=(CacheType &&other) {lastReportedEventTimes = std::move(other.lastReportedEventTimes); client = std::move(other.client); return *this; };
        DistributionSessionEvents lastReportedEventTimes;
        std::unique_ptr<Open5GSSBIClient> client;
        /* Holds the client for a 307 Temporary Redirect hop. Separate from `client` because a
           temporary redirect must not change where later notifications go: repointing `client` would
           persist the move that 307 says is not permanent. A 308 updates `client` instead. */
        std::unique_ptr<Open5GSSBIClient> redirectClient;
        /* How many times the events currently being offered have been answered 5xx. Reset once a
           notification is accepted, so the budget applies per set of events rather than per session. */
        int notifyAttempts = 0;
    } *m_cache;
};

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
#endif /* _MBS_TF_DISTRIBUTION_SESSION_SUBSCRIPTION_HH_ */
