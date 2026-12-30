/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: Distribution Session class
 ******************************************************************************
 * Copyright: (C)2024-2026 British Broadcasting Corporation
 * Author(s): Dev Audsin <dev.audsin@bbc.co.uk>
 *            David Waring <david.waring2@bbc.co.uk>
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

// Open5GS includes
#include "ogs-app.h"
#include "ogs-sbi.h"

// standard template library includes
#include <algorithm>
#include <chrono>
#include <memory>
#include <stdexcept>
#include <cctype>
#include <string>

// App header includes
#include "common.hh"
#include "AdmissionControl.hh"
#include "App.hh"
#include "BitRate.hh"
#include "Context.hh"
#include "Controller.hh"
#include "ControllerFactory.hh"
#include "PacketIngester.hh"
#include "RedirectControl.hh"
#include "RepairExposure.hh"
#include "RepairForwarder.hh"
#include "utilities.hh"
#include "DistributionSessionEvents.hh"
#include "DistributionSessionNotificationEvent.hh"
#include "DistributionSessionSubscription.hh"
#include "hash.hh"
#include "LocalEvents.hh"
#include "MBSTFNetworkFunction.hh"
#include "ModelParamsException.hh"
#include "NfServer.hh"
#include "ObjectController.hh"
#include "ObjectIngester.hh"
#include "ObjectPackager.hh"
#include "ObjectProtection.hh"
#include "PacketController.hh"
#include "ObjectStore.hh"
#include "Open5GSEvent.hh"
#include "Open5GSSBIMessage.hh"
#include "Open5GSSBIRequest.hh"
#include "Open5GSSBIResponse.hh"
#include "Open5GSSBIServer.hh"
#include "Open5GSSBIStream.hh"
#include "Open5GSTimer.hh"
#include "TimerFunc.hh"
#include "Open5GSYamlDocument.hh"
#include "Open5GSNetworkFunction.hh"
#include "PacketMbmsFec.hh"
#include "SsmPort.hh"
#include "openapi/model/CreateReqData.h"
#include "openapi/model/CreateRspData.h"
#include "openapi/model/DistSession.h"
#include "openapi/model/DistSessionEventReportList.h"
#include "openapi/model/DistSessionState.h"
#include "openapi/model/ObjDistributionData.h"
#include "openapi/model/ObjAcquisitionMethod.h"
#include "openapi/model/PktIngestMethod.h"
#include "openapi/model/StatusSubscribeReqData.h"
#include "openapi/model/StatusSubscribeRspData.h"
#include "openapi/model/TunnelAddress.h"

#include "openapi/api/IndividualMBSDistributionSessionApi-info.h"
#include "TimerFunc.hh"

// Header include for this class
#include "DistributionSession.hh"

using fiveg_mag_reftools::CJson;
using fiveg_mag_reftools::ModelException;
using fiveg_mag_reftools::ProblemCause;
using reftools::mbstf::CreateReqData;
using reftools::mbstf::CreateRspData;
using reftools::mbstf::DistSession;
using reftools::mbstf::DistSessionState;
using reftools::mbstf::DistSessionEventReportList;
using reftools::mbstf::DistSessionSubscription;
using reftools::mbstf::IpAddr;
using reftools::mbstf::ObjDistributionData;
using reftools::mbstf::ObjAcquisitionMethod;
using reftools::mbstf::ObjDistributionOperatingMode;
using reftools::mbstf::PktDistributionOperatingMode;
using reftools::mbstf::PktIngestMethod;
using reftools::mbstf::StatusSubscribeReqData;
using reftools::mbstf::StatusSubscribeRspData;
using reftools::mbstf::TunnelAddress;
using reftools::mbstf::UpTrafficFlowInfo;
using reftools::mbstf::FECConfig;

MBSTF_NAMESPACE_START

static const NfServer::InterfaceMetadata g_nmbstf_distributionsession_api_metadata(
    NMBSTF_DISTSESSION_API_NAME,
    NMBSTF_DISTSESSION_API_VERSION
);

static std::shared_ptr<ObjDistributionData> get_object_distribution_data(const DistributionSession &distributionSession);
static void send_model_error(const ModelException &err, Open5GSSBIStream &stream, int path_segments, Open5GSSBIMessage &message,
                             const NfServer::AppMetadata &app_meta, const std::optional<NfServer::InterfaceMetadata> &api,
                             const std::string &no_cause_reason, const std::string &log_prefix);
static void send_model_params_error(const ModelParamsException &err, Open5GSSBIStream &stream, int path_segments,
                                    Open5GSSBIMessage &message, const NfServer::AppMetadata &app_meta,
                                    const std::optional<NfServer::InterfaceMetadata> &api, const std::string &no_cause_reason,
                                    const std::string &log_prefix);
static void _validate(const std::shared_ptr<DistSession> &dist_session);
static void _refuseFecOnPacketSession(const std::shared_ptr<DistSession> &dist_session);
static void _refuseDistributionBaseUrlWithoutIngestBaseUrl(const std::shared_ptr<DistSession> &dist_session);
static void _refuseUnusableRepairBaseUrls(const std::shared_ptr<DistSession> &dist_session);
static void _assignRepairExposureBaseUrl(const std::shared_ptr<DistSession> &dist_session);
static std::shared_ptr<void> _reserveSharedIngest(const std::shared_ptr<DistSession> &dist_session);
/* The resources that the NF holds: its Distribution Sessions and the Status Subscriptions of them (mbstf.maxResources counts these). */
static size_t resourcesHeld()
{
    size_t held = 0;
    for (const auto &entry : App::self().context()->distributionSessions) held += 1 + entry.second->subscriptionCount();
    return held;
}

static bool request_too_large(Open5GSSBIRequest &request, Open5GSSBIStream &stream, int path_segments,
                              Open5GSSBIMessage &message, const NfServer::AppMetadata &app_meta,
                              const std::optional<NfServer::InterfaceMetadata> &api);

/**** public: ****/

DistributionSession::DistributionSession(CJson &json, bool as_request)
    :std::enable_shared_from_this<DistributionSession>()
    ,Subscriber()
    ,m_createReqData(new CreateReqData(json, as_request))
    //,m_generated
    //,m_lastUsed
    //,m_hash
    //,m_distributionSessionId
    ,m_controller()
    ,m_eventSubscriptions()
    ,m_currentStateFunction()
    ,m_awaitingInitialData(false)
    ,m_eventTimestamps()
    ,m_subscriptionLocation()
{

    std::shared_ptr<DistSession> dist_session = m_createReqData->getDistSession();

    _validate(dist_session);
    if (as_request) _assignRepairExposureBaseUrl(dist_session);
    /* Last of the checks that can refuse the session: nothing has been scheduled for it yet, so a refusal here leaves
       nothing behind. */
    m_sharedIngestReservation = _reserveSharedIngest(dist_session);
    _setLastUsed();
    m_generated = m_lastUsed;
    _setHash();
    m_distributionSessionId = dist_session->getDistSessionId();
    _changeState(&DistributionSession::_constructedState);
}

DistributionSession::~DistributionSession()
{
    stopMtkDelivery();
    if (!m_eventTimestamps.sessionDeactivated) {
        _registerEvent(DistributionSessionEvents::SESSION_DEACTIVATED);
    }
    if (m_controller) {
        /* The threads that reach into this session (the ingest workers, the object store and the packager) are stopped and joined while the session is still whole.
           The controller can outlive the reset below: when the thread of its asynchronous events holds the last reference, the controller is released later, on another
           thread, and an object that the object store is handing to it by then works on a session that is gone. */
        m_controller->abortIngest();
        m_controller->abortOutput();
    }
    m_controller.reset(); // Detach controller
}

std::shared_ptr<DistSession> DistributionSession::_distSessionRepresentation(bool include_subscription_location) const
{
    std::shared_ptr<DistSession> dist_session(new DistSession(*m_createReqData->getDistSession()));
    if (include_subscription_location) {
        /* We need to add the subscription location URI if an original subscription was present */
        auto &opt_subsc = dist_session->getDistSessionSubscription();
        if (opt_subsc) {
            std::shared_ptr<DistSessionSubscription> new_subsc(new DistSessionSubscription(*opt_subsc.value()));
            new_subsc->setDistSessionSubscUri(m_subscriptionLocation);
            dist_session->setDistSessionSubscription(new_subsc);
        }
    }
    return dist_session;
}

CJson DistributionSession::distSessionJson(bool include_subscription_location) const
{
    return _distSessionRepresentation(include_subscription_location)->toJSON(false);
}

CJson DistributionSession::json(bool as_request, bool include_subscription_location) const
{
    if (as_request) {
        /* Return original request object as JSON */
        return m_createReqData->toJSON(as_request);
    }
    /* CreateRspData wraps the Distribution Session, and that wrapper belongs to the creation
       response alone. TS 29.581 V18.6.0 table 6.1.3.2.3.1-3 gives the POST 201 body as
       CreateRspData, while table 6.1.3.3.3.3-3 gives the GET 200 body as DistSession and table
       6.1.3.3.3.1-3 gives the PATCH 200 body as DistSession. Those two use distSessionJson(). */
    CreateRspData response{};
    response.setDistSession(_distSessionRepresentation(include_subscription_location));
    return response.toJSON(as_request);
}

const std::shared_ptr<DistributionSession> &DistributionSession::find(const std::string &id)
{
    const std::map<std::string, std::shared_ptr<DistributionSession> > &distributionSessions = App::self().context()->distributionSessions;
    auto it = distributionSessions.find(id);
    if (it == distributionSessions.end()) {
        throw std::out_of_range("MBST Distribution session not found");
    }
    return it->second;
}

void DistributionSession::processEvent(Event &event, SubscriptionService &event_service)
{
    if (event.eventName() == ObjectIngester::IngestFailedEvent::event_name) {
        //ObjectIngester::IngestFailedEvent &ingest_failed_event = dynamic_cast<ObjectIngester::IngestFailedEvent&>(event);
        _registerEvent(DistributionSessionEvents::DATA_INGEST_FAILURE);
    } else if (event.eventName() == ObjectPackager::PackagingFailedEvent::event_name) {
        //ObjectPackager::PackagingFailedEvent &packaging_failed_event = dynamic_cast<ObjectPackager::PackagingFailedEvent&>(event);
        _registerEvent(DistributionSessionEvents::SERVICE_MANAGEMENT_FAILURE);
    }
}

bool DistributionSession::processEvent(Open5GSEvent &event)
{
    const NfServer::InterfaceMetadata &nmbstf_distributionsession_api = g_nmbstf_distributionsession_api_metadata;
    const NfServer::AppMetadata &app_meta = App::self().mbstfAppMetadata();

    switch (event.id()) {
    case OGS_EVENT_SBI_SERVER:
        {
            Open5GSSBIRequest request(event.sbiRequest());
            ogs_assert(request);
            Open5GSSBIMessage message;
            ogs_pool_id_t stream_id = OGS_POINTER_TO_UINT(event.sbiData());
            ogs_assert(stream_id >= OGS_MIN_POOL_ID && stream_id <= OGS_MAX_POOL_ID);
            ogs_sbi_stream_t *ogs_stream = reinterpret_cast<ogs_sbi_stream_t*>(ogs_sbi_stream_find_by_id(stream_id));
            if (!ogs_stream) {
                /* The request went with the stream, which frees it when it is removed. */
                request.setOwner(false);
                ogs_error("STREAM has already been removed [%d]", stream_id);
                return true;
            }
            Open5GSSBIStream stream(ogs_stream);
            ogs_assert(stream);
            Open5GSSBIServer server(stream.server());
            ogs_assert(server);
            std::optional<NfServer::InterfaceMetadata> api(std::nullopt);

            try {
                message.parseHeader(request);
            } catch (std::exception &ex) {
                ogs_error("Failed to parse request headers");
                ogs_assert(true == NfServer::sendError(stream, ProblemCause::INVALID_MSG_FORMAT, 0, message, app_meta,
                                                           api, "Failed to parse HTTP request headers"));
                return true;
            }

            std::string service_name(message.serviceName());
            const char *ptr_resource0 = message.resourceComponent(0);
            ogs_debug("OGS_EVENT_SBI_SERVER: service=%s, component[0]=%s", service_name.c_str(), ptr_resource0);
            if (service_name == "nmbstf-distsession") {
                api = nmbstf_distributionsession_api;
            } else {
                message.resetHeader();
                return false;
            }

            if (api.value() == nmbstf_distributionsession_api) {
                /******** nmbstf-distsession ********/
                std::string api_version(message.apiVersion());
                if (api_version != OGS_SBI_API_V1) {
                    ogs_error("Unsupported API version [%s]", api_version.c_str());
                    ogs_assert(true == NfServer::sendError(stream, ProblemCause::INVALID_API, 0, message, app_meta,
                                                           api, "Unsupported API version"));
                    return true;
                }

                /* A request over the rate that the NF is set to take is turned away before any of it is read, with the cause of the NF.
                   Basis: 3GPP TS 29.500 V19.7.1, clause 6.4.2.1. */
                if (AdmissionControl::nfRequestRateExceeded(AdmissionControl::clock::now())) {
                    static const char *err = "The number of requests of a second that the MBSTF takes is exceeded";
                    ogs_error("%s", err);
                    ogs_assert(true == NfServer::sendError(stream, ProblemCause::NF_CONGESTION_RISK, 0, message, app_meta,
                                                           api, "Too Many Requests", err, std::nullopt, std::nullopt, std::nullopt, std::nullopt,
                                                           AdmissionControl::retryAfterOfRate()));
                    return true;
                }

                /* A request over the configured rate is turned away before any of it is read.
                   Basis: 3GPP TS 29.500 V19.7.1, clause 6.4.2.1. */
                if (AdmissionControl::requestRateExceeded(AdmissionControl::clock::now())) {
                    static const char *err = "The number of requests of a second that the Nmbstf-distsession service takes is exceeded";
                    ogs_error("%s", err);
                    ogs_assert(true == NfServer::sendError(stream, ProblemCause::NF_SERVICE_CONGESTION_RISK, 0, message, app_meta,
                                                           api, "Too Many Requests", err, std::nullopt, std::nullopt, std::nullopt, std::nullopt,
                                                           AdmissionControl::retryAfterOfRate()));
                    return true;
                }

                if (ptr_resource0) {
                    std::string resource0(ptr_resource0);
                    if (resource0 == "dist-sessions") {
                        /* starts with .../dist-sessions... */
                        std::string method(message.method());

                        /* TS 29.581 V18.6.0 gives this API four methods across its four resources:
                           POST in clauses 6.1.3.2.3.1 and 6.1.3.4.3.1, PATCH in 6.1.3.3.3.1 and
                           6.1.3.5.3.2, DELETE in 6.1.3.3.3.2 and 6.1.3.5.3.1, and GET in 6.1.3.3.3.3.
                           PUT appears in none of them, so a PUT is not a wrong method for one of
                           these resources, it is one no resource of the API serves.

                           TS 29.500 V18.10.0 clause 5.2.7.2: “A request using an HTTP method which is not supported by any resource of a given 5GC SBI API shall be rejected with the HTTP status code "501 Not Implemented".”

                           OPTIONS stays out of this test and is served below. TS 29.500 V18.10.0
                           clause 6.9.1 allows it: “The OPTIONS method, as described in clause 9.3.7 of IETF RFC 9110 [11], may be used by a NF Service Consumer to determine the communication options supported by a NF Service Producer for a target resource.”

                           Checked before the dispatch so such a method cannot reach a branch that
                           answers 405 and names an Allow list, which would say the method is merely
                           wrong here rather than unknown to the API. */
                        if (method != OGS_SBI_HTTP_METHOD_POST && method != OGS_SBI_HTTP_METHOD_GET &&
                            method != OGS_SBI_HTTP_METHOD_PATCH && method != OGS_SBI_HTTP_METHOD_DELETE &&
                            method != OGS_SBI_HTTP_METHOD_OPTIONS) {
                            ogs_error("Method [%s] is not supported by any resource of this API", method.c_str());
                            ogs_assert(true == NfServer::sendError(stream, OGS_SBI_HTTP_STATUS_NOT_IMPLEMENTED, 0,
                                                                  message, app_meta, api, "Not Implemented",
                                                                  "Method not supported by any resource of this API"));
                            return true;
                        }

                        /* An unsupported query parameter is rejected for a method that is not safe, and for a safe one as the configuration says; the API has none.
                           Basis: 3GPP TS 29.500 V19.7.1, clause 5.2.9. */
                        if (queryparameters::rejectsQueryParameters(method, App::self().context()->rejectUnsupportedQueryParameters) &&
                            request.ogsSBIRequest()->http.params && ogs_hash_count(request.ogsSBIRequest()->http.params) > 0) {
                            std::vector<std::string> names;
                            for (auto hi = ogs_hash_first(request.ogsSBIRequest()->http.params); hi; hi = ogs_hash_next(hi)) {
                                names.emplace_back(reinterpret_cast<const char*>(ogs_hash_this_key(hi)));
                            }
                            std::sort(names.begin(), names.end());
                            std::map<std::string, std::string> invalid_params;
                            for (const std::string &name : names) invalid_params.emplace(name, "Unsupported query parameter");
                            ogs_error("Unsupported query parameter [%s]", names.front().c_str());
                            /* the features that the service supports, as it announced them to the NRF, are listed with the rejection */
                            std::optional<fiveg_mag_reftools::CJson> problem_json;
                            const ogs_sbi_nf_service_t *nf_service = (ogs_sbi_self() && ogs_sbi_self()->nf_instance)
                                    ? ogs_sbi_nf_service_find_by_name(ogs_sbi_self()->nf_instance, OpenAPI_service_name_FromString(const_cast<char*>(message.serviceName()))) : nullptr;
                            const std::optional<std::string> features(queryparameters::listedFeatures(nf_service ? nf_service->supported_features : nullptr));
                            if (features) {
                                problem_json = fiveg_mag_reftools::CJson::newObject();
                                problem_json->set("supportedFeatures", fiveg_mag_reftools::CJson::newString(*features));
                            }
                            ogs_assert(true == NfServer::sendError(stream, ProblemCause::INVALID_QUERY_PARAM, 0, message, app_meta, api, std::nullopt,
                                                                   "The request has a query parameter, and this API has none", problem_json, invalid_params));
                            return true;
                        }

                        /* What the operator has moved to another MBSTF (mbstf.redirect) is redirected before the session is looked up.
                           Basis: 3GPP TS 29.581 V19.3.0, clauses 5.2.2.2.1 and 6.1.10. */
                        if (method != OGS_SBI_HTTP_METHOD_OPTIONS) {
                            const char *redirect_resource1 = message.resourceComponent(1);
                            std::optional<RedirectControl::Target> redirect;
                            if (redirect_resource1) {
                                redirect = RedirectControl::sessionTarget(redirect_resource1);
                            } else if (method == OGS_SBI_HTTP_METHOD_POST) {
                                redirect = RedirectControl::createTarget();
                            }
                            if (redirect) {
                                std::ostringstream path;
                                path << "/" << message.serviceName() << "/" << message.apiVersion();
                                for (int i = 0; message.resourceComponent(i); i++) path << "/" << message.resourceComponent(i);
                                ogs_info("Redirecting %s of %s to %s", method.c_str(), path.str().c_str(), redirect->apiRoot.c_str());
                                ogs_assert(true == NfServer::sendRedirect(stream, redirect->statusCode(), redirect->location(path.str()),
                                                                          redirect->targetNfIdHeader(), api, app_meta));
                                return true;
                            }
                        }

                        const char *ptr_resource1 = message.resourceComponent(1);
                        if (ptr_resource1) {
                            /* starts with .../dist-sessions/{distSessionId}... */
                            std::string dist_session_id(ptr_resource1);
                            std::shared_ptr<DistributionSession> dist_session;
                            try {
                                dist_session = DistributionSession::find(dist_session_id);
                            } catch (const std::out_of_range &e) {
                                std::ostringstream err;
                                err << "MBSTF Distribution Session [" << dist_session_id << "] does not exist.";
                                ogs_error("%s", err.str().c_str());

                                static const std::string param("{sessionId}");
                                std::ostringstream reason;
                                reason << "Invalid MBSTF Distribution Session identifier [" << dist_session_id << "]";
                                std::map<std::string, std::string> invalid_params(NfServer::makeInvalidParams(param, reason.str()));

                                ogs_assert(true == NfServer::sendError(stream, ProblemCause::SUBSCRIPTION_NOT_FOUND, 2, message,
                                                                    app_meta, api, "MBSTF Distribution Session not found",
                                                                    err.str(), std::nullopt, invalid_params));
                                return true;
                            }

                            const char *ptr_resource2 = message.resourceComponent(2);
                            if (ptr_resource2) {
                                std::string subresource(ptr_resource2);
                                if (subresource == "subscriptions") {
                                    /* starts with .../dist-sessions/{distSessionId}/subscriptions... */
                                    const char *ptr_resource3 = message.resourceComponent(3);
                                    if (ptr_resource3) {
                                        /* starts with .../dist-sessions/{distSessionId}/subscriptions/{subscriptionId}... */
                                        std::string subscription_id(ptr_resource3);
                                        const DistributionSessionSubscription *dist_sess_subsc = nullptr;
                                        try {
                                            dist_sess_subsc = &dist_session->getSubscription(subscription_id);
                                        } catch (std::out_of_range &ex) {
                                            std::ostringstream err;
                                            err << "Distribution Session Subscription [" << subscription_id << "] not found: "
                                                << ex.what();
                                            ogs_error("%s", err.str().c_str());
                                            std::map<std::string, std::string> invalid_params(
                                                                    NfServer::makeInvalidParams("{subscriptionId}", ex.what()));
                                            ogs_assert(true == NfServer::sendError(stream,
                                                                        ProblemCause::SUBSCRIPTION_NOT_FOUND, 4, message,
                                                                        app_meta, api,
                                                                        "MBSTF Distribution Session Subscription not found",
                                                                        err.str(), std::nullopt, invalid_params));
                                            return true;
                                        }
                                        const char *ptr_resource4 = message.resourceComponent(4);
                                        if (ptr_resource4) {
                                            /* starts .../dist-sessions/{distSessionRef}/subscriptions/{subscriptionId}/... */
                                            std::ostringstream err;
                                            err << "Distribution Session [" << dist_session_id << "] subscription ["
                                                << subscription_id << "] sub-resource [" << ptr_resource4
                                                << "] not understood";
                                            ogs_error("%s", err.str().c_str());
                                            ogs_assert(true == NfServer::sendError(stream,
                                                                        ProblemCause::RESOURCE_URI_STRUCTURE_NOT_FOUND,
                                                                        5, message, app_meta, api, std::nullopt, err.str()));
                                        } else {
                                            /* is .../dist-sessions/{distSessionRef}/subscriptions/{subscriptionId} */
                                            /* DELETE and PATCH methods allowed by TS 29.581 */
                                            /* We add OPTIONS for RESTful introspection */
                                            if (method == OGS_SBI_HTTP_METHOD_DELETE) {
                                                dist_session->_apiSubscriptionDelete(*dist_sess_subsc, stream, message, request, api, app_meta);
                                            } else if (method == OGS_SBI_HTTP_METHOD_PATCH) {
                                                dist_session->_apiSubscriptionPatch(*dist_sess_subsc, stream, message, request, api, app_meta);
                                            } else if (method == OGS_SBI_HTTP_METHOD_OPTIONS) {
                                                std::shared_ptr<Open5GSSBIResponse> response(NfServer::newResponse(std::nullopt, std::nullopt, std::nullopt, std::nullopt, 0, OGS_SBI_HTTP_METHOD_PATCH ", " OGS_SBI_HTTP_METHOD_DELETE ", " OGS_SBI_HTTP_METHOD_OPTIONS, api, app_meta));
                                                NfServer::populateResponse(response, "", OGS_SBI_HTTP_STATUS_NO_CONTENT);
                                                ogs_assert(true == Open5GSSBIServer::sendResponse(stream, *response));
                                            } else {
                                                std::ostringstream err;
                                                err << "Distribution Session [" << dist_session_id << "] subscription ["
                                                    << subscription_id << "] method [" << method
                                                    << "] not allowed for this resource";
                                                ogs_error("%s", err.str().c_str());
                                                ogs_assert(true == NfServer::sendError(stream,
                                                                        OGS_SBI_HTTP_STATUS_METHOD_NOT_ALLOWED,
                                                                        4, message, app_meta, api, std::nullopt, err.str(),
                                                                        std::nullopt, std::nullopt, std::nullopt,
                                                                        OGS_SBI_HTTP_METHOD_PATCH ", " OGS_SBI_HTTP_METHOD_DELETE ", " OGS_SBI_HTTP_METHOD_OPTIONS));
                                            }
                                        }
                                    } else {
                                        /* is .../dist-sessions/{distSessionRef}/subscriptions */
                                        /* POST method allowed by TS 29.581 */
                                        /* We add OPTIONS for RESTful introspection */
                                        if (method == OGS_SBI_HTTP_METHOD_POST) {
                                            dist_session->_apiSubscriptionCreate(stream, message, request, api, app_meta);

                                        } else if (method == OGS_SBI_HTTP_METHOD_OPTIONS) {
                                            std::shared_ptr<Open5GSSBIResponse> response(NfServer::newResponse(std::nullopt, std::nullopt, std::nullopt, std::nullopt, 0, OGS_SBI_HTTP_METHOD_POST ", " OGS_SBI_HTTP_METHOD_OPTIONS, api, app_meta));
                                            NfServer::populateResponse(response, "", OGS_SBI_HTTP_STATUS_NO_CONTENT);
                                            ogs_assert(true == Open5GSSBIServer::sendResponse(stream, *response));
                                        } else {
                                            std::ostringstream err;
                                            err << "Distribution Session [" << dist_session_id << "] subscriptions: method ["
                                                << method << "] not allowed for this resource";
                                            ogs_error("%s", err.str().c_str());
                                            ogs_assert(true == NfServer::sendError(stream,
                                                                        OGS_SBI_HTTP_STATUS_METHOD_NOT_ALLOWED,
                                                                        3, message, app_meta, api, std::nullopt, err.str(),
                                                                        std::nullopt, std::nullopt, std::nullopt,
                                                                        OGS_SBI_HTTP_METHOD_POST ", " OGS_SBI_HTTP_METHOD_OPTIONS));
                                        }
                                    }
                                } else if (subresource == "in-band-metadata") {
                                    /* is .../dist-sessions/{distSessionRef}/in-band-metadata */
                                    if (method == OGS_SBI_HTTP_METHOD_POST) {
                                        dist_session->_apiInBandMetadataCreate(stream, message, request, api, app_meta);
                                    } else if (method == OGS_SBI_HTTP_METHOD_GET) {
                                        dist_session->_apiInBandMetadataGet(stream, message, request, api, app_meta);
                                    } else {
                                        std::string err = std::format("Distribution Session [{}] in-band-metadata: method [{}] not allowed for this resource", dist_session_id, method);
                                        ogs_error("%s", err.c_str());
                                        ogs_assert(true == NfServer::sendError(stream, OGS_SBI_HTTP_STATUS_METHOD_NOT_ALLOWED, 3, message, app_meta, api, std::nullopt, err,
                                                                    std::nullopt, std::nullopt, std::nullopt, OGS_SBI_HTTP_METHOD_GET ", " OGS_SBI_HTTP_METHOD_POST));
                                    }
                                } else {
                                    /* is .../dist-sessions/{distSessionRef}/??? */
                                    std::string err = std::format("Distribution Session [{}] sub-resource [{}] is not understood",
                                                                  dist_session_id, subresource);
                                    ogs_error("%s", err.c_str());
                                    ogs_assert(true == NfServer::sendError(stream, ProblemCause::RESOURCE_URI_STRUCTURE_NOT_FOUND,
                                                                        3, message, app_meta, api, std::nullopt, err));
                                }
                            } else {
                                /* is .../dist-sessions/{distSessionRef} */
                                /* GET, PATCH and DELETE methods are allowed by TS 29.581 */
                                /* We add OPTIONS for RESTful introspection */
                                if (method == OGS_SBI_HTTP_METHOD_GET) {
                                    dist_session->_apiSessionGet(stream, message, request, api, app_meta);
                                } else if (method == OGS_SBI_HTTP_METHOD_PATCH) {
                                    dist_session->_apiSessionPatch(stream, message, request, api, app_meta);
                                } else if (method == OGS_SBI_HTTP_METHOD_DELETE) {
                                    dist_session->_apiSessionDelete(stream, message, request, api, app_meta);
                                } else if (method == OGS_SBI_HTTP_METHOD_OPTIONS) {
                                    std::shared_ptr<Open5GSSBIResponse> response(NfServer::newResponse(
                                                    std::nullopt, std::nullopt, std::nullopt, std::nullopt, 0,
                                                    OGS_SBI_HTTP_METHOD_GET ", " OGS_SBI_HTTP_METHOD_PATCH ", " OGS_SBI_HTTP_METHOD_DELETE ", " OGS_SBI_HTTP_METHOD_OPTIONS, api, app_meta));
                                    NfServer::populateResponse(response, "", OGS_SBI_HTTP_STATUS_NO_CONTENT);
                                    ogs_assert(true == Open5GSSBIServer::sendResponse(stream, *response));
                                } else {
                                    std::ostringstream err;
                                    err << "Distribution Session [" << ptr_resource1 << "], method [" << method
                                        << "] is not allowed for a Distribution Session";
                                    ogs_error("%s", err.str().c_str());
                                    ogs_assert(true == NfServer::sendError(stream, OGS_SBI_HTTP_STATUS_METHOD_NOT_ALLOWED,
                                                                        2, message, app_meta, api, std::nullopt, err.str(),
                                                                        std::nullopt, std::nullopt, std::nullopt,
                                                                        OGS_SBI_HTTP_METHOD_GET ", " OGS_SBI_HTTP_METHOD_PATCH ", " OGS_SBI_HTTP_METHOD_DELETE ", " OGS_SBI_HTTP_METHOD_OPTIONS));
                                }
                            }
                        } else {
                            /* is .../dist-sessions */
                            /* POST method allowed by TS 29.581 */
                            /* We also include OPTIONS method for RESTful introspection */
                            if (method == OGS_SBI_HTTP_METHOD_POST) {
                                DistributionSession::_apiSessionCreate(stream, message, request, api, app_meta);
                            } else if (method == OGS_SBI_HTTP_METHOD_OPTIONS) {
                                std::shared_ptr<Open5GSSBIResponse> response(NfServer::newResponse(
                                                    std::nullopt, std::nullopt, std::nullopt, std::nullopt, 0,
                                                    OGS_SBI_HTTP_METHOD_POST ", " OGS_SBI_HTTP_METHOD_OPTIONS, api, app_meta));
                                NfServer::populateResponse(response, "", OGS_SBI_HTTP_STATUS_NO_CONTENT);
                                ogs_assert(true == Open5GSSBIServer::sendResponse(stream, *response));
                            } else {
                                std::ostringstream err;
                                err << "Distribution Sessions method [" << method << "] is not allowed for a Distribution Session";
                                ogs_error("%s", err.str().c_str());
                                ogs_assert(true == NfServer::sendError(stream, OGS_SBI_HTTP_STATUS_METHOD_NOT_ALLOWED,
                                                                          2, message, app_meta, api, std::nullopt, err.str(),
                                                                          std::nullopt, std::nullopt, std::nullopt,
                                                                          OGS_SBI_HTTP_METHOD_POST ", " OGS_SBI_HTTP_METHOD_OPTIONS));
                            }
                        }
                    } else {
                        std::ostringstream err;
                        err << "Unknown object type \"" << resource0 << "\" in MBSTF Distribution Session API";
                        ogs_error("%s", err.str().c_str());
                        ogs_assert(true == NfServer::sendError(stream, ProblemCause::RESOURCE_URI_STRUCTURE_NOT_FOUND, 1, message,
                                                            app_meta, api, "Bad request", err.str()));
                    }
                } else {
                    static const char *err = "Missing resource name from URL path";
                    ogs_error("%s", err);
                    ogs_assert(true == NfServer::sendError(stream, ProblemCause::RESOURCE_URI_STRUCTURE_NOT_FOUND, 0, message, app_meta,
                                                std::nullopt, "Missing resource name", err));
                }
            } /* else: should not be reachable unless we've forgotten to implement a whole, recognised, API service name */
            return true;
        }
    case OGS_EVENT_SBI_CLIENT:
        {
            for (auto &[dist_sess_id, dist_sess] : App::self().context()->distributionSessions) {
                for (auto &[subsc_id, subsc] : dist_sess->m_eventSubscriptions) {
                    if (subsc.processClientResponse(event)) return true;
                }
            }
            if (DistributionSessionSubscription::discardFinalNotificationResponse(event)) return true;
            break;
        }
    case LocalEvents::SEND_NOTIFICATION:
        {
            DistributionSessionNotificationEvent dist_event(event);
            /* Looked up here, not held by the event: the session, and the subscription it owns, may have gone since
               the event was pushed (a create that is refused after the session was built destroys it). */
            const auto &dist_session = App::self().context()->findDistributionSession(dist_event.distributionSessionId());
            if (dist_session) {
                try {
                    const auto &subsc = dist_session->getSubscription(dist_event.subscriptionId());
                    ogs_debug("Sending notifications for subscription %s", dist_event.subscriptionId().c_str());
                    subsc.sendNotifications();
                } catch (std::out_of_range &ex) {
                    ogs_debug("No subscription %s to send notifications for: %s", dist_event.subscriptionId().c_str(), ex.what());
                }
            }
            dist_event.releaseEventData();
            return true;
        }
    case LocalEvents::NOTIFICATION_RETRY:
        {
            /* Pushed by a subscription's retry timer (NotificationRetryTimerFunc in
             * DistributionSessionSubscription.cc) once mbstf.notifyRetryDelay has elapsed after a
             * StatusNotify was answered 5xx. The timestamps that notification advanced were already
             * restored when the answer came in, so simply sending again offers the same events.
             * Handled here, off the timer's call stack, for the reason given for SUBSCRIPTION_EXPIRED
             * below. */
            std::unique_ptr<std::pair<std::string, std::string> > retry(
                    reinterpret_cast<std::pair<std::string, std::string>*>(event.sbiData()));
            const auto &dist_session = App::self().context()->findDistributionSession(retry->first);
            if (dist_session) {
                try {
                    dist_session->getSubscription(retry->second).sendNotifications();
                    ogs_debug("Re-offered notification events for subscription %s", retry->second.c_str());
                } catch (std::exception &ex) {
                    /* The subscription has gone since the timer was set, which is not an error: its
                       events went with it. */
                    ogs_debug("No subscription %s to re-offer notification events to: %s",
                              retry->second.c_str(), ex.what());
                }
            }
        }
        return true;

    case LocalEvents::DEACTIVATE_SESSION:
        {
            /* Pushed by requestInactive(); the session may have been deleted since. */
            std::unique_ptr<std::string> dist_session_id(reinterpret_cast<std::string*>(event.sbiData()));
            const auto &dist_session = App::self().context()->findDistributionSession(*dist_session_id);
            if (dist_session) {
                DistSessionState inactive_state;
                inactive_state = DistSessionState::VAL_INACTIVE;
                dist_session->setState(inactive_state);
            }
            return true;
        }
    case LocalEvents::MTK_DELIVERY:
        {
            /* Pushed by the timer of startMtkDelivery(); the session may have been deleted, or have left the ACTIVE state, since. */
            std::unique_ptr<std::string> dist_session_id(reinterpret_cast<std::string*>(event.sbiData()));
            const auto &dist_session = App::self().context()->findDistributionSession(*dist_session_id);
            if (dist_session) dist_session->deliverMtk();
            return true;
        }
    case LocalEvents::INITIAL_DATA_INGESTED:
        {
            /* Pushed by initialDataIngested(); the session may have been deleted since. The event has been reported already, so what is left
               is to go on to the state that was requested while the session waited for the object. */
            std::unique_ptr<std::string> dist_session_id(reinterpret_cast<std::string*>(event.sbiData()));
            const auto &dist_session = App::self().context()->findDistributionSession(*dist_session_id);
            if (dist_session) dist_session->_transitionTo(dist_session->getState().getValue());
            return true;
        }
    case LocalEvents::SUBSCRIPTION_EXPIRED:
        {
            /* Pushed by a subscription's expiry timer (SubscriptionExpiryTimerFunc in
             * DistributionSessionSubscription.cc): its own expiryTime has passed, so remove it.
             * Handled here, off the timer's call stack, so the subscription and the timer that
             * fired can both be destroyed safely as part of the removal. */
            std::unique_ptr<std::pair<std::string, std::string> > expired(
                    reinterpret_cast<std::pair<std::string, std::string>*>(event.sbiData()));
            const auto &dist_session = App::self().context()->findDistributionSession(expired->first);
            if (dist_session) {
                try {
                    dist_session->removeSubscription(expired->second);
                    ogs_debug("Removed subscription %s (expired, or unknown to its receiver) from Distribution Session %s",
                              expired->second.c_str(), expired->first.c_str());
                } catch (std::range_error &ex) {
                    /* already gone, e.g. deleted through the API before the timer fired */
                }
            }
            return true;
        }
    default:
        break;
    }
    return false;
}

const DistSessionState &DistributionSession::getState() const
{
    auto create_req_data = m_createReqData;
    const auto &dist_session = create_req_data->getDistSession();
    const DistSession::DistSessionStateType &dist_sess_state = dist_session->getDistSessionState();

    if (dist_sess_state) {
        return *dist_sess_state;
    }
    static const DistSessionState no_val = DistSessionState();
    return no_val;
}

void DistributionSession::requestInactive()
{
    std::shared_ptr<Open5GSEvent> event(new Open5GSEvent(new ogs_event_t));
    event->ogsEvent()->id = LocalEvents::DEACTIVATE_SESSION;
    event->setSbiData(new std::string(distributionSessionId()));
    try {
        App::self().ogsApp()->pushEvent(event);
    } catch (std::exception &ex) {
        ogs_error("Failed to push DEACTIVATE_SESSION event for Distribution Session %s: %s",
                  distributionSessionId().c_str(), ex.what());
    }
}

void DistributionSession::initialDataIngested()
{
    if (!m_awaitingInitialData.exchange(false)) return;
    /* The ESTABLISHED state is reported as soon as the object is in, and not when the event loop gets to the rest: an ingest that ends with this
       object (a list of one) may take the session to INACTIVE before then, and the state would never have been reported. */
    ogs_info("Distribution Session %s: the initial data of the ingest has arrived, the session is ESTABLISHED", distributionSessionId().c_str());
    _registerEvent(DistributionSessionEvents::DATA_INGEST_SESSION_ESTABLISHED);
    std::shared_ptr<Open5GSEvent> event(new Open5GSEvent(new ogs_event_t));
    event->ogsEvent()->id = LocalEvents::INITIAL_DATA_INGESTED;
    event->setSbiData(new std::string(distributionSessionId()));
    try {
        App::self().ogsApp()->pushEvent(event);
    } catch (std::exception &ex) {
        ogs_error("Failed to push INITIAL_DATA_INGESTED event for Distribution Session %s: %s",
                  distributionSessionId().c_str(), ex.what());
    }
}

DistributionSession &DistributionSession::setState(const DistSessionState &dist_sess_state)
{
    auto create_req_data = m_createReqData;
    auto &dist_session = create_req_data->getDistSession();
    if (dist_sess_state != *dist_session->getDistSessionState()) {
        DistSession::DistSessionStateType new_sess_state(new DistSessionState(dist_sess_state));
        dist_session->setDistSessionState(new_sess_state);
        _transitionTo(dist_sess_state.getValue());
    }
    return *this;
}

const ObjDistributionData::ObjAcquisitionIdsPullType &DistributionSession::getObjectAcquisitionPullUrls() const
{
    std::shared_ptr<CreateReqData> create_req_data = distributionSessionReqData();
    std::shared_ptr<DistSession> dist_session = create_req_data->getDistSession();
    const std::optional<std::shared_ptr<ObjDistributionData> > &object_distribution_data = dist_session->getObjDistributionData();
    if (object_distribution_data.has_value()) {
        std::shared_ptr<ObjDistributionData> object_distribution_data_ptr = object_distribution_data.value();
        return object_distribution_data_ptr->getObjAcquisitionIdsPull();
    } else {
        ogs_error("ObjectDistributionData is not available");
        static const ObjDistributionData::ObjAcquisitionIdsPullType empty_result;
        return empty_result;
    }
}

const SsmPort DistributionSession::getSsmPort() const
{
    const auto &create_req_data = distributionSessionReqData();
    if (!create_req_data) return SsmPort();
    const auto &dist_session = create_req_data->getDistSession();
    if (!dist_session) return SsmPort();
    const auto &up_traffic_flow_info = dist_session->getUpTrafficFlowInfo();
    if (!up_traffic_flow_info || !up_traffic_flow_info.value()) return SsmPort();
    return SsmPort(up_traffic_flow_info.value());
}

uint64_t DistributionSession::getTSI() const
{
    const auto &create_req_data = distributionSessionReqData();
    if (!create_req_data) return 0;
    const auto &dist_session = create_req_data->getDistSession();
    if (!dist_session) return 0;
    const auto &up_traffic_flow_info = dist_session->getUpTrafficFlowInfo();
    if (!up_traffic_flow_info || !up_traffic_flow_info.value()) return 0;
    const auto &tsi = up_traffic_flow_info.value()->getTransportSessionId();
    if (!tsi) return 0;
    return static_cast<uint32_t>(tsi.value());
}

const std::optional<std::shared_ptr<TunnelAddress>> &DistributionSession::getTunnel() const
{
    std::shared_ptr<CreateReqData> create_req_data = distributionSessionReqData();
    std::shared_ptr<DistSession> dist_session = create_req_data->getDistSession();
    return dist_session->getMbUpfTunAddr();
}

std::optional<std::string> DistributionSession::getTunnelAddr() const
{
    std::shared_ptr<CreateReqData> create_req_data = distributionSessionReqData();
    std::shared_ptr<DistSession> dist_session = create_req_data->getDistSession();
    std::optional<std::shared_ptr<TunnelAddress> > mb_upf_tun_addr = dist_session->getMbUpfTunAddr();
    if (mb_upf_tun_addr.has_value()) {
        // A tunnel endpoint that has only an IPv6 address is still a tunnel endpoint: the object methods send through it as the packet methods do.
        // Basis: 3GPP TS 29.571 V19.8.0, clause 5.2.4.22.
        const auto &ipv4_addr = mb_upf_tun_addr.value()->getIpv4Addr();
        if (ipv4_addr) return ipv4_addr;
        const auto &ipv6_addr = mb_upf_tun_addr.value()->getIpv6Addr();
        if (ipv6_addr && ipv6_addr.value()) return *ipv6_addr.value();
    }

    return std::nullopt;
}

in_port_t DistributionSession::getTunnelPortNumber() const
{
    in_port_t port_number = 0;
    std::shared_ptr<CreateReqData> create_req_data = distributionSessionReqData();
    std::shared_ptr<DistSession> dist_session = create_req_data->getDistSession();
    std::optional<std::shared_ptr<TunnelAddress> > mb_upf_tun_addr = dist_session->getMbUpfTunAddr();
    if (mb_upf_tun_addr.has_value()) {
        port_number = static_cast<in_port_t>(mb_upf_tun_addr.value()->getPortNumber());
    }
    return port_number;
}

uint32_t DistributionSession::getRateLimit() const
{
    std::optional<BitRate> mbr = getMbr();

    if (mbr) {
        try {
            return static_cast<uint32_t>(mbr.value().bitRate()/1000.0);
        } catch (const std::invalid_argument &e) {
            throw std::runtime_error("Invalid MBR value");
        } catch (const std::out_of_range &e) {
            throw std::runtime_error("MBR value out of range");
        }
    }

    return 0;
}

std::optional<BitRate> DistributionSession::getMbr() const
{
    std::shared_ptr<CreateReqData> create_req_data = distributionSessionReqData();
    std::shared_ptr<DistSession> dist_session = create_req_data->getDistSession();
    const std::optional<std::string> &mbr = dist_session->getMbr();

    if (mbr) {
        return BitRate(mbr.value());
    }
    return std::nullopt;
}

std::optional<std::shared_ptr<FECConfig>> DistributionSession::getFecInformation() const
{
    std::shared_ptr<CreateReqData> create_req_data = distributionSessionReqData();
    std::shared_ptr<DistSession> dist_session = create_req_data->getDistSession();
    return dist_session->getFecInformation();
}

const std::optional<std::string> &DistributionSession::getObjectIngestBaseUrl() const
{
    std::shared_ptr<CreateReqData> create_req_data = distributionSessionReqData();
    std::shared_ptr<DistSession> dist_session = create_req_data->getDistSession();
    const std::optional<std::shared_ptr<ObjDistributionData> > &object_distribution_data = dist_session->getObjDistributionData();
    if (object_distribution_data.has_value()) {
        std::shared_ptr<ObjDistributionData> object_distribution_data_ptr = object_distribution_data.value();
        return object_distribution_data_ptr->getObjIngestBaseUrl();
    } else {
        ogs_error("ObjectDistributionData is not available");
        static const std::optional<std::string> null_value = std::nullopt;
        return null_value;
    }
}

const std::optional<std::string> &DistributionSession::getObjectRepairIngestBaseUrl() const
{
    static const std::optional<std::string> null_value = std::nullopt;
    const std::shared_ptr<ObjDistributionData> object_distribution_data = get_object_distribution_data(*this);
    return object_distribution_data ? object_distribution_data->getObjRepairIngestBaseUrl() : null_value;
}

const std::string &DistributionSession::getObjectAcquisitionMethod() const
{
    std::shared_ptr<CreateReqData> create_req_data = distributionSessionReqData();
    std::shared_ptr<DistSession> dist_session = create_req_data->getDistSession();
    const std::optional<std::shared_ptr<ObjDistributionData> > &object_distribution_data = dist_session->getObjDistributionData();
    if (object_distribution_data.has_value()) {
        std::shared_ptr<ObjDistributionData> object_distribution_data_ptr = object_distribution_data.value();
        std::shared_ptr< ObjAcquisitionMethod > obj_acquisition_method = object_distribution_data_ptr->getObjAcquisitionMethod();
        return obj_acquisition_method->getString();
    } else {
        ogs_error("ObjectDistributionData is not available");
        static const std::string empty_obj_acquisition_method = std::string();
        return empty_obj_acquisition_method;
    }
}

void DistributionSession::setObjectIngestBaseUrl(std::string ingest_base_url)
{
    const std::shared_ptr<CreateReqData> create_req_data = distributionSessionReqData();
    std::shared_ptr<DistSession> dist_session = create_req_data->getDistSession();
    const std::optional<std::shared_ptr<ObjDistributionData> > &object_distribution_data = dist_session->getObjDistributionData();
    if (object_distribution_data.has_value()) {
        std::shared_ptr<ObjDistributionData> object_distribution_data_ptr = object_distribution_data.value();
        const std::optional<std::string> &base_url = ingest_base_url.empty() ? std::nullopt : std::optional<std::string>(ingest_base_url);
        object_distribution_data_ptr->setObjIngestBaseUrl(base_url);
    } else {
        ogs_error("ObjectDistributionData is not available");
    }
}

const std::optional<std::string> &DistributionSession::getObjectAcquisitionPushId() const
{
    std::shared_ptr<CreateReqData> create_req_data = distributionSessionReqData();
    std::shared_ptr<DistSession> dist_session = create_req_data->getDistSession();
    const std::optional<std::shared_ptr<ObjDistributionData> > &object_distribution_data = dist_session->getObjDistributionData();
    if (object_distribution_data.has_value()) {
        std::shared_ptr<ObjDistributionData> object_distribution_data_ptr = object_distribution_data.value();
        return object_distribution_data_ptr->getObjAcquisitionIdPush();
    } else {
        ogs_error("ObjectDistributionData is not available");
        static const std::optional<std::string> null_value = std::nullopt;
        return null_value;
    }
}

bool DistributionSession::setObjectAcquisitionIdPush(std::optional<std::string> &id) {
    std::shared_ptr<ObjDistributionData> object_distribution_data = get_object_distribution_data(*this);
    if (object_distribution_data) {
        return object_distribution_data->setObjAcquisitionIdPush(id);
    } else {
        ogs_error("ObjectDistributionData is not available");
        return false;
    }
    return false;

}

const std::string &DistributionSession::getObjectDistributionOperatingMode() const
{
    std::shared_ptr<ObjDistributionData> object_distribution_data = get_object_distribution_data(*this);
    if (object_distribution_data) {
        std::shared_ptr< ObjDistributionOperatingMode > operating_mode = object_distribution_data->getObjDistributionOperatingMode();
        return operating_mode->getString();
    } else {
        ogs_error("ObjectDistributionData is not available");
        static std::string emptyObjAcquisitionMethod = std::string();
        return emptyObjAcquisitionMethod;
    }
}

const std::optional<std::string> &DistributionSession::objectDistributionBaseUrl() const
{
    std::shared_ptr<CreateReqData> create_req_data = distributionSessionReqData();
    std::shared_ptr<DistSession> dist_session = create_req_data->getDistSession();
    const std::optional<std::shared_ptr<ObjDistributionData> > &object_distribution_data = dist_session->getObjDistributionData();
    if (object_distribution_data.has_value()) {
        std::shared_ptr<ObjDistributionData> object_distribution_data_ptr = object_distribution_data.value();
        return object_distribution_data_ptr->getObjDistributionBaseUrl();
    } else {
        ogs_error("ObjectDistributionData is not available");
        static const std::optional<std::string> null_value = std::nullopt;
        return null_value;
    }
}

const std::string &DistributionSession::addSubscription(const std::shared_ptr<DistSessionSubscription> &dist_session_susbc)
{
    DistributionSessionSubscription subsc(weak_from_this(), dist_session_susbc);
    auto it = m_eventSubscriptions.emplace(subsc.subscriptionId(), std::move(subsc)).first;
    return it->first;
}

const std::string &DistributionSession::addSubscription(CJson &json, bool as_request)
{
    std::shared_ptr<StatusSubscribeReqData> subsc_req(new StatusSubscribeReqData(json, as_request));
    return addSubscription(subsc_req->getSubscription());
}

const DistributionSessionSubscription &DistributionSession::getSubscription(const std::string &subscription_id) const
{
    auto it = m_eventSubscriptions.find(subscription_id);
    if (it == m_eventSubscriptions.end()) throw std::out_of_range("No such DistSession subscription Id");
    return it->second;
}

void DistributionSession::updateSubscription(const std::string &subscription_id, CJson &json, bool as_request)
{
    auto it = m_eventSubscriptions.find(subscription_id);
    if (it == m_eventSubscriptions.end()) {
        throw std::range_error("No such subscription");
    }
    it->second.update(json, as_request);
}

void DistributionSession::removeSubscription(const std::string &subscription_id)
{
    auto it = m_eventSubscriptions.find(subscription_id);
    if (it == m_eventSubscriptions.end()) {
        throw std::range_error("No such subscription");
    }
    m_eventSubscriptions.erase(it);
}

DistributionSession &DistributionSession::distributionSessionReqData(const std::shared_ptr<CreateReqData> &new_create_req_data)
{
    ModelParamsException ex("Invalid DistSession change", "CreateReqData", std::string(), ProblemCause::INVALID_MSG_FORMAT);
    /* The instructions that change an IE which may not be changed are refused as such, with their own cause and status.
       Basis: 3GPP TS 29.500 V19.7.1, clause 5.2.7.2. */
    ModelParamsException not_allowed("Invalid DistSession change", "CreateReqData", std::string(), ProblemCause::MODIFICATION_NOT_ALLOWED);

    /* Check changes comply with valid operation */
    auto old_create_req_data = distributionSessionReqData();
    auto old_dist_session = old_create_req_data->getDistSession();
    auto new_dist_session = new_create_req_data->getDistSession();
    if (new_dist_session->getDistSessionId() != old_dist_session->getDistSessionId()) {
        not_allowed.addInvalidParameter("distSession.distSessionId", "Cannot change distSessionId");
    }
    auto old_obj_distribution_data = old_dist_session->getObjDistributionData();
    auto new_obj_distribution_data = new_dist_session->getObjDistributionData();
    if (!old_obj_distribution_data != !new_obj_distribution_data) {
        not_allowed.addInvalidParameter("distSession.objDistributionData.objDistributionOperatingMode",
                                "Cannot remove objDistributionOperatingMode");
    } else if (old_obj_distribution_data &&
        *new_obj_distribution_data.value()->getObjDistributionOperatingMode() !=
                *old_obj_distribution_data.value()->getObjDistributionOperatingMode()) {
        not_allowed.addInvalidParameter("distSession.objDistributionData.objDistributionOperatingMode",
                                std::format("Cannot change objDistributionOperatingMode ({} != {})", new_obj_distribution_data.value()->getObjDistributionOperatingMode()->getString(), old_obj_distribution_data.value()->getObjDistributionOperatingMode()->getString()));
    }

    /* The source address of the Application Provider's tunnel is reserved, and on the shared packet ingest port keys the
       session's packets, when the session is created. TS 29.581 V18.6.0 table 6.1.6.2.14-1, afEgressTunAddr: "This shall
       be present only in the Create request over the Nmb2, Nmb10 and Nmb5 interfaces." A change is therefore refused,
       rather than left unreserved or clashing with another session's. */
    auto af_egress_tun_addr = [](const std::shared_ptr<DistSession> &dist_session) -> std::string {
        const auto &pkt_distr_data = dist_session->getPktDistributionData();
        if (!pkt_distr_data || !pkt_distr_data.value()) return std::string();
        const auto &ingest_addr = pkt_distr_data.value()->getMbStfIngestAddr();
        if (!ingest_addr || !ingest_addr->getAfEgressTunAddr()) return std::string();
        return ingest_addr->getAfEgressTunAddr().value()->toJSON(true).serialise();
    };
    if (af_egress_tun_addr(new_dist_session) != af_egress_tun_addr(old_dist_session)) {
        not_allowed.addInvalidParameter("distSession.pktDistributionData.mbStfIngestAddr.afEgressTunAddr",
                                "Cannot change afEgressTunAddr: it is given only when the session is created");
    }

    /* What the session reserves and how it ingests is set up when it is created: the operating mode and ingest method
       decide whether a source address was reserved at all (afEgressTunAddr applies only to PACKET_FORWARD_ONLY and to
       PACKET_PROXY with UNICAST ingest, table 6.1.6.2.14-1), so changing either would leave a session with no
       reservation, or a reservation it no longer uses. No clause says which attributes an update may change; as for
       objDistributionOperatingMode above, these are refused. */
    auto packet_mode = [](const std::shared_ptr<DistSession> &dist_session) -> std::string {
        const auto &pkt_distr_data = dist_session->getPktDistributionData();
        if (!pkt_distr_data || !pkt_distr_data.value()) return std::string();
        std::string result(pkt_distr_data.value()->getPktDistributionOperatingMode()->getString());
        const auto &ingest_method = pkt_distr_data.value()->getPktIngestMethod();
        if (ingest_method) result += "/" + ingest_method.value()->getString();
        return result;
    };
    if (packet_mode(new_dist_session) != packet_mode(old_dist_session)) {
        not_allowed.addInvalidParameter("distSession.pktDistributionData",
                                "Cannot change pktDistributionOperatingMode or pktIngestMethod ('" + packet_mode(new_dist_session) +
                                "' != '" + packet_mode(old_dist_session) + "')");
    }

    /* The checks made when a packet session is created also hold for what an update leaves it as: a change that removes
       what they require, such as the srcIpAddr of a PACKET_PROXY session (TS 29.581 V18.6.0 table 6.1.6.2.13-1,
       srcIpAddr: "An implementation complying with this version of the specification shall include this IE for any
       operating mode other than"), is refused. */
    if (new_dist_session->getPktDistributionData()) {
        try {
            _validate(new_dist_session);
        } catch (ModelException &err) {
            ex.addInvalidParameter(err.parameter, err.what());
        }
    }

    try {
        _refuseFecOnPacketSession(new_dist_session);
    } catch (ModelException &err) {
        ex.addInvalidParameter(err.parameter, err.what());
    }

    try {
        _refuseDistributionBaseUrlWithoutIngestBaseUrl(new_dist_session);
    } catch (ModelException &err) {
        ex.addInvalidParameter(err.parameter, err.what());
    }

    try {
        _refuseUnusableRepairBaseUrls(new_dist_session);
    } catch (ModelException &err) {
        ex.addInvalidParameter(err.parameter, err.what());
    }

    /* The MBSTF assigns the Object repair exposure base URL, so an update can take it away but not give it another value.
       Basis: 3GPP TS 26.502 V19.6.0, clause 4.5.6. */
    if (new_obj_distribution_data && new_obj_distribution_data.value()->getObjRepairExpBaseUrl() &&
        (!old_obj_distribution_data ||
         new_obj_distribution_data.value()->getObjRepairExpBaseUrl() != old_obj_distribution_data.value()->getObjRepairExpBaseUrl())) {
        not_allowed.addInvalidParameter("distSession.objDistributionData.objRepairExpBaseUrl",
                               "Cannot change objRepairExpBaseUrl: it is assigned by the MBSTF");
    }

    /* upTrafficFlowInfo (transportSessionId, destination address and port) names the FLUTE session that has been
       announced for this Distribution Session. TS 29.581 V19.3.0 gives it only "Write-Only: true" and no clause says
       whether an update may change it; as for objDistributionOperatingMode above, a change is refused rather than
       applied to a session that is running. */
    auto old_up_traffic_flow_info = old_dist_session->getUpTrafficFlowInfo();
    auto new_up_traffic_flow_info = new_dist_session->getUpTrafficFlowInfo();
    if (!old_up_traffic_flow_info != !new_up_traffic_flow_info) {
        not_allowed.addInvalidParameter("distSession.upTrafficFlowInfo", "Cannot add or remove upTrafficFlowInfo");
    } else if (old_up_traffic_flow_info &&
               *new_up_traffic_flow_info.value() != *old_up_traffic_flow_info.value()) {
        not_allowed.addInvalidParameter("distSession.upTrafficFlowInfo",
                                "Cannot change upTrafficFlowInfo (transportSessionId/destIpAddr/portNumber) once set");
    }

    /* If errors then report them: the instruction that changes an IE which may not be changed first, it is what the request is refused for */
    if (!not_allowed.invalidParams.empty()) {
        throw not_allowed;
    }
    if (!ex.invalidParams.empty()) {
        throw ex;
    }

    /* New CreateReqData is valid, replace old one */
    m_createReqData = new_create_req_data;
    if (m_controller) {
        try {
            m_controller->validateUpdate();
        } catch (ModelException &err) {
            m_createReqData = old_create_req_data;
            ex.addInvalidParameter(err.parameter, err.what());
            throw ex;
        }
    }

    /* Make sure we are in the right state */
    //const auto &old_state = old_dist_session->getDistSessionState();
    const auto &new_state = new_dist_session->getDistSessionState();
    auto new_state_enum = new_state->getValue();
    if (new_state_enum == DistSessionState::VAL_INACTIVE || new_state_enum == DistSessionState::VAL_DEACTIVATING) {
        /* If you request deactivating or inactive, make sure no more files are packaged */
        m_controller->flushPackagerQueue();
    }
    try {
        _transitionTo(new_state_enum);
    } catch (std::runtime_error &exc) {
        // bad state transition
        ex.addInvalidParameter("distSession.distSessionState", exc.what());
        throw ex;
    }

    /* The new values take effect on the running session.
       TS 29.581 V18.6.0 clause 5.2.2.3.1: "The Update service operation shall be used to update an existing MBS Distribution Session within the MBSTF"
       A state change already rebuilds the inputs (the input states make new ingesters), so then only
       the output is reconfigured, since activateOutput() reuses an existing packager as it is;
       reconfiguring everything as well would rebuild the inputs twice. A change that keeps the state
       rebuilds nothing, so everything is reconfigured. Compared in the request view so write-only
       attributes such as mbr count. */
    DistSession old_with_new_state(*old_dist_session);
    old_with_new_state.setDistSessionState(new_dist_session->getDistSessionState());
    if (m_controller && old_with_new_state.toJSON(true).serialise() != new_dist_session->toJSON(true).serialise()) {
        if (new_state_enum == old_dist_session->getDistSessionState()->getValue()) {
            m_controller->reconfigure();
        } else {
            m_controller->reconfigureOutput();
        }
    }

    /* Update the last-used and hash values to reflect the new CreateReqData */
    _setLastUsed();
    _setHash();

    return *this;
}

void DistributionSession::haveEmptyQueue()
{
    _haveEmptyQueue();
}

void DistributionSession::reportReleased()
{
    /* Deleting a session releases it, and the queued notification would find the session gone (it is looked up by id
       when handled), so it is sent here. Not reported again for a session already deactivated. */
    const auto &activated = m_eventTimestamps.sessionActivated;
    const auto &deactivated = m_eventTimestamps.sessionDeactivated;
    if (!activated || (deactivated && !(deactivated.value() < activated.value()))) return;
    m_eventTimestamps.registerEvent(DistributionSessionEvents::SESSION_DEACTIVATED);
    for (auto &[subsc_id, subsc] : m_eventSubscriptions) {
        subsc.sendFinalNotifications();
    }
}

/**** private: ****/

DistributionSession::InitStateAction DistributionSession::Action::initState()
{
    return DistributionSession::InitStateAction();
}

DistributionSession::StateTransitionAction DistributionSession::Action::stateTransition(reftools::mbstf::DistSessionState::Enum new_state)
{
    return DistributionSession::StateTransitionAction(new_state);
}

DistributionSession::EmptyQueueAction DistributionSession::Action::emptyQueue()
{
    return DistributionSession::EmptyQueueAction();
}

void DistributionSession::_transitionTo(DistSessionState::Enum new_state)
{
    auto act = Action::stateTransition(new_state);
    m_currentStateFunction(act);
}

void DistributionSession::_changeState(void (DistributionSession::*f)(const DistributionSession::Action &action))
{
    m_currentStateFunction = std::bind(f, this, std::placeholders::_1);
    m_currentStateFunction(Action::initState());
}

void DistributionSession::_haveEmptyQueue()
{
    m_currentStateFunction(Action::emptyQueue());
}

void DistributionSession::_constructedState(const DistributionSession::Action &action)
{
    switch (action.getType()) {
    case Action::STATE_TRANSITION:
        {
            auto state_trans_act = dynamic_cast<const StateTransitionAction&>(action);
            switch (state_trans_act.newState()) {
            case DistSessionState::VAL_INACTIVE:
            case DistSessionState::VAL_ESTABLISHED:
            case DistSessionState::VAL_ACTIVE:
            case DistSessionState::VAL_DEACTIVATING:
                /* start transition to initial configured state */
                _changeState(&DistributionSession::_inactiveState);
                break;
            default:
                throw std::runtime_error("Request for unhandled state in DistSession");
            }
        }
        break;
    default:
        break;
    }
}

void DistributionSession::_inactiveState(const DistributionSession::Action &action)
{
    switch (action.getType()) {
    case Action::INIT_STATE:
        ogs_debug("DistributionSession(%p) entering INACTIVE state", this);
        m_awaitingInitialData = false;
        m_controller->establishInactiveInputs();
        _registerEvent(DistributionSessionEvents::SESSION_DEACTIVATED);
        /* if we are not at the desired state, transition to the next */
        if (getState().getValue() != DistSessionState::VAL_INACTIVE) _changeState(&DistributionSession::_establishedState);
        break;
    case Action::STATE_TRANSITION:
        {
            auto state_trans_act = dynamic_cast<const StateTransitionAction&>(action);
            switch (state_trans_act.newState()) {
            case DistSessionState::VAL_INACTIVE:
                break;
            case DistSessionState::VAL_ESTABLISHED:
            case DistSessionState::VAL_ACTIVE:
                _changeState(&DistributionSession::_establishedState);
                break;
            case DistSessionState::VAL_DEACTIVATING:
                throw std::runtime_error("Invalid state transition from INACTIVE to DEACTIVATING in DistSession");
            default:
                throw std::runtime_error("Request for unhandled state in DistSession");
            }
        }
        break;
    default:
        break;
    }
}

void DistributionSession::_establishedState(const DistributionSession::Action &action)
{
    switch (action.getType()) {
    case Action::INIT_STATE:
        ogs_debug("DistributionSession(%p) entering ESTABLISHED state", this);
        {
            /* Success of the establishment may require the ingest of an initial object, so the state is not reported until the data is in.
               Basis: 3GPP TS 26.502 V19.6.0, clause 5.3. Decided before the ingest starts, which can end before establishActiveInputs() returns. */
            const bool await_initial_data = m_controller->requiresInitialData();
            m_awaitingInitialData = await_initial_data;
            m_controller->establishActiveInputs();
            if (await_initial_data) {
                /* Reported, and the requested state taken up, by initialDataIngested(). A failed ingest of the object takes the session back to INACTIVE. */
                break;
            }
        }
        _registerEvent(DistributionSessionEvents::DATA_INGEST_SESSION_ESTABLISHED);
        if (getState().getValue() != DistSessionState::VAL_ESTABLISHED) _changeState(&DistributionSession::_activeState);
        break;
    case Action::STATE_TRANSITION:
        {
            auto state_trans_act = dynamic_cast<const StateTransitionAction&>(action);
            switch (state_trans_act.newState()) {
            case DistSessionState::VAL_INACTIVE:
                /* Shutdown PullIngesters */
                _changeState(&DistributionSession::_inactiveState);
                break;
            case DistSessionState::VAL_ESTABLISHED:
                break;
            case DistSessionState::VAL_ACTIVE:
                /* Not before the session has been reported ESTABLISHED: initialDataIngested() takes it up from there. */
                if (m_awaitingInitialData) break;
                /* Start ObjectPackager */
                _changeState(&DistributionSession::_activeState);
                break;
            case DistSessionState::VAL_DEACTIVATING:
                throw std::runtime_error("Invalid state transition from ESTABLISHED to DEACTIVATING in DistSession");
            default:
                throw std::runtime_error("Request for unhandled state in DistSession");
            }
        }
        break;
    default:
        break;
    }
}

void DistributionSession::_activeState(const DistributionSession::Action &action)
{
    switch (action.getType()) {
    case Action::INIT_STATE:
        ogs_debug("DistributionSession(%p) entering ACTIVE state", this);
        m_controller->activateOutput();
        startMtkDelivery();
        _registerEvent(DistributionSessionEvents::SESSION_ACTIVATED);
        /* if we are not at the desired state, transition to the next */
        if (getState().getValue() != DistSessionState::VAL_ACTIVE) _changeState(&DistributionSession::_deactivatingState);
        break;
    case Action::STATE_TRANSITION:
        {
            auto state_trans_act = dynamic_cast<const StateTransitionAction&>(action);
            switch (state_trans_act.newState()) {
            case DistSessionState::VAL_DEACTIVATING:
            case DistSessionState::VAL_INACTIVE:
                _changeState(&DistributionSession::_deactivatingState);
                break;
            case DistSessionState::VAL_ESTABLISHED:
                throw std::runtime_error("Invalid state transition from ACTIVE to ESTABLISHED in DistSession");
            case DistSessionState::VAL_ACTIVE:
                break;
            default:
                throw std::runtime_error("Request for unhandled state in DistSession");
            }
        }
        break;
    default:
        break;
    }
}

void DistributionSession::_deactivatingState(const DistributionSession::Action &action)
{
    switch (action.getType()) {
    case Action::INIT_STATE:
        ogs_debug("DistributionSession(%p) entering DEACTIVATING state", this);
        stopMtkDelivery();
        m_controller->deactivateOutput();
        break;
    case Action::EMPTY_QUEUE:
        _registerEvent(DistributionSessionEvents::DATA_INGEST_SESSION_TERMINATED);
        /* once we've deactivated everything, always go to inactive state */
        if (getState().getValue() == DistSessionState::VAL_DEACTIVATING) {
            DistSessionState next_state;
            next_state = DistSessionState::VAL_INACTIVE;
            setState(next_state);
        } else {
            _changeState(&DistributionSession::_inactiveState);
        }
        break;
    case Action::STATE_TRANSITION:
        {
            auto state_trans_act = dynamic_cast<const StateTransitionAction&>(action);
            switch (state_trans_act.newState()) {
            case DistSessionState::VAL_INACTIVE:
                ogs_debug("Change to INACTIVE will happen once deactivation process is complete");
                break;
            case DistSessionState::VAL_ESTABLISHED:
            case DistSessionState::VAL_ACTIVE:
            case DistSessionState::VAL_DEACTIVATING:
                break;
            default:
                throw std::runtime_error("Request for unhandled state in DistSession");
            }
        }
        break;
    default:
        break;
    }
}

void DistributionSession::_setLastUsed()
{
    m_lastUsed = std::chrono::system_clock::now();
}

void DistributionSession::_setHash()
{
    std::string json_str(m_createReqData->toJSON(true).serialise());
    m_hash = calculate_hash(std::vector<std::string::value_type>(json_str.begin(), json_str.end()));
}

void DistributionSession::_registerEvent(DistributionSessionEvents::EventTypeBitMask event_type)
{
    m_eventTimestamps.registerEvent(event_type);
    _sendSubscriptionNotifications();
}

void DistributionSession::_sendSubscriptionNotifications()
{
    for (auto &[subsc_id, subsc] : m_eventSubscriptions) {
        subsc.pushNotificationsEvent(m_distributionSessionId);
    }
}

void DistributionSession::_apiSessionCreate(Open5GSSBIStream &stream, Open5GSSBIMessage &message, Open5GSSBIRequest &request,
                           const std::optional<NfServer::InterfaceMetadata> &api,
                           const NfServer::AppMetadata &app_meta)
{
    /* static method */
    /* The MBSTF that holds as many resources as it is set to hold takes no more, whatever the kind.
       Basis: 3GPP TS 29.500 V19.7.1, clause 6.4.2.1. */
    if (AdmissionControl::resourceLimitReached(resourcesHeld())) {
        static const char *err = "The MBSTF holds as many resources as it is set to hold";
        ogs_error("%s", err);
        ogs_assert(true == NfServer::sendError(stream, ProblemCause::NF_CONGESTION, 1, message, app_meta, api,
                                                "Service Unavailable", err, std::nullopt, std::nullopt, std::nullopt, std::nullopt,
                                                AdmissionControl::retryAfter()));
        return;
    }
    /* The MBSTF that holds as many Distribution Sessions as it is set to hold takes no more.
       Basis: 3GPP TS 29.500 V19.7.1, clause 6.4.2.1. */
    if (AdmissionControl::sessionLimitReached(App::self().context()->distributionSessions.size())) {
        static const char *err = "The MBSTF holds as many Distribution Sessions as it is set to hold";
        ogs_error("%s", err);
        ogs_assert(true == NfServer::sendError(stream, ProblemCause::NF_SERVICE_CONGESTION, 1, message, app_meta, api,
                                                "Service Unavailable", err, std::nullopt, std::nullopt, std::nullopt, std::nullopt,
                                                AdmissionControl::retryAfter()));
        return;
    }
    /* A body in a coding this NF cannot decode is refused before it is read, so the
       encoded octets never reach the JSON parser and get blamed on the document. */
    if (NfServer::refuseUnsupportedContentCoding(request, stream, 1, message, app_meta, api)) return;
    if (request.headerValue(OGS_SBI_CONTENT_TYPE, std::string()) != "application/json") {
        /* TS 29.500 V18.10.0 table 5.2.7.1-1 marks 415 mandatory for POST. Its table 5.2.7.2-1
           defines no named cause for 415, so the numeric status is constructed directly here,
           the same pattern this file already uses for 405 and 501; ProblemCause::INVALID_MSG_FORMAT
           would answer 400, which is a different condition. */
        ogs_assert(true == NfServer::sendError(stream, OGS_SBI_HTTP_STATUS_UNSUPPORTED_MEDIA_TYPE, 1, message, app_meta, api,
                                                "Unsupported Media Type", "Expected content type: application/json"));
        return;
    }
    if (request_too_large(request, stream, 1, message, app_meta, api)) return;

    CJson distSession(CJson::Null);
    try {
        distSession = CJson::parse(request.content());
    } catch (ModelException &ex) {
        send_model_error(ex, stream, 1, message, app_meta, api, "Bad Request",
                         "Unable to parse MBSTF Distribution Session as JSON");
        return;
    } catch (std::exception &ex) {
        static const char *err = "Unable to parse MBSTF Distribution Session as JSON.";
        ogs_error("%s", err);
        ogs_assert(true == NfServer::sendError(stream, ProblemCause::INVALID_MSG_FORMAT, 1, message, app_meta, api,
                                                "Bad MBSTF Distribution Session", err));
        return;
    }

    {
        std::string txt(distSession.serialise());
        ogs_debug("Request Parsed JSON: %s", txt.c_str());
    }

    std::shared_ptr<DistributionSession> distributionSession;
    try {
        distributionSession.reset(new DistributionSession(distSession, true));

        /* check this isn't a duplicate */
        const auto &existing = App::self().context()->findDistributionSession(distributionSession->distributionSessionId());
        if (existing) {
            throw ModelException("MBSTF Distribution Session already exists", "DistributionSession", "distSessionId", ProblemCause::MANDATORY_IE_INCORRECT);
        }

        /* If a subscription came with the create request, add the subscription */
        const auto &dist_session = distributionSession->distributionSessionReqData()->getDistSession();
        const auto &opt_subsc = dist_session->getDistSessionSubscription();
        std::string subsc_id;
        if (opt_subsc) {
            subsc_id = distributionSession->addSubscription(opt_subsc.value());
            distributionSession->m_subscriptionLocation = NfServer::resourceUri(stream, message,
                            {"dist-sessions", distributionSession->distributionSessionId(), "subscriptions", subsc_id});
        }
    } catch (ModelException &err) {
        send_model_error(err, stream, 1, message, app_meta, api, "Bad Request",
                            "Error while populating MBSTF Distribution Session");
        return;
    } catch (std::exception &err) {
        char *error = ogs_msprintf("Error while populating MBSTF Distribution Session: %s", err.what());
        ogs_error("%s", error);
        ogs_assert(true == NfServer::sendError(stream, ProblemCause::INVALID_MSG_FORMAT, 1, message, app_meta, api,
                                                "Bad Request", error));
        ogs_free(error);
        return;
    }

    try {
        distributionSession->m_controller.reset(ControllerFactory::makeController(*distributionSession));
        if (!distributionSession->m_controller) {
            const std::string &mode = distributionSession->getObjectDistributionOperatingMode();
            char *error = ogs_msprintf("No handler found for objDistributionOperatingMode [%s]", mode.c_str());
            ogs_error("%s", error);
            ogs_assert(true == NfServer::sendError(stream, OGS_SBI_HTTP_STATUS_NOT_IMPLEMENTED, 1, message, app_meta, api,
                                                    "Not Implemented", error));
            ogs_free(error);
            return;
        }
    } catch (ModelException &err) {
        send_model_error(err, stream, 1, message, app_meta, api, "Bad Request",
                            "Error while populating MBSTF Distribution Session");
        return;
    } catch (std::exception &err) {
        ogs_error("Error while populating MBSTF Distribution Session: %s", err.what());
        char *error = ogs_msprintf("Invalid ObjDistributionData or PktDistributionData parameters [%s]", err.what());
        ogs_error("%s", error);
        ogs_assert(true == NfServer::sendError(stream, ProblemCause::INVALID_MSG_FORMAT, 1, message, app_meta, api,
                                                "Invalid ObjDistributionData  or PktDistributionData parameters", error));
        ogs_free(error);
        return;
    }

    distributionSession->_transitionTo(distributionSession->getState().getValue());
    App::self().context()->addDistributionSession(distributionSession);

    // Subscribe to Events from the Controller - to be forwarded to DistributionSessionSubscriptions
    distributionSession->subscribeTo({ObjectIngester::IngestFailedEvent::event_name, ObjectPackager::PackagingFailedEvent::event_name}, *distributionSession->m_controller);
    /* A push ingest server that could not start was announced before the subscription above
       existed and never reached this session, so it is recorded here. The session cannot start
       without it, which is a service management failure, not a failed ingest of data.
       TS 29.581 V18.6.0 clause 5.2.2.8.1, step 1: "report a SERVICE_MANAGEMENT_FAILURE event when the MBS distribution session failed to start." */
    if (distributionSession->m_controller->ingestFailedDuringSetUp()) {
        distributionSession->m_eventTimestamps.registerEvent(DistributionSessionEvents::SERVICE_MANAGEMENT_FAILURE);
    }
    distributionSession->_sendSubscriptionNotifications();

    CJson create_rsp_data_json(distributionSession->json(false, true));
    std::string body(create_rsp_data_json.serialise());
    ogs_debug("Response Parsed JSON: %s", body.c_str());
    std::string location = NfServer::resourceUri(stream, message,
                            {"dist-sessions", distributionSession->distributionSessionId()});
    std::optional<std::string> content_type;
    if (!body.empty()) {
        content_type = "application/json";
    }
    std::shared_ptr<Open5GSSBIResponse> response(NfServer::newResponse(location, content_type, distributionSession->generated(),
                                                                        distributionSession->hash().c_str(),
                                                                        App::self().context()->cacheControl.distMaxAge,
                                                                        std::nullopt, api, app_meta));
    ogs_assert(response);
    NfServer::populateResponse(response, body, OGS_SBI_HTTP_STATUS_CREATED);
    ogs_assert(true == Open5GSSBIServer::sendResponse(stream, *response));
}

void DistributionSession::_apiSessionDelete(Open5GSSBIStream &stream, Open5GSSBIMessage &message, Open5GSSBIRequest &request,
                           const std::optional<NfServer::InterfaceMetadata> &api,
                           const NfServer::AppMetadata &app_meta)
{
    try {
        reportReleased();
        App::self().context()->deleteDistributionSession(distributionSessionId());
        std::shared_ptr<Open5GSSBIResponse> response(NfServer::newResponse(std::nullopt, std::nullopt, std::nullopt,
                                                                            std::nullopt, 0, std::nullopt, api, app_meta));
        NfServer::populateResponse(response, "", OGS_SBI_HTTP_STATUS_NO_CONTENT);
        ogs_assert(true == Open5GSSBIServer::sendResponse(stream, *response));
    } catch (const std::out_of_range &e) {
        std::ostringstream err;
        err << "MBSTF Distribution Session [" << distributionSessionId() << "] does not exist.";
        ogs_error("%s", err.str().c_str());

        static const std::string param("{sessionId}");
        std::ostringstream reason;
        reason << "Invalid MBSTF Distribution Session identifier [" << distributionSessionId() << "]";
        std::map<std::string, std::string> invalid_params(NfServer::makeInvalidParams(param, reason.str()));

        ogs_assert(true == NfServer::sendError(stream, ProblemCause::SUBSCRIPTION_NOT_FOUND, 2, message, app_meta, api,
                                                "MBSTF Distribution Session not found", err.str(), std::nullopt, invalid_params));
    }
}

void DistributionSession::_apiSessionPatch(Open5GSSBIStream &stream, Open5GSSBIMessage &message, Open5GSSBIRequest &request,
                          const std::optional<NfServer::InterfaceMetadata> &api,
                          const NfServer::AppMetadata &app_meta)
{
    /* A body in a coding this NF cannot decode is refused before it is read, so the
       encoded octets never reach the JSON parser and get blamed on the document. */
    if (NfServer::refuseUnsupportedContentCoding(request, stream, 2, message, app_meta, api)) return;
    /* TS 29.500 V18.10.0 table 5.2.7.1-1 marks 415 mandatory for PATCH, and clause 5.2.7.2 has the
       refusal carry Accept-Patch. This API's patch document is a JSON Patch, an array of PatchItem
       signalled by application/json-patch+json, and not the JSON Merge Patch the MBSF's own APIs
       take: the two differ, so the name of the media type comes from one place rather than being
       described in a comment. */
    if (NfServer::refuseUnsupportedPatchDocument(request, stream, 2, message, app_meta, api)) return;
    if (request_too_large(request, stream, 2, message, app_meta, api)) return;

    /* parse body */
    CJson patch_json(CJson::newNull());
    try {
        patch_json = CJson::parse(request.content());
    } catch (ModelException &err) {
        send_model_error(err, stream, 2, message, app_meta, api, "Message body is not valid JSON",
                            "MBSTF Distribution Session patch not valid JSON");
        return;
    }

    /* The body of the PATCH is the array(PatchItem) of the table of the request body, with the cardinality 1..N: an empty array holds no change to make, and
       one PatchItem that is not in an array is not the data structure that the table gives, so neither is served.
       Basis: 3GPP TS 29.581 V19.3.0, clause 6.1.3.3.3.1, table 6.1.3.3.3.1-2, and 3GPP TS 29.500 V19.7.1, clause 5.2.7.2. */
    if (!patch_json.isArray() || patch_json.arraySize() == 0) {
        send_model_error(ModelException("The body of a PATCH is an array of one or more PatchItem", "DistributionSession", "patch",
                                        ProblemCause::INVALID_MSG_FORMAT),
                         stream, 2, message, app_meta, api, "Invalid JSON Patch", "MBSTF Distribution Session patch is not an array of PatchItem");
        return;
    }

    /* Apply patch.

       The JSON Pointers in the patch address this resource's own representation, which
       TS 29.581 V18.6.0 (TS29581_Nmbstf_DistSession.yaml) gives as DistSession for both the
       PATCH and the GET on /dist-sessions/{distSessionRef}; CreateReqData is the request body
       of the collection POST only.  So a peer sends "/distSessionState", not
       "/distSession/distSessionState", and the patch is applied to the DistSession that
       CreateReqData holds rather than to CreateReqData itself.  The enclosing CreateReqData is
       then rebuilt around the patched DistSession, since that is what this object stores. */
    auto old_req_data = distributionSessionReqData();
    std::shared_ptr<reftools::mbstf::CreateReqData> new_dist_sess{};
    try {
        std::shared_ptr<DistSession> patched_sess(old_req_data->getDistSession()->newWithJSONPatches(patch_json));
        new_dist_sess.reset(new reftools::mbstf::CreateReqData(*old_req_data));
        new_dist_sess->setDistSession(patched_sess);
    } catch (ModelException &err) {
        send_model_error(err, stream, 2, message, app_meta, api, "Unable to apply JSON Patch",
                            "MBSTF Distribution Session patch failed to apply");
        return;
    }

    /* New state is valid, replace old DistSession */
    try {
        distributionSessionReqData(new_dist_sess);
    } catch (ModelParamsException &ex) {
        ogs_error("%s", ex.what());
        send_model_params_error(ex, stream, 2, message, app_meta, api, "Invalid JSON Patch", "MBSTF Distribution Session patch");
        return;
    }

    /* The update succeeded: the 204 or the 200 with the representation, as the setting and the Prefer header field of the request say.
       Basis: 3GPP TS 29.581 V19.3.0, clause 5.2.2.3.1. */
    const updateresponse::Answer answer(updateresponse::answer(App::self().context()->updateResponseStyle, request.headerValue("Prefer", std::string())));
    std::string body;
    if (answer.withContent) {
        CJson rsp_json = distSessionJson();
        body = rsp_json.serialise();
    }
    ogs_debug("Generated JSON: %s", body.c_str());
    std::optional<std::string> rsp_content_type;
    if (!body.empty()) {
        rsp_content_type = "application/json";
    }
    std::shared_ptr<Open5GSSBIResponse> response(NfServer::newResponse(NfServer::resourceUri(stream, message, {"dist-sessions", distributionSessionId()}), rsp_content_type, generated(),
                                                                hash().c_str(), App::self().context()->cacheControl.distMaxAge,
                                                                std::nullopt, api, app_meta));
    ogs_assert(response);
    if (answer.preferenceApplied) {
        ogs_sbi_header_set(response->ogsSBIResponse()->http.headers, "Preference-Applied", answer.preferenceApplied->c_str());
    }
    NfServer::populateResponse(response, body, answer.status);
    ogs_assert(true == Open5GSSBIServer::sendResponse(stream, *response));
}

void DistributionSession::_apiSessionGet(Open5GSSBIStream &stream, Open5GSSBIMessage &message, Open5GSSBIRequest &request,
                        const std::optional<NfServer::InterfaceMetadata> &api,
                        const NfServer::AppMetadata &app_meta)
{
    /* TS 29.500 V18.10.0 table 5.2.7.1-1 marks 406 mandatory for GET. This response is always
       application/json, so a client whose Accept header cannot take that is answered 406 rather
       than sent a body it did not ask for. */
    std::optional<std::string> accept_hdr;
    if (message.accept()) accept_hdr = message.accept();
    if (!NfServer::acceptsMediaType(accept_hdr, "application/json")) {
        ogs_assert(true == NfServer::sendError(stream, OGS_SBI_HTTP_STATUS_NOT_ACCEPTABLE, 1, message, app_meta, api,
                                                "Not Acceptable", "This resource is only available as application/json"));
        return;
    }

    CJson dist_session_json(distSessionJson());
    std::string body(dist_session_json.serialise());
    ogs_debug("Generated JSON: %s", body.c_str());
    std::optional<std::string> content_type;
    if (!body.empty()) {
        content_type = "application/json";
    }
    std::shared_ptr<Open5GSSBIResponse> response(NfServer::newResponse(NfServer::resourceUri(stream, message, {"dist-sessions", distributionSessionId()}), content_type, generated(),
                                                        hash().c_str(), App::self().context()->cacheControl.distMaxAge,
                                                        std::nullopt, api, app_meta));
    ogs_assert(response);
    NfServer::populateResponse(response, body, OGS_SBI_HTTP_STATUS_OK);
    ogs_assert(true == Open5GSSBIServer::sendResponse(stream, *response));
}

void DistributionSession::_apiSubscriptionCreate(Open5GSSBIStream &stream, Open5GSSBIMessage &message, Open5GSSBIRequest &request,
                                const std::optional<NfServer::InterfaceMetadata> &api,
                                const NfServer::AppMetadata &app_meta)
{
    /* The MBSTF that holds as many resources as it is set to hold takes no more, whatever the kind.
       Basis: 3GPP TS 29.500 V19.7.1, clause 6.4.2.1. */
    if (AdmissionControl::resourceLimitReached(resourcesHeld())) {
        static const char *err = "The MBSTF holds as many resources as it is set to hold";
        ogs_error("%s", err);
        ogs_assert(true == NfServer::sendError(stream, ProblemCause::NF_CONGESTION, 1, message, app_meta, api,
                                                "Service Unavailable", err, std::nullopt, std::nullopt, std::nullopt, std::nullopt,
                                                AdmissionControl::retryAfter()));
        return;
    }
    /* A body in a coding this NF cannot decode is refused before it is read, so the
       encoded octets never reach the JSON parser and get blamed on the document. */
    if (NfServer::refuseUnsupportedContentCoding(request, stream, 1, message, app_meta, api)) return;
    if (request.headerValue(OGS_SBI_CONTENT_TYPE, std::string()) != "application/json") {
        /* TS 29.500 V18.10.0 table 5.2.7.1-1 marks 415 mandatory for POST. Its table 5.2.7.2-1
           defines no named cause for 415, so the numeric status is constructed directly here,
           the same pattern this file already uses for 405 and 501; ProblemCause::INVALID_MSG_FORMAT
           would answer 400, which is a different condition. */
        ogs_assert(true == NfServer::sendError(stream, OGS_SBI_HTTP_STATUS_UNSUPPORTED_MEDIA_TYPE, 1, message, app_meta, api,
                                                "Unsupported Media Type", "Expected content type: application/json"));
        return;
    }
    if (request_too_large(request, stream, 1, message, app_meta, api)) return;

    CJson dist_session_subsc_json(CJson::Null);
    std::string subsc_id;
    try {
        dist_session_subsc_json = CJson::parse(request.content());
        subsc_id = addSubscription(dist_session_subsc_json, true);
    } catch (ModelException &ex) {
        send_model_error(ex, stream, 4, message, app_meta, api, "Bad Request",
                            "Unable to parse MBSTF Distribution Session Subscription as JSON");
        return;
    } catch (std::exception &ex) {
        static const char *err = "Unable to parse MBSTF Distribution Session Subscription as JSON.";
        ogs_error("%s", err);
        ogs_assert(true == NfServer::sendError(stream, ProblemCause::INVALID_MSG_FORMAT, 4, message, app_meta, api,
                                                "Bad MBSTF Distribution Session Subscription", err));
        return;
    }

    const DistributionSessionSubscription *subsc = nullptr;
    try {
        subsc = &getSubscription(subsc_id);
    } catch (std::out_of_range &ex) {
        static const char *err = "Lost DistSession subscription after creation";
        ogs_error("%s", err);
        ogs_assert(true == NfServer::sendError(stream, ProblemCause::SYSTEM_FAILURE, 1, message, app_meta, api,
                                                  "Lost Distribution Session Subscription", err));
        return;
    }

    auto immediate_notifications = subsc->makeReportList();
    std::shared_ptr<DistSessionSubscription> api_subsc(new DistSessionSubscription(subsc->distSessionSubscription()));
    StatusSubscribeRspData rsp;
    rsp.setSubscription(api_subsc);
    if (!immediate_notifications->getEventReportList().empty()) {
        rsp.setReportList(immediate_notifications);
    }
    std::string rsp_body(rsp.toJSON(false).serialise());
    std::string location = NfServer::resourceUri(stream, message,
                            {"dist-sessions", distributionSessionId(), "subscriptions", subsc->subscriptionId()});
    std::optional<std::string> content_type;
    if (!rsp_body.empty()) content_type = "application/json";
    std::shared_ptr<Open5GSSBIResponse> response(NfServer::newResponse(location, content_type, std::nullopt /* last-modified */,
                                                                        std::nullopt /* etag */,
                                                                        App::self().context()->cacheControl.distMaxAge,
                                                                        std::nullopt, api, app_meta));
    ogs_assert(response);
    NfServer::populateResponse(response, rsp_body, OGS_SBI_HTTP_STATUS_CREATED);
    ogs_assert(true == Open5GSSBIServer::sendResponse(stream, *response));
}

bool DistributionSession::sendMetadataUnit(const std::string &media_type, const std::string &location, const std::string &content)
{
    ObjectController *object_controller = dynamic_cast<ObjectController*>(controller().get());
    if (!object_controller) return false;
    auto object = std::make_shared<ObjectStore::Object>(ObjectStore::ObjectData(content.begin(), content.end()),
                                                       ObjectStore::Metadata("in-band:" + location, media_type, location, location, location, std::chrono::system_clock::now()));
    /* A metadata unit is not data of the service and is not protected with the MTK, the MIKEY message that delivers the MTK least of all.
       Basis: 3GPP TS 33.246 V19.0.0, clause 6.3.2.1A. */
    objectprotection::sendUnprotected(object);
    return object_controller->sendInBandObject(object);
}

namespace {
/* Fires when the MIKEY message of the MTK that the MBSTF made is to be looked at again (the interval of mtkRepeat, or the end of the lifetime of the MTK). Carries only the identifier
 * of the Distribution Session and pushes an event, so that the sending is done off the timer's call stack and by the session if it is still there. */
class MtkDeliveryTimerFunc : public TimerFunc {
public:
    explicit MtkDeliveryTimerFunc(const std::string &dist_session_id) :TimerFunc(), distSessionId(dist_session_id) {};
    virtual ~MtkDeliveryTimerFunc() {};

    virtual void trigger()
    {
        std::shared_ptr<Open5GSEvent> event(new Open5GSEvent(new ogs_event_t));
        event->ogsEvent()->id = LocalEvents::MTK_DELIVERY;
        event->setSbiData(new std::string(distSessionId));
        try {
            App::self().ogsApp()->pushEvent(event);
        } catch (std::exception &ex) {
            ogs_error("Failed to push MTK_DELIVERY event for Distribution Session %s: %s", distSessionId.c_str(), ex.what());
        }
    }

    std::string distSessionId;
};
}

void DistributionSession::startMtkDelivery()
{
    /* Only a session with a FLUTE session of its own that the MBSTF can put a file in, or a Packet Distribution Session whose stream is protected with SRTP, and only an MTK that the
       MBSTF made: the operator's is the operator's to deliver. */
    PacketController *packets = dynamic_cast<PacketController*>(controller().get());
    if ((!dynamic_cast<ObjectController*>(controller().get()) && !packets) || !objectprotection::mtkMade()) return;
    if (packets) packets->mtkMulticast(true);
    deliverMtk();
}

void DistributionSession::stopMtkDelivery()
{
    if (PacketController *packets = dynamic_cast<PacketController*>(controller().get())) packets->mtkMulticast(false);
    if (m_mtkTimer) {
        App::self().ogsApp()->removeTimer(m_mtkTimer);
        m_mtkTimer.reset();
    }
    m_mtkTimerFunc.reset();
}

void DistributionSession::armMtkTimer()
{
    if (m_mtkTimer) {
        App::self().ogsApp()->removeTimer(m_mtkTimer);
        m_mtkTimer.reset();
    }
    m_mtkTimerFunc.reset();
    const auto delay = objectprotection::nextDelivery();
    if (!delay) return;
    m_mtkTimerFunc.reset(new MtkDeliveryTimerFunc(distributionSessionId()));
    m_mtkTimer = App::self().ogsApp()->addTimer(*m_mtkTimerFunc);
    if (!m_mtkTimer) {
        ogs_error("Failed to create the MTK delivery timer of Distribution Session %s", distributionSessionId().c_str());
        m_mtkTimerFunc.reset();
        return;
    }
    const auto ms = std::min<long long>(delay->count(), std::numeric_limits<int>::max());
    m_mtkTimer->start(static_cast<int>(ms));
}

void DistributionSession::deliverMtk()
{
    PacketController *packets = dynamic_cast<PacketController*>(controller().get());
    if (getState().getValue() != DistSessionState::VAL_ACTIVE || (!dynamic_cast<ObjectController*>(controller().get()) && !packets)) return;
    switch (objectprotection::renewIfDue()) {
    case objectprotection::Renewal::RENEWED:
        ogs_info("The MTK that the MBSTF made has run its lifetime: a new MTK is in use (Distribution Session [%s])", distributionSessionId().c_str());
        break;
    case objectprotection::Renewal::EXHAUSTED:
        ogs_error("The MTK that the MBSTF made has run its lifetime and the MTK IDs of the MSK are used up: the MTK in use stays; give the MBSTF a new MSK to go on renewing");
        break;
    case objectprotection::Renewal::NOT_DUE:
        break;
    }
    /* The MIKEY message of the MTK, protected with the MSK, multicast with the key identifier it carries: in the FLUTE session of the download service, and for a streaming service to UDP
       port 2269 at the IP destination address of the RTP traffic.
       Basis: 3GPP TS 33.501 V19.7.0, clause W.4.1.2. */
    const std::optional<std::vector<uint8_t>> mikey(objectprotection::mtkMessage(packets != nullptr));
    if (mikey && packets) {
        if (!packets->sendMtkMessage(*mikey)) {
            ogs_debug("Distribution Session [%s] has no address of RTP traffic to multicast the MTK message to yet", distributionSessionId().c_str());
        }
    } else if (mikey) {
        if (!sendMetadataUnit("application/mikey", objectprotection::MTK_MESSAGE_LOCATION, std::string(mikey->begin(), mikey->end()))) {
            ogs_debug("Distribution Session [%s] has no FLUTE session to multicast the MTK message in", distributionSessionId().c_str());
        }
    }
    armMtkTimer();
}

void DistributionSession::_apiInBandMetadataGet(Open5GSSBIStream &stream, Open5GSSBIMessage &message, Open5GSSBIRequest &request,
                                const std::optional<NfServer::InterfaceMetadata> &api,
                                const NfServer::AppMetadata &app_meta)
{
    (void)request;
    /* The MIKEY message that carries the MTK that the MBSTF made, for the MBSF that has the MSK it is protected with: the MTK and its key identifier are in it. The MBSF has no other way
       to get them, and TS 26.502 does not define the interface. The message is that of a download service for an object session and that of a streaming service for a packet session.
       Basis: 3GPP TS 33.501 V19.7.0, clause W.4.1.2. */
    const bool streaming = dynamic_cast<PacketController*>(controller().get()) != nullptr;
    objectprotection::renewIfDue();
    const std::optional<std::vector<uint8_t>> mikey(objectprotection::mtkMessage(streaming));
    if (!mikey) {
        static const char *err = "The MBSTF has no MTK message to give: it did not make the MTK (mbstf.objectProtection needs an msk and no mtk for that)";
        ogs_error("%s", err);
        ogs_assert(true == NfServer::sendError(stream, OGS_SBI_HTTP_STATUS_NOT_FOUND, 3, message, app_meta, api, "Not Found", err));
        return;
    }
    std::shared_ptr<Open5GSSBIResponse> response(NfServer::newResponse(std::nullopt, "application/mikey", std::nullopt, std::nullopt, 0, std::nullopt, api, app_meta));
    ogs_assert(response);
    response->headerSet("Content-Location", objectprotection::MTK_MESSAGE_LOCATION);
    /* The message is binary and has zero octets, so it is copied by its length (populateResponse() copies a string up to its first zero octet). */
    char *body = static_cast<char*>(ogs_malloc(mikey->size() + 1));
    ogs_assert(body);
    std::copy(mikey->begin(), mikey->end(), body);
    body[mikey->size()] = '\0';
    response->contentLength(mikey->size());
    response->content(body);
    response->status(OGS_SBI_HTTP_STATUS_OK);
    ogs_assert(true == Open5GSSBIServer::sendResponse(stream, *response));
}

void DistributionSession::_apiInBandMetadataCreate(Open5GSSBIStream &stream, Open5GSSBIMessage &message, Open5GSSBIRequest &request,
                                const std::optional<NfServer::InterfaceMetadata> &api,
                                const NfServer::AppMetadata &app_meta)
{
    /* A new version of the Session Description, or of the ADPD, is sent as a file of the FLUTE session, in-band of the download session.
       Basis: 3GPP TS 26.346 V19.3.0, clause 9.3.7.3. */
    if (NfServer::refuseUnsupportedContentCoding(request, stream, 3, message, app_meta, api)) return;
    const std::string media_type(request.headerValue(OGS_SBI_CONTENT_TYPE, std::string()));
    const std::string location(request.headerValue("Content-Location", std::string()));
    if (media_type.empty() || location.empty() || request.contentLength() == 0 || !request.content()) {
        static const char *err = "A metadata unit needs its Content-Type (the media type of the file), its Content-Location (the URL that identifies the file in the FLUTE session) and its content";
        ogs_error("%s", err);
        ogs_assert(true == NfServer::sendError(stream, ProblemCause::INVALID_MSG_FORMAT, 3, message, app_meta, api, "Bad Request", err));
        return;
    }
    if (request_too_large(request, stream, 3, message, app_meta, api)) return;

    if (!sendMetadataUnit(media_type, location, std::string(request.content(), request.contentLength()))) {
        std::string err = std::format("Distribution Session [{}] has no FLUTE session to send a metadata unit in: it is not ACTIVE, or its distribution method or operating mode sends none outside its object list", distributionSessionId());
        ogs_error("%s", err.c_str());
        ogs_assert(true == NfServer::sendError(stream, OGS_SBI_HTTP_STATUS_CONFLICT, 3, message, app_meta, api, "Conflict", err));
        return;
    }
    ogs_info("Sent the metadata unit [%s] of type [%s] in-band of Distribution Session [%s]", location.c_str(), media_type.c_str(), distributionSessionId().c_str());

    std::shared_ptr<Open5GSSBIResponse> response(NfServer::newResponse(std::nullopt, std::nullopt, std::nullopt, std::nullopt, 0, std::nullopt, api, app_meta));
    ogs_assert(response);
    NfServer::populateResponse(response, "", OGS_SBI_HTTP_STATUS_NO_CONTENT);
    ogs_assert(true == Open5GSSBIServer::sendResponse(stream, *response));
}

void DistributionSession::_apiSubscriptionDelete(const DistributionSessionSubscription &dist_sess_subsc,
                                Open5GSSBIStream &stream, Open5GSSBIMessage &message, Open5GSSBIRequest &request,
                                const std::optional<NfServer::InterfaceMetadata> &api,
                                const NfServer::AppMetadata &app_meta)
{
    removeSubscription(dist_sess_subsc.subscriptionId());
    std::shared_ptr<Open5GSSBIResponse> response(NfServer::newResponse(std::nullopt, std::nullopt, std::nullopt, std::nullopt, 0,
                                                                        std::nullopt, api, app_meta));
    ogs_assert(response);
    NfServer::populateResponse(response, std::string(), OGS_SBI_HTTP_STATUS_NO_CONTENT);
    ogs_assert(true == Open5GSSBIServer::sendResponse(stream, *response));
}

void DistributionSession::_apiSubscriptionPatch(const DistributionSessionSubscription &dist_sess_subsc,
                               Open5GSSBIStream &stream, Open5GSSBIMessage &message, Open5GSSBIRequest &request,
                               const std::optional<NfServer::InterfaceMetadata> &api,
                               const NfServer::AppMetadata &app_meta)
{
    /* TS 29.581 (TS29581_Nmbstf_DistSession.yaml, the
       /dist-sessions/{distSessionRef}/subscriptions/{subscriptionId} PATCH operation) requires
       application/json-patch+json for this resource. Both PATCH operations in that document
       request this type, not application/merge-patch+json. */
    /* A body in a coding this NF cannot decode is refused before it is read, so the
       encoded octets never reach the JSON parser and get blamed on the document. */
    if (NfServer::refuseUnsupportedContentCoding(request, stream, 4, message, app_meta, api)) return;
    /* The refusal carries Accept-Patch, which TS 29.500 V18.10.0 clause 5.2.7.2 requires on it,
       the same as the Distribution Session's own PATCH. */
    if (NfServer::refuseUnsupportedPatchDocument(request, stream, 4, message, app_meta, api)) return;
    if (request_too_large(request, stream, 4, message, app_meta, api)) return;

    CJson req_json(CJson::Null);
    try {
        req_json = CJson::parse(request.content());
        updateSubscription(dist_sess_subsc.subscriptionId(), req_json, true);
        std::string body(dist_sess_subsc.distSessionSubscription().toJSON(false).serialise());
        std::optional<std::string> content_type;
        if (!body.empty()) content_type = "application/json";
        std::shared_ptr<Open5GSSBIResponse> response(NfServer::newResponse(std::nullopt, content_type,
                                                                        std::nullopt /* last-modified */, std::nullopt /* etag */,
                                                                        App::self().context()->cacheControl.distMaxAge,
                                                                        std::nullopt, api, app_meta));
        ogs_assert(response);
        NfServer::populateResponse(response, body, OGS_SBI_HTTP_STATUS_OK);
        ogs_assert(true == Open5GSSBIServer::sendResponse(stream, *response));
    } catch (ModelException &ex) {
        send_model_error(ex, stream, 4, message, app_meta, api, "Bad Request",
                            "Unable to parse MBSTF Distribution Session Subscription Patch as JSON");
        return;
    } catch (std::exception &ex) {
        static const char *err = "Unable to parse MBSTF Distribution Session Subscription as JSON.";
        ogs_error("%s", err);
        ogs_assert(true == NfServer::sendError(stream, ProblemCause::INVALID_MSG_FORMAT, 1, message, app_meta, api,
                                                "Bad MBSTF Distribution Session Subscription", err));
        return;
    }
}

/**** Local private ****/

static std::shared_ptr<ObjDistributionData> get_object_distribution_data(const DistributionSession &distribution_session)
{
    std::shared_ptr<CreateReqData> create_req_data = distribution_session.distributionSessionReqData();
    std::shared_ptr<DistSession> dist_session = create_req_data->getDistSession();
    const std::optional<std::shared_ptr<ObjDistributionData> > &object_distribution_data = dist_session->getObjDistributionData();
    if (object_distribution_data.has_value()) {
        std::shared_ptr<ObjDistributionData> object_distribution_data_ptr = object_distribution_data.value();
        return object_distribution_data_ptr;
    } else {
        return nullptr;
    }

}

// The largest JSON body that is taken when no maximum is configured.
// Basis: 3GPP TS 29.501 V19.5.0, clause 6.2.
static constexpr size_t kMaxJsonBodySize = 16000000;

// The common cause list has no entry for the application error that 413 has, so it is registered here.
// Basis: 3GPP TS 29.500 V19.7.1, clause 5.2.7.2.
static const ProblemCause &_maxJsonSizeExceeded()
{
    static const ProblemCause &cause = ProblemCause::registerCause(
        "MAX_JSON_SIZE_EXCEEDED", OGS_SBI_HTTP_STATUS_PAYLOAD_TOO_LARGE, "Content Too Large",
        "The request is rejected because the size of the JSON body exceeds the allowed maximum.");
    return cause;
}

static bool request_too_large(Open5GSSBIRequest &request, Open5GSSBIStream &stream, int path_segments,
                              Open5GSSBIMessage &message, const NfServer::AppMetadata &app_meta,
                              const std::optional<NfServer::InterfaceMetadata> &api)
{
    const size_t max_size = App::self().context()->maxRequestBodySize.value_or(kMaxJsonBodySize);
    if (request.contentLength() <= max_size) return false;

    std::ostringstream err;
    err << "Request body of " << request.contentLength() << " bytes exceeds the maximum of " << max_size << " bytes";
    ogs_error("%s", err.str().c_str());
    ogs_assert(true == NfServer::sendError(stream, _maxJsonSizeExceeded(), path_segments, message, app_meta, api,
                                            std::nullopt, err.str()));
    return true;
}

static void send_model_error(const ModelException &err, Open5GSSBIStream &stream, int path_segments, Open5GSSBIMessage &message,
                             const NfServer::AppMetadata &app_meta, const std::optional<NfServer::InterfaceMetadata> &api,
                             const std::string &no_cause_reason, const std::string &log_prefix)
{
    std::ostringstream error_oss;
    std::ostringstream oss;
    std::optional<std::map<std::string,std::string> > invalid_params = std::nullopt;

    if (!err.parameter.empty()) {
        invalid_params = std::map<std::string,std::string>{ {err.parameter, err.what()} };
        error_oss << err.parameter << ": ";
    }
    error_oss << err.what();
    const std::string &error = error_oss.str();

    if (err.cause) {
        auto cause = err.cause.value();
        oss << cause.reason() << ": " << error;
        ogs_assert(true == NfServer::sendError(stream, cause, path_segments, message, app_meta, api, cause.reason(), error, std::nullopt,
                                               invalid_params));
    } else {
        oss << no_cause_reason << ": " << error;
        ogs_assert(true == NfServer::sendError(stream, OGS_SBI_HTTP_STATUS_BAD_REQUEST, path_segments, message, app_meta, api, no_cause_reason,
                                               error));
    }
    ogs_error("%s: %s", log_prefix.c_str(), oss.str().c_str());
}

static void send_model_params_error(const ModelParamsException &err, Open5GSSBIStream &stream, int path_segments,
                                    Open5GSSBIMessage &message, const NfServer::AppMetadata &app_meta,
                                    const std::optional<NfServer::InterfaceMetadata> &api, const std::string &no_cause_reason,
                                    const std::string &log_prefix)
{
    std::ostringstream error_oss;
    std::ostringstream oss;
    std::optional<std::map<std::string,std::string> > invalid_params = std::nullopt;

    error_oss << err.classname;
    if (!err.parameter.empty())
        error_oss << "." << err.parameter;
    error_oss << ": " << err.what();

    if (!err.invalidParams.empty()) {
        invalid_params = err.invalidParams;
        error_oss << std::endl << "Invalid parameters:";
        for (auto &[param, reason] : err.invalidParams) {
            error_oss << std::endl << "    " << param << ": " << reason;
        }
    }

    const std::string &error = error_oss.str();

    if (err.cause) {
        auto cause = err.cause.value();
        oss << cause.reason() << ": " << error;
        ogs_assert(true == NfServer::sendError(stream, cause, path_segments, message, app_meta, api, cause.reason(), error, std::nullopt,
                                               invalid_params));
    } else {
        oss << no_cause_reason << ": " << error;
        ogs_assert(true == NfServer::sendError(stream, OGS_SBI_HTTP_STATUS_BAD_REQUEST, path_segments, message, app_meta, api, no_cause_reason,
                                               error));
    }
    ogs_error("%s: %s", log_prefix.c_str(), oss.str().c_str());
}

// A fecInformation that this MBSTF cannot apply to the packets is refused, so that the session is not sent unprotected: the MBMS FEC scheme is the one it applies.
// Basis: 3GPP TS 26.346 V19.3.0, clause 8B.5.1.
static void _refuseFecOnPacketSession(const std::shared_ptr<DistSession> &dist_session)
{
    const std::string problem = PacketMbmsFec::problemWithFecInformation(dist_session);
    if (!problem.empty()) {
        throw ModelException(problem, "DistributionSession", "distSession.fecInformation", ProblemCause::OPTIONAL_IE_INCORRECT);
    }
}

/* With pull-based acquisition the object ingest base URL comes in the request, so it has to be there when the object distribution base
 * URL is. With push-based acquisition the MBSTF gives it in its response, so a request without it is complete. */
static void _refuseDistributionBaseUrlWithoutIngestBaseUrl(const std::shared_ptr<DistSession> &dist_session)
{
    // An object distribution base URL replaces an object ingest base URL, which a pull-based request has to give.
    // Basis: 3GPP TS 29.581 V19.3.0, clause 6.1.6.2.5, table 6.1.6.2.5-1, and 3GPP TS 29.500 V19.7.1, clause 5.2.7.2.
    const auto &obj_distr_data = dist_session->getObjDistributionData();
    if (!obj_distr_data || !obj_distr_data.value()) return;
    const auto &data = obj_distr_data.value();
    if (data->getObjAcquisitionMethod()->getValue() != ObjAcquisitionMethod::VAL_PULL) return;
    if (data->getObjDistributionBaseUrl() && !data->getObjIngestBaseUrl()) {
        throw ModelException("objIngestBaseUrl must be present if objDistributionBaseUrl is present and objAcquisitionMethod is PULL",
                             "DistributionSession", "distSession.objDistributionData.objIngestBaseUrl",
                             ProblemCause::MANDATORY_IE_MISSING);
    }
}

/* The two object repair base URLs are for different ways of feeding the MBS AS, so a session names at most one, and the ingest endpoint of the MBS AS is
 * the URL that the objects are published to, so it has to be one. */
static void _refuseUnusableRepairBaseUrls(const std::shared_ptr<DistSession> &dist_session)
{
    // Basis: 3GPP TS 29.581 V19.3.0, clause 6.1.6.2.5, table 6.1.6.2.5-1 (NOTE 6), and 3GPP TS 29.500 V19.7.1, clause 5.2.7.2.
    const auto &obj_distr_data = dist_session->getObjDistributionData();
    if (!obj_distr_data || !obj_distr_data.value()) return;
    const auto &data = obj_distr_data.value();
    if (data->getObjRepairIngestBaseUrl() && data->getObjRepairExpBaseUrl()) {
        throw ModelException("objRepairIngestBaseUrl and objRepairExpBaseUrl are mutually exclusive", "DistributionSession",
                             "distSession.objDistributionData.objRepairIngestBaseUrl", ProblemCause::OPTIONAL_IE_INCORRECT);
    }
    if (data->getObjRepairIngestBaseUrl()) {
        const std::string problem = RepairForwarder::baseUrlProblem(*data->getObjRepairIngestBaseUrl());
        if (!problem.empty()) {
            throw ModelException("objRepairIngestBaseUrl is not usable as the MBS AS ingest endpoint: " + problem, "DistributionSession",
                                 "distSession.objDistributionData.objRepairIngestBaseUrl", ProblemCause::OPTIONAL_IE_INCORRECT);
        }
    }
}

/* An MBS AS outside the MBSTF that ingests by pull is told where to fetch the objects of the session from, unless the session names the endpoint that
 * the objects are published to. A value that a request brings is not the MBSTF's, so it is replaced, or dropped when the MBSTF has none to give. */
static void _assignRepairExposureBaseUrl(const std::shared_ptr<DistSession> &dist_session)
{
    // Basis: 3GPP TS 26.502 V19.6.0, clauses 5.3 and 4.5.6, and 3GPP TS 29.581 V19.3.0, clause 6.1.6.2.5.
    const auto &obj_distr_data = dist_session->getObjDistributionData();
    if (!obj_distr_data || !obj_distr_data.value()) return;
    const auto &data = obj_distr_data.value();
    const std::optional<std::string> assigned = data->getObjRepairIngestBaseUrl() ? std::nullopt : RepairExposure::forSession(dist_session->getDistSessionId());
    if (assigned) {
        data->setObjRepairExpBaseUrl(ObjDistributionData::ObjRepairExpBaseUrlType(*assigned));
    } else if (data->getObjRepairExpBaseUrl()) {
        ogs_warn("objRepairExpBaseUrl is assigned by the MBSTF: the value in the request is not kept");
        data->setObjRepairExpBaseUrl(ObjDistributionData::ObjRepairExpBaseUrlType(std::nullopt));
    }
}

/* With mbstf.packetIngest naming a fixed port, every unicast packet session shares it and is told apart by the source
 * address and port of the Application Provider's tunnel. TS 29.581 V18.6.0 table 6.1.6.2.14-1, afEgressTunAddr: "The
 * MBSTF shall use this information to validate the source IP address and port of incoming packets pertaining to the MBS
 * User Data Ingest Session from the MBS Application Provider." The pair has to be unique for that to tell sessions
 * apart, and no clause or application error covers a clash, so it is refused as an incorrect afEgressTunAddr (400). */
static std::shared_ptr<void> _reserveSharedIngest(const std::shared_ptr<DistSession> &dist_session)
{
    const auto &pkt_distr_data = dist_session->getPktDistributionData();
    if (!pkt_distr_data || !pkt_distr_data.value()) return nullptr;
    if (!PacketIngester::sharedPortConfigured()) return nullptr;
    const auto &ingest_method = pkt_distr_data.value()->getPktIngestMethod();
    if (ingest_method && ingest_method.value()->getValue() != PktIngestMethod::VAL_UNICAST) return nullptr;
    const auto &ingest_addr = pkt_distr_data.value()->getMbStfIngestAddr();
    if (!ingest_addr || !ingest_addr->getAfEgressTunAddr()) return nullptr; // refused by _validate()
    static const char *param = "distSession.pktDistributionData.mbStfIngestAddr.afEgressTunAddr";
    try {
        const auto &tun_addr = ingest_addr->getAfEgressTunAddr().value();
        std::string hostname;
        int family = AF_UNSPEC;
        if (tun_addr->getIpv6Addr()) {
            hostname = *tun_addr->getIpv6Addr().value();
            family = AF_INET6;
        } else if (tun_addr->getIpv4Addr()) {
            hostname = tun_addr->getIpv4Addr().value();
            family = AF_INET;
        }
        return PacketIngester::reserveShared(make_shared_sockaddr(family, hostname, static_cast<in_port_t>(tun_addr->getPortNumber())));
    } catch (const PacketIngester::AddressInUse &ex) {
        throw ModelException(ex.what(), "DistributionSession", param, ProblemCause::OPTIONAL_IE_INCORRECT);
    } catch (const std::out_of_range &ex) {
        throw ModelException(ex.what(), "DistributionSession", param, ProblemCause::OPTIONAL_IE_INCORRECT);
    } catch (const std::error_condition &ex) {
        throw ModelException(std::string("Unable to set up the shared packet ingest port: ") + ex.message(), "DistributionSession",
                             param, ProblemCause::SYSTEM_FAILURE);
    }
}

static void _validate(const std::shared_ptr<DistSession> &dist_session)
{
    /* check for DistSession irregularities that are not caught by the OpenAPI model classes */

    if (!dist_session) {
        throw ModelException("No distSession in CreateReqData", "DistributionSession", "distSession",
                             ProblemCause::MANDATORY_IE_MISSING);
    }

    /* TS 29.581 V18.6.0 clause 6.1.6.2.4, type DistSession, attribute dscpMarking: “It shall be encoded as two octet string in hexadecimal representation.” and “The first octet shall contain the DSCP value in the IPv4 Type-of-Service or the IPv6 Traffic-Class field and the second octet shall contain the ToS/Traffic Class mask field, which shall be set to "0xFC".”

       The generated model carries the attribute as a free string, so nothing below this point
       would notice a value of the wrong length, a value that is not hexadecimal, or a mask other
       than the one the clause fixes. Such a value would be carried into the marking applied to
       outgoing traffic, where a wrong mask changes which bits of the Traffic Class field are
       overwritten. */
    const auto &dscp_marking = dist_session->getDscpMarking();
    if (dscp_marking) {
        const std::string &dscp_value = dscp_marking.value();
        bool well_formed = (dscp_value.size() == 4);
        if (well_formed) {
            for (char ch : dscp_value) if (!std::isxdigit(static_cast<unsigned char>(ch))) well_formed = false;
        }
        if (!well_formed) {
            throw ModelException("dscpMarking must be two octets in hexadecimal representation, i.e. four hexadecimal digits",
                                 "DistributionSession", "distSession.dscpMarking", ProblemCause::MANDATORY_IE_INCORRECT);
        }
        const std::string mask(dscp_value.substr(2));
        if (!(mask == "FC" || mask == "fc" || mask == "Fc" || mask == "fC")) {
            throw ModelException("dscpMarking mask octet must be FC", "DistributionSession", "distSession.dscpMarking",
                                 ProblemCause::MANDATORY_IE_INCORRECT);
        }
    }

    const auto &obj_distr_data = dist_session->getObjDistributionData();
    const auto &pkt_distr_data = dist_session->getPktDistributionData();
    if ((!obj_distr_data && !pkt_distr_data) || (obj_distr_data && pkt_distr_data)) {
        throw ModelException("DistSession must have one of pktDistributionData or objDistributionData", "DistributionSession",
                             "distSession", ProblemCause::MANDATORY_IE_MISSING);
    }
    _refuseFecOnPacketSession(dist_session);

    const auto &up_traffic_flow_info = dist_session->getUpTrafficFlowInfo();
    if (obj_distr_data) {
        if (!up_traffic_flow_info) {
            throw ModelException("upTrafficFlowInfo must be present if objDistributionData is present", "DistributionSession",
                                 "distSession.upTrafficFlowInfo", ProblemCause::MANDATORY_IE_MISSING);
        } else {
            const auto &src_ip = up_traffic_flow_info.value()->getSrcIpAddr();
            if (!src_ip) {
                throw ModelException("upTrafficFlowInfo.srcIpAddr must be present if objDistributionData is present",
                                     "DistributionSession", "distSession.upTrafficFlowInfo.srcIpAddr",
                                     ProblemCause::MANDATORY_IE_MISSING);
            }
            const auto &tsi = up_traffic_flow_info.value()->getTransportSessionId();
            if (!tsi) {
                throw ModelException("upTrafficFlowInfo.transportSessionId must be present if objDistributionData is present",
                                     "DistributionSession", "distSession.upTrafficFlowInfo.srcIpAddr",
                                     ProblemCause::MANDATORY_IE_MISSING);
            }
        }
        _refuseDistributionBaseUrlWithoutIngestBaseUrl(dist_session);
        _refuseUnusableRepairBaseUrls(dist_session);
    } else {
        const auto &pkt_distr_mode = pkt_distr_data.value()->getPktDistributionOperatingMode();
        const auto &pkt_ingest_method = pkt_distr_data.value()->getPktIngestMethod();
        // The MBSTF joins the Source Specific Multicast group that the afSsm names, so a session with multicast ingest has to give it,
        // and a request that does not is a bad request.
        // Basis: 3GPP TS 29.581 V19.3.0, clause 6.1.6.2.14, table 6.1.6.2.14-1, and 3GPP TS 29.500 V19.7.1, clause 5.2.7.2.
        if (*pkt_distr_mode == PktDistributionOperatingMode::VAL_PACKET_PROXY && pkt_ingest_method &&
                pkt_ingest_method.value()->getValue() == PktIngestMethod::VAL_MULTICAST) {
            const auto &mb_stf_ingest_addr = pkt_distr_data.value()->getMbStfIngestAddr();
            if (!mb_stf_ingest_addr || !mb_stf_ingest_addr->getAfSsm()) {
                throw ModelException("pktDistributionData.mbStfIngestAddr.afSsm must be present if pktDistributionData.pktIngestMethod is MULTICAST",
                                     "DistributionSession", "distSession.pktDistributionData.mbStfIngestAddr.afSsm", ProblemCause::MANDATORY_IE_MISSING);
            }
        }
        // TS 29.581 V18.6.0 Table 6.1.6.2.6-1: pktIngestMethod “shall be present if operating mode of the packet distribution
        // method is set to "PACKET_PROXY"”.
        if (*pkt_distr_mode == PktDistributionOperatingMode::VAL_PACKET_PROXY && !pkt_ingest_method) {
            throw ModelException("pktDistributionData.pktIngestMethod must be present if "
                                 "pktDistributionData.pktDistributionOperatingMode is PACKET_PROXY", "DistributionSession",
                                 "distSession.pktDistributionData.pktIngestMethod", ProblemCause::MANDATORY_IE_MISSING);
        }
        // TS 29.581 V18.6.0 Table 6.1.6.2.14-1: afEgressTunAddr “shall be included if the packet distribution method is used and
        // when the operating mode is set to "PACKET_FORWARD_ONLY", or when the operating mode is set to "PACKET_PROXY"
        // while the packet ingest method is set to "UNICAST"”.
        if (*pkt_distr_mode == PktDistributionOperatingMode::VAL_PACKET_FORWARD_ONLY ||
                pkt_ingest_method.value()->getValue() == PktIngestMethod::VAL_UNICAST) {
            const auto &mb_stf_ingest_addr = pkt_distr_data.value()->getMbStfIngestAddr();
            if (!mb_stf_ingest_addr || !mb_stf_ingest_addr->getAfEgressTunAddr()) {
                throw ModelException("pktDistributionData.mbStfIngestAddr.afEgressTunAddr must be present if "
                                     "pktDistributionData.pktDistributionOperatingMode is PACKET_FORWARD_ONLY, or is "
                                     "PACKET_PROXY with pktIngestMethod UNICAST", "DistributionSession",
                                     "distSession.pktDistributionData.mbStfIngestAddr.afEgressTunAddr",
                                     ProblemCause::MANDATORY_IE_MISSING);
            }
        }
        if (up_traffic_flow_info) {
            const auto &src_ip = up_traffic_flow_info.value()->getSrcIpAddr();
            if (*pkt_distr_mode == PktDistributionOperatingMode::VAL_PACKET_FORWARD_ONLY) {
                if (src_ip) {
                    throw ModelException("upTrafficFlowInfo cannot contain srcIpAddr if pktDistributionData is present and "
                                         "pktDistributionData.pktDistributionOperatingMode is PACKET_FORWARD_ONLY",
                                         "DistributionSession", "distSession.upTrafficFlowInfo.srcIpAddr",
                                         ProblemCause::OPTIONAL_IE_INCORRECT);
                }
            } else {
                if (!src_ip) {
                      throw ModelException("upTrafficFlowInfo.srcIpAddr must be present if "
                                           "pktDistributionData.pktDistributionOperatingMode is not PACKET_FORWARD_ONLY",
                                           "DistributionSession", "distSession.upTrafficFlowInfo.srcIpAddr",
                                           ProblemCause::MANDATORY_IE_MISSING);
                }
            }
        } else {
            if (*pkt_distr_mode == PktDistributionOperatingMode::VAL_PACKET_PROXY) {
                throw ModelException("upTrafficFlowInfo must be present if pktDistributionData is present and "
                                     "pktDistributionData.pktDistributionOperatingMode is PACKET_PROXY", "DistributionSession",
                                     "distSession.upTrafficFlowInfo", ProblemCause::MANDATORY_IE_MISSING);
            }
        }
    }
}


MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
