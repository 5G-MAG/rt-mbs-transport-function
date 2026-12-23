/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: MBSTF Open5GS Event Handler
 ******************************************************************************
 * Copyright: (C)2024 British Broadcasting Corporation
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

#include "ogs-proto.h"
#include "ogs-sbi.h"

#include <stdexcept>
#include <string>

#include "common.hh"
#include "DistributionSession.hh"
#include "LocalEvents.hh"
#include "Open5GSEvent.hh"
#include "Open5GSFSM.hh"
#include "NfServer.hh"
#include "ServerFailure.hh"
#include "App.hh"
#include "Open5GSSBIServer.hh"
#include "Open5GSSBIStream.hh"

#include "openapi/model/ProblemCause.hh"

#include "MBSTFEventHandler.hh"

using fiveg_mag_reftools::ProblemCause;

MBSTF_NAMESPACE_START

void MBSTFEventHandler::dispatch(Open5GSFSM &fsm, Open5GSEvent &event)
{
    // Handle Open5GS FSM events here
    ogs_debug("MBSTF Event: %s", LocalEvents::getEventName(event));

    if (event.id() == OGS_EVENT_SBI_SERVER) {
        /* A request that fails with an exception that no handler caught is answered with 500 and a cause, and the daemon goes on.
           Basis: 3GPP TS 29.500 V19.7.1, clause 5.2.7.2. */
        const ogs_pool_id_t stream_id = OGS_POINTER_TO_UINT(event.sbiData());
        AnsweredStream::clear();
        const bool handled = answerEscapedFailures(
                [&event]() { return DistributionSession::processEvent(event); },
                [stream_id](const ProblemCause &cause, const std::string &failure) {
                    ogs_error("A request failed with an exception (answered %s): %s", cause.cause().c_str(), failure.c_str());
                    if (stream_id < OGS_MIN_POOL_ID || stream_id > OGS_MAX_POOL_ID) return;
                    void *ogs_stream = ogs_sbi_stream_find_by_id(stream_id);
                    if (!ogs_stream || AnsweredStream::is(ogs_stream)) return;
                    /* the text of the exception is for the log, not for the sender */
                    ogs_sbi_server_send_error(reinterpret_cast<ogs_sbi_stream_t*>(ogs_stream), cause.statusCode(), nullptr, cause.reason().c_str(),
                                              "The request could not be processed", cause.cause().c_str());
                });
        if (handled) return;
    } else if (DistributionSession::processEvent(event)) {
        return;
    }

    switch (event.id()) {
    case OGS_FSM_ENTRY_SIG:
        ogs_info("[%s] MBSTF Running", ogs_sbi_self()->nf_instance->id);
        break;

    case OGS_FSM_EXIT_SIG:
        break;

    case OGS_EVENT_SBI_SERVER:
        {
            /* Non-owning. The SBI server owns a received request for the lifetime of its
               stream and frees it in stream_remove() (open5gs lib/sbi/nghttp2-server.c),
               so taking ownership here double-frees it and talloc aborts the process.
               There is no leak to close on this path. */
            auto request = event.sbiRequest();
            ogs_pool_id_t stream_id = OGS_POINTER_TO_UINT(event.sbiData());
            ogs_assert(stream_id >= OGS_MIN_POOL_ID && stream_id <= OGS_MAX_POOL_ID);
            ogs_sbi_stream_t *ogs_stream = reinterpret_cast<ogs_sbi_stream_t*>(ogs_sbi_stream_find_by_id(stream_id));
            if (!ogs_stream) {
                ogs_error("STREAM has already been removed [%d]", stream_id);
                break;
            }
            Open5GSSBIStream stream(ogs_stream);

            Open5GSSBIMessage message;

            try {
                message.parseHeader(request);
            } catch (std::exception &ex) {
                ogs_error("ogs_sbi_parse_header() failed: %s", ex.what());
                ogs_assert(true == Open5GSSBIServer::sendError(
                                stream, ProblemCause::INVALID_MSG_FORMAT.statusCode(),
                                message, "Cannot parse HTTP message", ProblemCause::INVALID_MSG_FORMAT.cause().c_str()));
                break;
            }

            std::string service_name(message.serviceName());
            if (service_name == OpenAPI_service_name_ToString(OpenAPI_service_name_nnrf_nfm)) {
                std::string api_version(message.apiVersion());
                if (api_version != OGS_SBI_API_V1) {
                    ogs_error("Not supported version [%s]", api_version.c_str());
                    ogs_assert(true == Open5GSSBIServer::sendError(
                                stream, ProblemCause::INVALID_API.statusCode(),
                                message, "Not supported version", ProblemCause::INVALID_API.cause().c_str()));
                    break;
                }
                std::string resource(message.resourceComponent(0));
                if (resource == OGS_SBI_RESOURCE_NAME_NF_STATUS_NOTIFY) {
                    std::string method(message.method());
                    if (method == OGS_SBI_HTTP_METHOD_POST) {
                        ogs_nnrf_nfm_handle_nf_status_notify(stream.ogsSBIStream(), message.ogsSBIMessage());
                    } else {
                        ogs_error("Invalid HTTP method [%s]", method.c_str());
                        /* Answered through NfServer so the response carries the Allow header, which
                           Open5GSSBIServer::sendError cannot add: it hands the response to
                           ogs_sbi_server_send_error(), which builds and sends it internally.

                           TS 29.500 V18.10.0 clause 5.2.7.2: “If the NF supports the HTTP method for
                           several resources in the API, but not for the target resource of a given HTTP
                           request, the NF shall reject the request with the HTTP status code "405 Method
                           Not Allowed" and shall include in the response an Allow header field
                           containing the supported method(s) for that resource.”

                           This resource is the NRF's status notification callback, which serves POST
                           and nothing else. */
                        ogs_assert(true == NfServer::sendError(stream, OGS_SBI_HTTP_STATUS_METHOD_NOT_ALLOWED, 0,
                                        message, App::self().mbstfAppMetadata(), std::nullopt,
                                        "Method Not Allowed", "Invalid HTTP method in NRF status notification",
                                        std::nullopt, std::nullopt, std::nullopt,
                                        std::string(OGS_SBI_HTTP_METHOD_POST)));
                    }
                } else {
                    ogs_error("Invalid resource name [%s]", resource.c_str());
                    ogs_assert(true == Open5GSSBIServer::sendError(stream,
                                    ProblemCause::RESOURCE_URI_STRUCTURE_NOT_FOUND.statusCode(), message,
                                    "Invalid resource name",
                                    ProblemCause::RESOURCE_URI_STRUCTURE_NOT_FOUND.cause().c_str()));
                }
            } else {
                ogs_error("Invalid API name [%s]", service_name.c_str());
                ogs_assert(true == Open5GSSBIServer::sendError(stream,
                                        ProblemCause::INVALID_API.statusCode(), message,
                                        "Invalid API name.", ProblemCause::INVALID_API.cause().c_str()));
            }
        }
        break;

    case OGS_EVENT_SBI_CLIENT:
        {
            ogs_assert(event.ogsEvent());

            Open5GSSBIResponse response(event.sbiResponse(true));
            Open5GSSBIMessage message;
            try {
                message.parseHeader(response);
            } catch (std::exception &ex) {
                ogs_error("ogs_sbi_parse_header() failed decoding client response");
                break;
            }
            message.resStatus(response.status());

            std::string service_name(message.serviceName());
            if (service_name == OpenAPI_service_name_ToString(OpenAPI_service_name_nnrf_nfm)) {
                std::string resource(message.resourceComponent(0));
                message.parseResponse(response);
                if (resource == OGS_SBI_RESOURCE_NAME_NF_INSTANCES) {
                    cJSON *nf_profile;
                    OpenAPI_nf_profile_t *nfprofile;
                    ogs_sbi_nf_instance_t *nf_instance = reinterpret_cast<ogs_sbi_nf_instance_t*>(event.sbiData());

                    ogs_assert(nf_instance);

                    /* a response without an instance id is the NF list (links), parsed by parseResponse() */
                    if (message.resourceComponent(1) && response.contentLength() && response.content()){
                        ogs_debug( "response: %s", response.content());
                        nf_profile = cJSON_Parse(response.content());
                        nfprofile = OpenAPI_nf_profile_parseFromJSON(nf_profile);
                        if (!nfprofile) {
                            ogs_error("No nf_profile");
                        }
                        message.nfProfile(nfprofile);
                        cJSON_Delete(nf_profile);
                    }

                    ogs_assert(OGS_FSM_STATE(&nf_instance->sm));

                    event.sbiMessage(message);
                    ogs_fsm_dispatch(&nf_instance->sm, event.ogsEvent());
                } else if (resource ==  OGS_SBI_RESOURCE_NAME_SUBSCRIPTIONS) {
                    ogs_sbi_subscription_data_t *subscription_data(reinterpret_cast<ogs_sbi_subscription_data_t*>(event.sbiData()));
                    ogs_assert(subscription_data);

                    std::string method(message.method());
                    if (method == OGS_SBI_HTTP_METHOD_POST) {
                        if (message.resStatus() == OGS_SBI_HTTP_STATUS_CREATED ||
                            message.resStatus() == OGS_SBI_HTTP_STATUS_OK) {
                            ogs_nnrf_nfm_handle_nf_status_subscribe(
                                    subscription_data, message.ogsSBIMessage());
                        } else {
                            ogs_error("HTTP response error : %d", message.resStatus());
                        }
                    } else if (method == OGS_SBI_HTTP_METHOD_DELETE) {
                        if (message.resStatus() == OGS_SBI_HTTP_STATUS_NO_CONTENT) {
                            ogs_sbi_subscription_data_remove(subscription_data);
                        } else {
                            ogs_error("HTTP response error : %d", message.resStatus());
                        }
                    } else {
                            ogs_error("Invalid HTTP method [%s]", method.c_str());
                    }
                } else {
                    ogs_error("Invalid resource name [%s]", resource.c_str());
                }
            } else {
                ogs_warn("Invalid service name [%s], may be a rogue notification response", service_name.c_str());
            }
        }
        break;

    case OGS_EVENT_SBI_TIMER:
        {
            ogs_assert(event.ogsEvent());

            switch(event.timerId()) {
            case OGS_TIMER_NF_INSTANCE_REGISTRATION_INTERVAL:
            case OGS_TIMER_NF_INSTANCE_HEARTBEAT_INTERVAL:
            case OGS_TIMER_NF_INSTANCE_NO_HEARTBEAT:
            case OGS_TIMER_NF_INSTANCE_VALIDITY:
                {
                    ogs_sbi_nf_instance_t *nf_instance(reinterpret_cast<ogs_sbi_nf_instance_t*>(event.sbiData()));
                    ogs_assert(nf_instance);
                    ogs_assert(OGS_FSM_STATE(&nf_instance->sm));

                    ogs_fsm_dispatch(&nf_instance->sm, event.ogsEvent());
                    if (OGS_FSM_CHECK(&nf_instance->sm, ogs_sbi_nf_state_exception))
                        ogs_error("State machine exception [%d]", event.timerId());
                }
                break;

            case OGS_TIMER_SUBSCRIPTION_VALIDITY:
                {
                    ogs_sbi_subscription_data_t *subscription_data(reinterpret_cast<ogs_sbi_subscription_data_t*>(event.sbiData()));
                    ogs_assert(subscription_data);

                    ogs_assert(true ==
                            ogs_nnrf_nfm_send_nf_status_subscribe(
                            ogs_sbi_self()->nf_instance->nf_type,
                            subscription_data->req_nf_instance_id,
                            subscription_data->subscr_cond.nf_type,
                            subscription_data->subscr_cond.service_name));

                    ogs_debug("Subscription validity expired [%s]", subscription_data->id);
                    ogs_sbi_subscription_data_remove(subscription_data);
                }
                break;

            case OGS_TIMER_SBI_CLIENT_WAIT:
                {
                    ogs_pool_id_t sbi_xact_id = OGS_POINTER_TO_UINT(event.sbiData());
                    ogs_assert(sbi_xact_id >= OGS_MIN_POOL_ID && sbi_xact_id <= OGS_MAX_POOL_ID);
                    ogs_sbi_xact_t *sbi_xact = ogs_sbi_xact_find_by_id(sbi_xact_id);
                    if (!sbi_xact) {
                        ogs_error("SBI transaction has already been removed [%d]", sbi_xact_id);
                        break;
                    }
                    Open5GSSBIStream stream(reinterpret_cast<ogs_sbi_stream_t*>(ogs_sbi_stream_find_by_id(sbi_xact->assoc_stream_id)));

                    ogs_sbi_xact_remove(sbi_xact);

                    ogs_error("Cannot receive SBI message");
                    if (stream) {
                        ogs_assert(true == Open5GSSBIServer::sendError(stream,
                                    ProblemCause::TIMED_OUT_REQUEST.statusCode(), nullptr,
                                    "Cannot receive SBI message", ProblemCause::TIMED_OUT_REQUEST.cause().c_str()));
                    }
                }
                break;

            default:
                ogs_error("Unknown timer[%s:%d]", ogs_timer_get_name(event.timerId()), event.timerId());
            }
        }
        break;

    case LocalEvents::RELEASE_SUBSCRIPTION_SVC:
        delete reinterpret_cast<std::shared_ptr<SubscriptionService>*>(event.sbiData());
        break;
    default:
        ogs_error("No handler for event %s", LocalEvents::getEventName(event));
        break;
    }
}

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
