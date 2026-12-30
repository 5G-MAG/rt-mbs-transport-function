#ifndef _MBS_TF_DISTRIBUTION_SESSION_HH_
#define _MBS_TF_DISTRIBUTION_SESSION_HH_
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

#include "ogs-app.h"
#include "ogs-proto.h"
#include "ogs-sbi.h"

#include <atomic>
#include <chrono>
#include <memory>
#include "openapi/model/DistSessionState.h"
#include "openapi/model/ObjDistributionData.h"
#include "common.hh"
#include "BitRate.hh"
#include "Subscriber.hh"
#include "DistributionSessionEvents.hh"
#include "DistributionSessionSubscription.hh"
#include "NfServer.hh"

namespace reftools::mbstf {
    class FECConfig;
}

namespace fiveg_mag_reftools {
    class CJson;
}

namespace reftools::mbstf {
    class CreateReqData;
    class DistSession;
    class DistSessionSubscription;
    class ObjDistributionData;
    class TunnelAddress;
}

MBSTF_NAMESPACE_START

class Open5GSEvent;
class Open5GSSBIStream;
class Open5GSSBIMessage;
class Open5GSSBIRequest;
class Open5GSTimer;
class TimerFunc;
class Controller;
class SsmPort;

class DistributionSession : public std::enable_shared_from_this<DistributionSession>, public Subscriber {
public:
    using SysTimeMS = std::chrono::system_clock::time_point;

    DistributionSession(fiveg_mag_reftools::CJson &json, bool as_request);
    //DistributionSession(const std::shared_ptr<reftools::mbstf::CreateReqData> &create_req_data);
    DistributionSession() = delete;
    DistributionSession(DistributionSession &&other) = delete;
    DistributionSession(const DistributionSession &other) = delete;
    DistributionSession &operator=(DistributionSession &&other) = delete;
    DistributionSession &operator=(const DistributionSession &other) = delete;

    virtual ~DistributionSession();

    fiveg_mag_reftools::CJson json(bool as_request = false, bool include_subscription_location = false) const;

    /** The Distribution Session on its own, without the creation response wrapper.
     *
     * TS 29.581 V18.6.0 table 6.1.3.3.3.3-3 gives the GET 200 body as DistSession and table
     * 6.1.3.3.3.1-3 gives the PATCH 200 body as DistSession; only the POST 201 body is
     * CreateRspData, table 6.1.3.2.3.1-3.
     */
    fiveg_mag_reftools::CJson distSessionJson(bool include_subscription_location = false) const;

    static const std::shared_ptr<DistributionSession> &find(const std::string &id); // throws std::out_of_range if id does not exist
    const std::string &distributionSessionId() const { return m_distributionSessionId; };
    const std::shared_ptr<reftools::mbstf::CreateReqData> &distributionSessionReqData() const {return m_createReqData;};
    DistributionSession &distributionSessionReqData(const std::shared_ptr<reftools::mbstf::CreateReqData> &req_data);
    const SysTimeMS &generated() const {return m_generated;};
    const std::string &hash() const {return m_hash;};
    void setController(std::shared_ptr<Controller> controller) {m_controller = controller;};
    const std::shared_ptr<Controller> &controller() const {return m_controller;};
    /** The source address and port this session holds on the shared packet ingest port, if it uses it (type-erased: it is a
     *  PacketIngester::SharedLink). Taken when the session is defined, so that a pair another session uses is refused in
     *  the answer to the create request, and kept until the session has gone. */
    const std::shared_ptr<void> &sharedIngestReservation() const {return m_sharedIngestReservation;};

    virtual void processEvent(Event &event, SubscriptionService &event_service);
    static bool processEvent(Open5GSEvent &event);

    const reftools::mbstf::DistSessionState &getState() const;
    DistributionSession &setState(const reftools::mbstf::DistSessionState &state);
    /* Makes this session INACTIVE from the event thread rather than the calling one, for a failure
       found on a packager or ingester thread: becoming INACTIVE stops those threads, which cannot be
       done from one of them, nor while it holds the locks they wait on.
       TS 26.502 V18.6.0 clause 5.5.1, step 9: "the state of the MBS Distribution Session in the MBSTF may transition through DEACTIVATING to INACTIVE (see step 4 in clause 4.6.1) in case of a severe fault." */
    void requestInactive();
    const reftools::mbstf::ObjDistributionData::ObjAcquisitionIdsPullType &getObjectAcquisitionPullUrls() const;
    const std::string &getObjectDistributionOperatingMode() const;
    const SsmPort getSsmPort() const;
    uint64_t getTSI() const;
    const std::optional<std::shared_ptr<reftools::mbstf::TunnelAddress>> &getTunnel() const;
    /** The address of the tunnel endpoint of the MB-UPF as text: its IPv4 address, or its IPv6 address when it has no IPv4 one. */
    std::optional<std::string> getTunnelAddr() const;
    in_port_t getTunnelPortNumber() const;
    uint32_t getRateLimit() const;
    std::optional<BitRate> getMbr() const;
    /** DistSession.fecInformation (TS 29.581 clause 6.1.6.2.5, TS 29.580 V18.8.0 clause 6.2.6.2.14
     *  FECConfig), unset when the create request did not carry it. */
    std::optional<std::shared_ptr<reftools::mbstf::FECConfig>> getFecInformation() const;
    const std::optional<std::string> &getObjectIngestBaseUrl() const;
    /** ObjDistributionData.objRepairIngestBaseUrl, the ingest endpoint of the MBS AS that the ingested objects are published to (TS 29.581 clause 6.1.6.2.5). */
    const std::optional<std::string> &getObjectRepairIngestBaseUrl() const;
    const std::string &getObjectAcquisitionMethod() const;
    void setObjectIngestBaseUrl(std::string ingestBaseUrl);
    const std::optional<std::string> &getObjectAcquisitionPushId() const;
    bool setObjectAcquisitionIdPush(std::optional<std::string> &id);
    const std::optional<std::string> &objectDistributionBaseUrl() const;

    /** The number of Status Subscriptions that this Distribution Session holds. */
    size_t subscriptionCount() const { return m_eventSubscriptions.size(); }
    const std::string &addSubscription(const std::shared_ptr<reftools::mbstf::DistSessionSubscription> &dist_session_susbc);
    const std::string &addSubscription(fiveg_mag_reftools::CJson &json, bool as_request=true);
    const DistributionSessionSubscription &getSubscription(const std::string &subscription_id) const;
    void updateSubscription(const std::string &subscription_id, fiveg_mag_reftools::CJson &json, bool as_request=true);
    void removeSubscription(const std::string &subscription_id);

    const DistributionSessionEvents &eventTimestamps() const { return m_eventTimestamps; };

    void haveEmptyQueue();

    /** The initial data of the session's ingest has arrived (the first object of an Object Distribution Session, the first packet of a Packet one).
     *
     * Called by the controller of a session that is not reported ESTABLISHED until then (Controller::requiresInitialData()), from the thread that
     * ingested the data. Reports DATA_INGEST_SESSION_ESTABLISHED, and has the session go on to the state that was requested for it once the event
     * loop is free. Does nothing when the session was not waiting for the data.
     */
    void initialDataIngested();

    /** Report SESSION_DEACTIVATED before the session is deleted, if it is active
     * The subscriptions go with the session, so the report is sent now rather than queued.
     */
    void reportReleased();

private:
    class InitStateAction;
    class StateTransitionAction;
    class EmptyQueueAction;

    class Action {
    public:
        typedef enum {
            INIT_STATE,
            STATE_TRANSITION,
            EMPTY_QUEUE
        } ActionType;

        Action(ActionType typ): m_type(typ) {};
        virtual ~Action() {};

        ActionType getType() const { return m_type; };

        static InitStateAction initState();
        static StateTransitionAction stateTransition(reftools::mbstf::DistSessionState::Enum new_state);
        static EmptyQueueAction emptyQueue();
    protected:
        ActionType m_type;
    };

    class InitStateAction : public Action {
    public:
        InitStateAction() :Action(Action::INIT_STATE) {};
    };

    class StateTransitionAction : public Action {
    public:
        StateTransitionAction(reftools::mbstf::DistSessionState::Enum new_state) :Action(Action::STATE_TRANSITION), m_newState(new_state) {};
        virtual ~StateTransitionAction() {};

        reftools::mbstf::DistSessionState::Enum newState() const { return m_newState; };

    private:
        reftools::mbstf::DistSessionState::Enum m_newState;
    };

    class EmptyQueueAction : public Action {
    public:
        EmptyQueueAction() :Action(Action::EMPTY_QUEUE) {};
    };

    void _transitionTo(reftools::mbstf::DistSessionState::Enum new_state);
    void _changeState(void (DistributionSession::*f)(const DistributionSession::Action &action));
    void _haveEmptyQueue();
    void _constructedState(const Action &action);
    void _inactiveState(const Action &action);
    void _establishedState(const Action &action);
    void _activeState(const Action &action);
    void _deactivatingState(const Action &action);
    void _setLastUsed();
    void _setHash();
    void _registerEvent(DistributionSessionEvents::EventTypeBitMask event_type);
    void _sendSubscriptionNotifications();

    static void _apiSessionCreate(Open5GSSBIStream &stream, Open5GSSBIMessage &message, Open5GSSBIRequest &request,
                           const std::optional<NfServer::InterfaceMetadata> &api,
                           const NfServer::AppMetadata &app_meta);
    void _apiSessionDelete(Open5GSSBIStream &stream, Open5GSSBIMessage &message, Open5GSSBIRequest &request,
                           const std::optional<NfServer::InterfaceMetadata> &api,
                           const NfServer::AppMetadata &app_meta);
    std::shared_ptr<reftools::mbstf::DistSession> _distSessionRepresentation(bool include_subscription_location) const;

    void _apiSessionPatch(Open5GSSBIStream &stream, Open5GSSBIMessage &message, Open5GSSBIRequest &request,
                          const std::optional<NfServer::InterfaceMetadata> &api,
                          const NfServer::AppMetadata &app_meta);
    void _apiSessionGet(Open5GSSBIStream &stream, Open5GSSBIMessage &message, Open5GSSBIRequest &request,
                        const std::optional<NfServer::InterfaceMetadata> &api,
                        const NfServer::AppMetadata &app_meta);

    void _apiSubscriptionCreate(Open5GSSBIStream &stream, Open5GSSBIMessage &message, Open5GSSBIRequest &request,
                                const std::optional<NfServer::InterfaceMetadata> &api,
                                const NfServer::AppMetadata &app_meta);
    /** POST .../dist-sessions/{distSessionRef}/in-band-metadata: the carrier of a metadata unit (an updated Session Description, an updated Associated Delivery
     *  Procedure Description) that the MBSTF sends as a file in the FLUTE session of the Distribution Session. The Content-Type of the request is the media type of
     *  the file, its Content-Location the URL that identifies the file in the FLUTE session, and its content the file. */
    void _apiInBandMetadataCreate(Open5GSSBIStream &stream, Open5GSSBIMessage &message, Open5GSSBIRequest &request,
                                  const std::optional<NfServer::InterfaceMetadata> &api,
                                  const NfServer::AppMetadata &app_meta);
    /** GET .../dist-sessions/{distSessionRef}/in-band-metadata: the MIKEY message (application/mikey) that carries the MTK that the MBSTF made (mbstf.objectProtection with an msk),
     *  which the MBSF reads, with the MSK that it has, to get the MTK and its key identifier (TS 33.501 clause W.4.1.2). 404 when the MBSTF did not make the MTK. */
    void _apiInBandMetadataGet(Open5GSSBIStream &stream, Open5GSSBIMessage &message, Open5GSSBIRequest &request,
                               const std::optional<NfServer::InterfaceMetadata> &api,
                               const NfServer::AppMetadata &app_meta);
    /** Send a metadata unit (a file of the FLUTE session that is not an object of the service) in the FLUTE session of the Distribution Session, as the carrier does for a POST of the MBSF.
     *  @return false when the session has no FLUTE session to send it in (it is not ACTIVE, or its distribution method or operating mode sends none outside its object list). */
    bool sendMetadataUnit(const std::string &media_type, const std::string &location, const std::string &content);
    /** The MBSTF multicasts the MIKEY message of an MTK that it made, in the FLUTE session of an Object Distribution Session and, for a Packet Distribution Session whose stream is protected
     *  with SRTP, to UDP port 2269 at the IP destination address of the RTP traffic, when the session is activated, when there is a new MTK and, with mbstf.objectProtection.mtkRepeat, at
     *  that interval; a new MTK is made, when the MTK in use has run its mtkLifetime, before the message is sent. Nothing is sent while the session is not ACTIVE, and the sending stops
     *  when it leaves that state (the distribution of the MTK of an inactive session is deferred until it is re-activated).
     *  Basis: 3GPP TS 33.501 V19.7.0, clause W.4.1.2. */
    void startMtkDelivery();
    void stopMtkDelivery();
    void deliverMtk();
    void armMtkTimer();
    void _apiSubscriptionDelete(const DistributionSessionSubscription &dist_sess_subsc,
                                Open5GSSBIStream &stream, Open5GSSBIMessage &message, Open5GSSBIRequest &request,
                                const std::optional<NfServer::InterfaceMetadata> &api,
                                const NfServer::AppMetadata &app_meta);
    void _apiSubscriptionPatch(const DistributionSessionSubscription &dist_sess_subsc,
                               Open5GSSBIStream &stream, Open5GSSBIMessage &message, Open5GSSBIRequest &request,
                               const std::optional<NfServer::InterfaceMetadata> &api,
                               const NfServer::AppMetadata &app_meta);

    std::shared_ptr<reftools::mbstf::CreateReqData> m_createReqData;
    SysTimeMS m_generated;
    SysTimeMS m_lastUsed;
    std::string m_hash;
    std::string m_distributionSessionId;
    std::shared_ptr<Controller> m_controller;
    std::unique_ptr<TimerFunc> m_mtkTimerFunc;       //!< fires when the MIKEY message of the MTK is to be sent again, see startMtkDelivery()
    std::shared_ptr<Open5GSTimer> m_mtkTimer;
    std::shared_ptr<void> m_sharedIngestReservation; //!< PacketIngester::SharedLink, see sharedIngestReservation()
    std::map<std::string, DistributionSessionSubscription> m_eventSubscriptions;
    std::function<void(const Action&)> m_currentStateFunction;
    std::atomic_bool m_awaitingInitialData; //!< in the ESTABLISHED state, but not yet reported so: see initialDataIngested()
    DistributionSessionEvents m_eventTimestamps;
    std::optional<std::string> m_subscriptionLocation;
};

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
#endif /* _MBS_TF_DISTRIBUTION_SESSION_HH_ */
