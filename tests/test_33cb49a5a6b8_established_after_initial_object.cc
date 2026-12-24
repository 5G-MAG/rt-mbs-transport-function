/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: ESTABLISHED after the initial object, unit test of the session
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Case 33cb49a5a6b8 (ProjectTrackers #604, the MBSF and the MBSTF in the User Service provisioning procedure), the part of it that is the state of the
 * Distribution Session in the MBSTF. The same case is checked with the daemon in test_33cb49a5a6b8_initial_object_daemon.cc.
 *
 * TS 26.502 V19.6.0 clause 5.3: “On success, the state of the MBS Distribution Session in the MBSTF becomes ESTABLISHED; on failure, it remains INACTIVE (see step 2 in clause 4.6.1).”
 *
 * TS 26.502 V19.6.0 clause 5.3: “Success of this step varies according to the provisioned distribution method and its configuration.”
 *
 * TS 26.502 V19.6.0 clause 5.3: “Success may, for example, be defined as establishing a network association with the MBS Application Provider (using the additional parameters defined in table 4.5.6-3), or it may require successful ingest of an initial object from the MBS Application Provider (using the additional parameters defined in table 4.5.6-2).”
 *
 * The MBSTF reported DATA_INGEST_SESSION_ESTABLISHED as it entered the ESTABLISHED state, as the ingest was started, whether or not an object had come in.
 * A controller of an Object Distribution Session can now ask that the session is reported ESTABLISHED only after the first object (Controller::
 * requiresInitialData(), which the controller of the object methods answers from mbstf.objectSessionRequiresInitialObject for a session that pulls its
 * objects). The session then holds the event back, and keeps a request for the ACTIVE state from being taken up, until the controller says that the
 * object is in (DistributionSession::initialDataIngested()). A controller that asks nothing is as it was. This test uses a controller of its own, which
 * answers as it is told, in place of the configuration of an application.
 *
 * With the option --old-behaviour the event is reported as the state is entered whatever the controller asks, which the checks that expect it to wait must refuse.
 */

#include <chrono>
#include <cstdio>
#include <memory>
#include <string>
#include <thread>

#include "ogs-core.h"
#include "ogs-sbi.h" // include before "common.hh" to ensure correct logging domain

#include "common.hh"
#include "DistributionSession.hh"
#include "ObjectController.hh"
#include "openapi/model/DistSessionState.h"

using namespace com::fiveg_mag::ref_tools::mbstf;
using namespace std::literals;
using fiveg_mag_reftools::CJson;
using reftools::mbstf::DistSessionState;

static int g_pass = 0;
static int g_fail = 0;
static bool g_old_behaviour = false;

static void check(bool ok, const std::string &what)
{
    if (ok) {
        g_pass++;
        std::printf("INFO: %s passed.\n", what.c_str());
    } else {
        g_fail++;
        std::printf("ERROR: %s failed.\n", what.c_str());
    }
}

/* An ObjectController that starts no ingest and that asks for the initial object as it is told to. */
class WaitingController : public ObjectController {
public:
    WaitingController(DistributionSession &session, bool wait) : ObjectController(session), m_wait(wait) {};
    virtual ~WaitingController() {};

    virtual bool requiresInitialData() const override { return m_wait && !g_old_behaviour; };
    virtual void processEvent(Event &, SubscriptionService &) override {};
    virtual void reconfigurePushObjectIngester() override {};
    virtual void reconfigurePullObjectIngesters() override {};
    virtual void reconfigureObjectPackager() override {};
    virtual void flushPackagerQueue() override {};

    int establishCalls() const { return m_establishCalls; };

    virtual void establishActiveInputs() override { m_establishCalls++; ObjectController::establishActiveInputs(); };

protected:
    virtual void initPushObjectIngester() override {};
    virtual void initPullObjectIngesters() override {};
    virtual void setObjectPackager() override {};
    virtual void activateObjectPackager() override {};
    virtual void deactivateObjectPackager() override {};

private:
    bool m_wait;
    int m_establishCalls = 0;
};

static CJson request()
{
    return CJson::parse(R"({"distSession": {"distSessionId": "7a1d5a3e-3c36-4d5e-9c43-5f0d9f2d7a10", "distSessionState": "INACTIVE",
        "mbUpfTunAddr": {"ipv4Addr": "127.0.0.7", "portNumber": 5678}, "mbr": "10 Mbps",
        "upTrafficFlowInfo": {"transportSessionId": 1001, "srcIpAddr": {"ipv4Addr": "192.0.2.10"},
                              "destIpAddr": {"ipv4Addr": "232.1.2.3"}, "portNumber": 5000},
        "objDistributionData": {"objDistributionOperatingMode": "SINGLE", "objAcquisitionMethod": "PULL",
                                "objAcquisitionIdsPull": ["first.bin"]}}})");
}

static void request_state(DistributionSession &session, DistSessionState::Enum state)
{
    DistSessionState requested;
    requested = state;
    session.setState(requested);
}

static bool established(const DistributionSession &session)
{
    return session.eventTimestamps().dataIngestSessionEstablished.has_value();
}

static void a_controller_that_asks_nothing_is_established_as_before()
{
    CJson json = request();
    DistributionSession session(json, true);
    auto controller = std::make_shared<WaitingController>(session, false);
    session.setController(controller);

    request_state(session, DistSessionState::VAL_ESTABLISHED);
    check(controller->establishCalls() == 1, "the ingest is started when the session is ESTABLISHED");
    check(established(session), "a session that waits for no object is reported ESTABLISHED as the ingest is started");
}

static void a_session_that_waits_is_reported_when_the_object_is_in()
{
    CJson json = request();
    DistributionSession session(json, true);
    auto controller = std::make_shared<WaitingController>(session, true);
    session.setController(controller);

    request_state(session, DistSessionState::VAL_ESTABLISHED);
    check(controller->establishCalls() == 1, "the ingest is started when the session is ESTABLISHED, also when it waits for the object");
    check(!established(session), "a session that waits for the initial object is not reported ESTABLISHED before it is in");

    session.initialDataIngested();
    check(established(session), "it is reported ESTABLISHED once the initial object has been ingested");

    const auto first_report = session.eventTimestamps().dataIngestSessionEstablished;
    std::this_thread::sleep_for(5ms);
    session.initialDataIngested();
    check(session.eventTimestamps().dataIngestSessionEstablished == first_report, "and it is reported once: a later object is no news");
}

static void a_session_that_waits_is_not_reported_after_it_has_left_the_state()
{
    CJson json = request();
    DistributionSession session(json, true);
    auto controller = std::make_shared<WaitingController>(session, true);
    session.setController(controller);

    request_state(session, DistSessionState::VAL_ESTABLISHED);
    request_state(session, DistSessionState::VAL_INACTIVE);
    session.initialDataIngested();
    check(!established(session), "a session that was taken back to INACTIVE while it waited is not reported ESTABLISHED by an object that comes in later");

    request_state(session, DistSessionState::VAL_ESTABLISHED);
    check(controller->establishCalls() == 2 && !established(session), "and it waits for the object again when it is established again");
    session.initialDataIngested();
    check(established(session), "and is reported when that object is in");
}

static void the_active_state_is_not_taken_up_while_the_session_waits()
{
    CJson json = request();
    DistributionSession session(json, true);
    auto controller = std::make_shared<WaitingController>(session, true);
    session.setController(controller);

    request_state(session, DistSessionState::VAL_ESTABLISHED);
    request_state(session, DistSessionState::VAL_ACTIVE);
    check(!established(session), "a request for the ACTIVE state does not report the session ESTABLISHED while it waits for the object");
    check(!session.eventTimestamps().sessionActivated.has_value(), "and does not activate it");
}

int main(int argc, char **argv)
{
    for (int i = 1; i < argc; i++) {
        if (std::string(argv[i]) == "--old-behaviour") g_old_behaviour = true;
    }
    a_controller_that_asks_nothing_is_established_as_before();
    a_session_that_waits_is_reported_when_the_object_is_in();
    a_session_that_waits_is_not_reported_after_it_has_left_the_state();
    the_active_state_is_not_taken_up_while_the_session_waits();
    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
