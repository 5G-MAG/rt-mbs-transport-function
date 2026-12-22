/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: objDistributionBaseUrl without objIngestBaseUrl, unit test
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Covers the check that DistributionSession makes of the object ingest base URL and the object distribution base URL of an object
 * Distribution Session, when the session is created and when it is updated. The same rule is on the cards of the 5G-MAG project boards
 * as case b4cd68b9ffd3 (ProjectTrackers #602, Object distribution base URL of TS 26.502) and case 1bec996b7a36 (ProjectTrackers #637,
 * objIngestBaseUrl of TS 29.581).
 */

#include <cstdio>
#include <memory>
#include <optional>
#include <string>

#include "ogs-core.h"

#include "common.hh"
#include "DistributionSession.hh"
#include "ModelParamsException.hh"
#include "ObjectController.hh"
#include "openapi/model/CreateReqData.h"
#include "openapi/model/ModelException.hh"
#include "openapi/model/ProblemCause.hh"

using namespace com::fiveg_mag::ref_tools::mbstf;
using fiveg_mag_reftools::CJson;
using fiveg_mag_reftools::ModelException;
using fiveg_mag_reftools::ProblemCause;

static int g_pass = 0;
static int g_fail = 0;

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

/* An ObjectController that does nothing: a session that is updated is told to reconfigure its controller and to change state, and the
 * checks of the update that this test covers come before that. */
class IdleController : public ObjectController {
public:
    IdleController(DistributionSession &session) : ObjectController(session) {};
    virtual ~IdleController() {};

    virtual void processEvent(Event &, SubscriptionService &) override {};
    virtual void reconfigurePushObjectIngester() override {};
    virtual void reconfigurePullObjectIngesters() override {};
    virtual void reconfigureObjectPackager() override {};
    virtual void flushPackagerQueue() override {};

protected:
    virtual void initPushObjectIngester() override {};
    virtual void initPullObjectIngesters() override {};
    virtual void setObjectPackager() override {};
    virtual void activateObjectPackager() override {};
    virtual void deactivateObjectPackager() override {};
};

static const char *const INGEST = "http://origin.example/media/";
static const char *const DISTRIBUTION = "http://distribution.example/media/";
static const char *const MISSING_PARAMETER = "distSession.objDistributionData.objIngestBaseUrl";

/* The create request of an object Distribution Session with the acquisition method given, and the base URLs given or left out. */
static CJson request(const std::string &acquisition_method, const std::optional<std::string> &ingest_base_url,
                     const std::optional<std::string> &distribution_base_url)
{
    std::string json = R"({"distSession": {"distSessionId": "cab87e4b-01b1-4138-9018-7d30bcb1606b", "distSessionState": "INACTIVE",
        "mbUpfTunAddr": {"ipv4Addr": "127.0.0.7", "portNumber": 5678}, "mbr": "10 Mbps",
        "upTrafficFlowInfo": {"transportSessionId": 1001, "srcIpAddr": {"ipv4Addr": "127.0.0.7"},
                              "destIpAddr": {"ipv4Addr": "232.0.0.1"}, "portNumber": 5000},
        "objDistributionData": {"objDistributionOperatingMode": "SINGLE", "objAcquisitionMethod": ")" + acquisition_method + "\"";
    if (acquisition_method == "PULL") json += R"(, "objAcquisitionIdsPull": ["object1"])";
    if (ingest_base_url) json += ", \"objIngestBaseUrl\": \"" + ingest_base_url.value() + "\"";
    if (distribution_base_url) json += ", \"objDistributionBaseUrl\": \"" + distribution_base_url.value() + "\"";
    json += "}}}";
    return CJson::parse(json);
}

/* What creating the session does: nothing is thrown (accepted), or the exception that refused it. */
struct Outcome {
    bool accepted;
    std::string parameter;
    bool missing_ie;   ///< the cause is MANDATORY_IE_MISSING
};

static Outcome create(const std::string &acquisition_method, const std::optional<std::string> &ingest_base_url,
                      const std::optional<std::string> &distribution_base_url)
{
    CJson json = request(acquisition_method, ingest_base_url, distribution_base_url);
    try {
        DistributionSession session(json, true);
    } catch (const ModelException &ex) {
        return Outcome{false, ex.parameter, ex.cause && ex.cause.value() == ProblemCause::MANDATORY_IE_MISSING};
    }
    return Outcome{true, std::string(), false};
}

/* The same session updated: the update request is the create request of the session with the base URLs given. Returns the first invalid
 * parameter that the refusal names, or none when the update is accepted. */
struct Updated {
    bool accepted;
    std::string parameter;
};

static Updated update(const std::string &acquisition_method, const std::optional<std::string> &ingest_base_url,
                      const std::optional<std::string> &distribution_base_url)
{
    CJson created = request(acquisition_method, INGEST, DISTRIBUTION);
    DistributionSession session(created, true);
    session.setController(std::make_shared<IdleController>(session));
    CJson changed = request(acquisition_method, ingest_base_url, distribution_base_url);
    std::shared_ptr<reftools::mbstf::CreateReqData> req(new reftools::mbstf::CreateReqData(changed, true));
    try {
        session.distributionSessionReqData(req);
    } catch (const ModelParamsException &ex) {
        return Updated{false, ex.invalidParams.empty() ? std::string() : ex.invalidParams.begin()->first};
    }
    return Updated{true, std::string()};
}

/* Case b4cd68b9ffd3 (ProjectTrackers #602) and case 1bec996b7a36 (ProjectTrackers #637):
 *
 * TS 29.581 V19.3.0 Table 6.1.6.2.5-1: “This IE shall be present if the object Distribution base URL (within the "objDistributionBaseUrl") is present.”
 *
 * TS 26.502 V19.6.0 Table 4.5.6-2: "If present, the optional Object ingest base URL shall also be present."
 *
 * TS 29.500 V19.7.1 Table 5.2.7.2-1: “or conditional IE but mandatory required, for an HTTP method is not included in the request.”
 *
 * With the pull-based object acquisition method the object ingest base URL comes in the request, so a request that has an
 * objDistributionBaseUrl and no objIngestBaseUrl is refused as an IE that is missing (400 Bad Request, MANDATORY_IE_MISSING). With the
 * push-based method it is the MBSTF that gives the object ingest base URL, in its response:
 *
 * TS 29.581 V19.3.0 Table 6.1.6.2.5-1: “When the "objAcquisitionMethod" attribute is set to "PUSH", this attribute may be provided by the MBSTF in the response to the creation and/or update/modification request of the MBS Distribution Session.”
 */
static void case_b4cd68b9ffd3_1bec996b7a36_objDistributionBaseUrl_needs_objIngestBaseUrl()
{
    const auto without_ingest = create("PULL", std::nullopt, DISTRIBUTION);
    check(!without_ingest.accepted, "a pull-based session with an objDistributionBaseUrl and no objIngestBaseUrl is refused");
    check(without_ingest.parameter == MISSING_PARAMETER, "the refusal names objIngestBaseUrl as the parameter");
    check(without_ingest.missing_ie, "the refusal has the cause MANDATORY_IE_MISSING");

    check(create("PULL", INGEST, DISTRIBUTION).accepted, "a pull-based session with both base URLs is accepted");
    check(create("PULL", INGEST, std::nullopt).accepted, "a pull-based session with an objIngestBaseUrl and no objDistributionBaseUrl is accepted");
    check(create("PULL", std::nullopt, std::nullopt).accepted, "a pull-based session with neither base URL is accepted");

    check(create("PUSH", std::nullopt, DISTRIBUTION).accepted,
          "a push-based session with an objDistributionBaseUrl and no objIngestBaseUrl is accepted: the MBSTF gives the object ingest base URL");
    check(create("PUSH", INGEST, DISTRIBUTION).accepted, "a push-based session with both base URLs is accepted");

    /* an update that leaves the session in that state is refused as well */
    const auto removed = update("PULL", std::nullopt, DISTRIBUTION);
    check(!removed.accepted && removed.parameter == MISSING_PARAMETER,
          "an update that takes the objIngestBaseUrl away from a pull-based session that has an objDistributionBaseUrl is refused");
    check(update("PULL", INGEST, DISTRIBUTION).accepted, "an update that keeps both base URLs is accepted");
    check(update("PULL", std::nullopt, std::nullopt).accepted, "an update that takes both base URLs away is accepted");
}

int main(int argc, char *argv[])
{
    ogs_core_initialize();
    initialise_logging();

    case_b4cd68b9ffd3_1bec996b7a36_objDistributionBaseUrl_needs_objIngestBaseUrl();

    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
