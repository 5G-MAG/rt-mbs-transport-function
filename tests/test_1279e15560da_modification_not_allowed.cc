/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: the 403 MODIFICATION_NOT_ALLOWED of an update that changes an IE which may not be changed, test of the daemon
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Case 1279e15560da (Distribution Session control in the MBSTF, the errors of TS 29.500 table 5.2.7.2-1 that a producer shall be able to generate), the 403
 * MODIFICATION_NOT_ALLOWED. Starts the real open5gs-mbstfd (its path is the first argument) and sends it updates (JSON Patch) that change an IE the MBSTF does not let change.
 *
 * TS 29.581 V19.3.0 clause 6.1.7.1: "Protocol errors and application errors specified in table 5.2.7.2-1 of 3GPP TS 29.500 [4] shall be supported for an HTTP method if the corresponding HTTP status codes are specified as mandatory for that HTTP method in table 5.2.7.1-1 of 3GPP TS 29.500 [4]."
 *
 * TS 29.500 V19.7.1 clause 5.2.7.2: "The request is rejected because the contained modification instructions attempt to modify IE which is not allowed to be modified."
 *
 * TS 29.581 V19.3.0 clause 5.2.2.6.3: "The following information may be requested to be modified with array(PatchItem) structure (see Table 6.1.3.5.3.2-2):"
 *
 * The Distribution Session keeps what its creation fixed (the identifier, the operating mode, the tunnel address and the ingest method, the object repair exposure base URL that the
 * MBSTF assigns, the user plane flow information), and the subscription URI of a Status Subscription is read-only. An update that changes one of them is refused 403 with the cause
 * MODIFICATION_NOT_ALLOWED and the IE in invalidParams, and nothing is changed; an update that changes what may change is still done, and an update that is not valid for another
 * reason is still refused as it was (400).
 */

#include "ApiDaemonSupport.hh"

using namespace apitest;

static const std::string PATCH_TYPE = "application/json-patch+json";

static bool notAllowed(const Reply &reply, const std::string &parameter)
{
    return reply.answered && reply.status == 403 && causeIs(reply, "MODIFICATION_NOT_ALLOWED") &&
           reply.body.find("\"invalidParams\"") != std::string::npos && reply.body.find("\"" + parameter + "\"") != std::string::npos;
}

static Reply patch(const std::string &url, const std::string &operations)
{
    return request("PATCH", url, operations, {}, PATCH_TYPE);
}

int main(int argc, char **argv)
{
    if (argc < 2) { std::printf("usage: %s <path of open5gs-mbstfd>\n", argv[0]); return 2; }
    const std::string daemon_path(argv[1]);
    if (!makeTestDirectory("/tmp/mbstf-modification-XXXXXX")) { std::printf("mkdtemp failed\n"); return 2; }
    curl_global_init(CURL_GLOBAL_DEFAULT);

    const std::string id = "11111111-1111-4111-8111-111111111111";
    const unsigned api_port = freePort();
    Daemon running(daemon_path, configuration(api_port, ""), "default");
    const std::string url = base(api_port);
    waitForDaemon(url);

    check(request("POST", url, session(id)).status == 201, "a Distribution Session is created");
    const std::string resource = url + "/" + id;

    const Reply identifier = patch(resource, R"([{"op":"replace","path":"/distSessionId","value":"22222222-2222-4222-8222-222222222222"}])");
    check(notAllowed(identifier, "distSession.distSessionId"), "a change of the distSessionId is refused 403 MODIFICATION_NOT_ALLOWED (got " + std::to_string(identifier.status) + ")");
    const Reply mode = patch(resource, R"([{"op":"replace","path":"/objDistributionData/objDistributionOperatingMode","value":"CAROUSEL"}])");
    check(notAllowed(mode, "distSession.objDistributionData.objDistributionOperatingMode"), "a change of the objDistributionOperatingMode is refused 403 MODIFICATION_NOT_ALLOWED (got " + std::to_string(mode.status) + ")");
    const Reply flow = patch(resource, R"([{"op":"replace","path":"/upTrafficFlowInfo/portNumber","value":5001}])");
    check(notAllowed(flow, "distSession.upTrafficFlowInfo"), "a change of the upTrafficFlowInfo is refused 403 MODIFICATION_NOT_ALLOWED (got " + std::to_string(flow.status) + ")");
    const Reply repair = patch(resource, R"([{"op":"add","path":"/objDistributionData/objRepairExpBaseUrl","value":"http://other.example/repair/"}])");
    check(notAllowed(repair, "distSession.objDistributionData.objRepairExpBaseUrl"), "a change of the objRepairExpBaseUrl, which the MBSTF assigns, is refused 403 MODIFICATION_NOT_ALLOWED (got " + std::to_string(repair.status) + ")");

    const Reply read = request("GET", resource);
    check(read.status == 200 && read.body.find("\"STREAMING\"") != std::string::npos && read.body.find("5001") == std::string::npos && read.body.find("CAROUSEL") == std::string::npos && read.body.find("22222222") == std::string::npos,
          "and nothing was changed (a GET shows the session as it was)");

    const Reply allowed = patch(resource, R"([{"op":"replace","path":"/objDistributionData/objIngestBaseUrl","value":"http://origin2.example/live/"}])");
    check(allowed.answered && allowed.status == 200 && allowed.body.find("origin2.example") != std::string::npos, "an update of an IE that may change is done (200, got " + std::to_string(allowed.status) + ")");
    const Reply malformed = patch(resource, R"([{"op":"replace","path":"/objDistributionData/objIngestBaseUrl","value":5}])");
    check(malformed.answered && malformed.status == 400 && !causeIs(malformed, "MODIFICATION_NOT_ALLOWED"), "an update that is not valid for another reason is still refused 400 (got " + std::to_string(malformed.status) + ")");

    /* the Status Subscription: its subscription URI is read-only, the notification URI and the expiration time change */
    const Reply subscription = request("POST", resource + "/subscriptions", R"({"subscription": {"eventList": ["SESSION_ACTIVATED"], "notifyUri": "http://127.0.0.1:1/notify"}})");
    check(subscription.answered && subscription.status == 201, "a Status Subscription is created (201, got " + std::to_string(subscription.status) + ")");
    const std::string location = subscription.header("location");
    check(!location.empty(), "with a Location");
    /* the subscription resource holds no subscription URI (it is in the response to the creation of the Distribution Session), so a patch can only give one */
    const Reply uri = patch(location, R"([{"op":"add","path":"/distSessionSubscUri","value":"http://127.0.0.2:1/elsewhere"}])");
    check(notAllowed(uri, "distSessionSubscUri"), "a patch that gives the read-only subscription URI is refused 403 MODIFICATION_NOT_ALLOWED (got " + std::to_string(uri.status) + ")");
    const Reply notify = patch(location, R"([{"op":"replace","path":"/notifyUri","value":"http://127.0.0.1:1/notify2"}])");
    check(notify.answered && notify.status == 200, "a change of the notification URI is done (200, got " + std::to_string(notify.status) + ")");

    curl_global_cleanup();
    std::filesystem::remove_all(g_dir);
    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
