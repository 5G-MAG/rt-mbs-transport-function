/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: the success response to the update of a Distribution Session, and the Location of a created one, test of the daemon
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Cases d61d0c96f7e3 and fca1d7ab2cd4 (ProjectTrackers #634, Distribution Session control in the MBSTF). Starts the real open5gs-mbstfd (its path is the first
 * argument) and asks its Nmbstf-distsession API over HTTP/2.
 *
 * d61d0c96f7e3, the Update service operation. The step of the procedure gives two outcomes:
 *
 * TS 29.581 V19.3.0 clause 5.2.2.3.1: “2a. On success, the MBSTF shall return "204 No Content";”
 *
 * TS 29.581 V19.3.0 clause 5.2.2.3.1: “2b. On success, the MBSTF shall return "200 OK" containing new resource representation of MBS distribution session;”
 *
 * The clause gives no condition for either, so the MBSTF answered the 200 every time and never the 204. mbstf.updateResponse (200, the default, or 204) says which one the MBSTF
 * answers with, and a consumer can ask for the other with the Prefer header field of RFC 7240 (return=minimal, return=representation), which is answered with Preference-Applied.
 * A value other than 200 and 204 stops the daemon at start.
 *
 * fca1d7ab2cd4, the Location of the 201 Created. Two sentences of TS 29.581 differ in the case of the name of the API:
 *
 * TS 29.581 V19.3.0 clause 6.1.3.2.3.1: “Contains the URI of the newly created resource, according to the structure: {apiRoot}/nmbstf-distSession/<apiVersion>/dist-sessions/{distSessionRef}”
 *
 * TS 29.581 V19.3.0 clause 6.1.1: “The <apiName> shall be "nmbstf-distsession".”
 *
 * The specification resolves it itself, as the server URL of the OpenAPI is {apiRoot}/nmbstf-distsession/v1 and
 *
 * TS 29.581 V19.3.0 clause A.1: “This Annex takes precedence when being discrepant to other parts of the specification with respect to the encoding of information elements and methods within the API(s).”
 *
 * So the Location has the name in lower case, as the API is served at, and this test pins it: the Location is the request URI of the POST with the identifier of the new session,
 * and that URI can be used (a GET of it answers 200).
 */

#include "ApiDaemonSupport.hh"

using namespace apitest;

static const std::string ID = "55555555-5555-4555-8555-555555555555";
static const std::string PATCH_TYPE = "application/json-patch+json";
static const std::string PATCH_BODY = R"([{"op": "replace", "path": "/objDistributionData/objIngestBaseUrl", "value": "http://origin.example/live2/"}])";

static void patch(const std::string &daemon, const std::string &settings, const std::string &name, const std::vector<std::string> &fields,
                  long status, const std::string &preference_applied, const std::string &what)
{
    const unsigned api_port = freePort();
    Daemon running(daemon, configuration(api_port, settings), name);
    const std::string url = base(api_port);
    if (!waitForDaemon(url)) { check(false, what + ": the daemon answers"); return; }
    const Reply created = request("POST", url, session(ID));
    check(created.status == 201, what + ": the Distribution Session is created (201, got " + std::to_string(created.status) + ")");
    const Reply updated = request("PATCH", url + "/" + ID, PATCH_BODY, fields, PATCH_TYPE);
    check(updated.answered && updated.status == status, what + ": the update is answered " + std::to_string(status) + " (got " + std::to_string(updated.status) + ")");
    if (status == 200) {
        check(updated.body.find("live2") != std::string::npos && updated.header("content-type").find("application/json") == 0,
              what + ": with the updated representation");
    } else {
        check(updated.body.empty(), what + ": with no content");
    }
    check(updated.header("preference-applied") == preference_applied, what + ": Preference-Applied is \"" + preference_applied + "\" (got \"" + updated.header("preference-applied") + "\")");
    const Reply read = request("GET", url + "/" + ID);
    check(read.status == 200 && read.body.find("live2") != std::string::npos, what + ": and the update is held (a GET answers the new base URL)");
}

static void the_location_has_the_name_of_the_api_in_lower_case(const std::string &daemon)
{
    const unsigned api_port = freePort();
    Daemon running(daemon, configuration(api_port, ""), "location");
    const std::string url = base(api_port);
    if (!waitForDaemon(url)) { check(false, "the daemon answers"); return; }
    const Reply created = request("POST", url, session(ID));
    check(created.status == 201, "a Distribution Session is created (201, got " + std::to_string(created.status) + ")");
    const std::string location = created.header("location");
    check(location == url + "/" + ID, "the Location is the request URI with the identifier of the session, the name of the API in lower case (got \"" + location + "\")");
    check(location.find("distSession") == std::string::npos, "and it has no capital S in nmbstf-distsession");
    const Reply read = request("GET", location);
    check(read.status == 200, "the Location can be used (a GET of it answers 200, got " + std::to_string(read.status) + ")");
}

int main(int argc, char **argv)
{
    if (argc < 2) { std::printf("usage: %s <path of open5gs-mbstfd>\n", argv[0]); return 2; }
    const std::string daemon(argv[1]);
    if (!makeTestDirectory("/tmp/mbstf-update-XXXXXX")) { std::printf("mkdtemp failed\n"); return 2; }
    curl_global_init(CURL_GLOBAL_DEFAULT);

    patch(daemon, "", "default", {}, 200, "", "by default");
    patch(daemon, "  updateResponse: 204\n", "set204", {}, 204, "", "with mbstf.updateResponse: 204");
    patch(daemon, "  updateResponse: 200\n", "set200", {}, 200, "", "with mbstf.updateResponse: 200");
    patch(daemon, "", "prefer-minimal", {"Prefer: return=minimal"}, 204, "return=minimal", "by default and Prefer: return=minimal");
    patch(daemon, "  updateResponse: 204\n", "prefer-representation", {"Prefer: respond-async, return=representation"}, 200, "return=representation",
          "with mbstf.updateResponse: 204 and Prefer: return=representation");

    for (const std::string value : {"201", "representation", "0"}) {
        Daemon running(daemon, configuration(freePort(), "  updateResponse: " + value + "\n"), "bad-" + std::to_string(std::hash<std::string>{}(value) % 1000));
        check(running.stoppedWithin(20s), "mbstf.updateResponse: " + value + " stops the daemon at start");
    }

    the_location_has_the_name_of_the_api_in_lower_case(daemon);

    curl_global_cleanup();
    std::filesystem::remove_all(g_dir);
    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
