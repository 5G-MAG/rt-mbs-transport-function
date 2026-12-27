/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: the query parameters that the Nmbstf-distsession API does not support, test of the daemon
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Case 1279e15560da (Distribution Session control in the MBSTF, the errors of TS 29.500 table 5.2.7.2-1 that a producer shall be able to generate), the 400 INVALID_QUERY_PARAM.
 * Starts the real open5gs-mbstfd (its path is the first argument) and sends requests with a query parameter in the URI, which the API has none of.
 *
 * TS 29.581 V19.3.0 clause 6.1.3.2.3.1: "Table 6.1.3.2.3.1-1: URI query parameters supported by the POST method on this resource"
 *
 * TS 29.500 V19.7.1 clause 5.2.9: "Unless specified otherwise for an API, a NF Service Producer that receives an HTTP request with one or more unsupported (i.e. not comprehended) query parameters shall:"
 *
 * TS 29.500 V19.7.1 clause 5.2.9: "reject the request with a 400 Bad Request including a ProblemDetails IE with:"
 *
 * TS 29.500 V19.7.1 clause 5.2.9: "the cause attribute set to INVALID_QUERY_PARAM;"
 *
 * TS 29.500 V19.7.1 clause 5.2.9: "the invalidParams attribute indicating the unsupported query parameters;"
 *
 * TS 29.500 V19.7.1 clause 5.2.9: "ignore the unsupported query parameters and respond to the request based on the rest of the request (e.g. other supported query parameters); or"
 *
 * The tables of URI query parameters of the methods of the API have the entry n/a, so each query parameter of a request is unsupported. For a method that is not safe (POST, PATCH,
 * DELETE) the clause leaves no choice and the request is rejected; for a safe method (GET) the clause lets the producer ignore the parameter or reject the request, so the
 * option mbstf.unsupportedQueryParameters is that choice (ignore, the default, or reject). The supportedFeatures that the clause has listed "if any" are not listed: the MBSTF
 * announces none.
 */

#include "ApiDaemonSupport.hh"

using namespace apitest;

static bool invalidParam(const Reply &reply, const std::string &name)
{
    return reply.answered && reply.status == 400 && causeIs(reply, "INVALID_QUERY_PARAM") &&
           reply.body.find("\"invalidParams\"") != std::string::npos && reply.body.find("\"" + name + "\"") != std::string::npos;
}

int main(int argc, char **argv)
{
    if (argc < 2) { std::printf("usage: %s <path of open5gs-mbstfd>\n", argv[0]); return 2; }
    const std::string daemon_path(argv[1]);
    if (!makeTestDirectory("/tmp/mbstf-query-XXXXXX")) { std::printf("mkdtemp failed\n"); return 2; }
    curl_global_init(CURL_GLOBAL_DEFAULT);

    const std::string id = "11111111-1111-4111-8111-111111111111";

    /* by default */
    {
        const unsigned api_port = freePort();
        Daemon running(daemon_path, configuration(api_port, ""), "default");
        const std::string url = base(api_port);
        waitForDaemon(url);
        const Reply post = request("POST", url + "?force=true&dryRun=1", session(id));
        const bool named = invalidParam(post, "force");
        if (!named) std::printf("      the answer: %s\n", post.body.substr(0, 400).c_str());
        check(named, "a POST with a query parameter is rejected 400, with the cause INVALID_QUERY_PARAM and the parameter in invalidParams (got " + std::to_string(post.status) + ")");
        check(invalidParam(post, "dryRun"), "and every unsupported parameter is named");
        check(post.body.find("supportedFeatures") == std::string::npos, "with no supportedFeatures, the MBSTF announces none");
        check(request("GET", url + "/" + id).status == 404, "the rejected POST created nothing");

        check(request("POST", url, session(id)).status == 201, "the same POST with no query parameter creates the Distribution Session");
        const Reply patch = request("PATCH", url + "/" + id + "?x=1", R"([{"op":"replace","path":"/mbr","value":"11 Mbps"}])", {}, "application/json-patch+json");
        check(invalidParam(patch, "x"), "a PATCH with a query parameter is rejected 400 INVALID_QUERY_PARAM (got " + std::to_string(patch.status) + ")");
        const Reply get = request("GET", url + "/" + id + "?x=1");
        check(get.answered && get.status == 200, "a GET with a query parameter is answered as if it had none, which the clause allows (200, got " + std::to_string(get.status) + ")");
        const Reply del = request("DELETE", url + "/" + id + "?x=1");
        check(invalidParam(del, "x"), "a DELETE with a query parameter is rejected 400 INVALID_QUERY_PARAM (got " + std::to_string(del.status) + ")");
        check(request("GET", url + "/" + id).status == 200, "and did not delete the Distribution Session");
        const Reply sub = request("POST", url + "/" + id + "/subscriptions?x=1", R"({"subscription": {"eventList": ["SESSION_ACTIVATED"], "notifyUri": "http://127.0.0.1:1/notify"}})");
        check(invalidParam(sub, "x"), "a POST to the subscriptions with a query parameter is rejected too (got " + std::to_string(sub.status) + ")");
    }

    /* the choice for the safe methods is the operator's */
    {
        const unsigned api_port = freePort();
        Daemon running(daemon_path, configuration(api_port, "  unsupportedQueryParameters: reject\n"), "reject");
        const std::string url = base(api_port);
        waitForDaemon(url);
        check(request("POST", url, session(id)).status == 201, "with mbstf.unsupportedQueryParameters: reject a Distribution Session is created");
        const Reply get = request("GET", url + "/" + id + "?x=1");
        check(invalidParam(get, "x"), "a GET with a query parameter is rejected 400 INVALID_QUERY_PARAM (got " + std::to_string(get.status) + ")");
        check(request("GET", url + "/" + id).status == 200, "a GET with none is served");
    }
    {
        const unsigned api_port = freePort();
        Daemon running(daemon_path, configuration(api_port, "  unsupportedQueryParameters: ignore\n"), "ignore");
        const std::string url = base(api_port);
        waitForDaemon(url);
        check(request("POST", url, session(id)).status == 201, "with mbstf.unsupportedQueryParameters: ignore a Distribution Session is created");
        check(request("GET", url + "/" + id + "?x=1").status == 200, "a GET with a query parameter is served");
        check(invalidParam(request("POST", url + "?x=1", session("22222222-2222-4222-8222-222222222222")), "x"), "a POST with one is rejected all the same");
    }

    /* what is neither stops the daemon */
    for (const char *bad : {"maybe", "", "Reject"}) {
        Daemon d(daemon_path, configuration(freePort(), std::string("  unsupportedQueryParameters: ") + (*bad ? bad : "\"\"") + "\n"), std::string("bad-") + (*bad ? bad : "empty"));
        check(d.stoppedWithin(10s), std::string("mbstf.unsupportedQueryParameters: ") + (*bad ? bad : "(empty)") + " stops the daemon at start");
    }

    curl_global_cleanup();
    std::filesystem::remove_all(g_dir);
    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
