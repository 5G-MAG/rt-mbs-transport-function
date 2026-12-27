/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: the Retry-After header field of the 429 and 503 answers, test of the daemon
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Case 1279e15560da (Distribution Session control in the MBSTF, the errors of TS 29.500 table 5.2.7.2-1 that a producer shall be able to generate), the leftover of the batch
 * that gave the causes of congestion: the answer that turns a request away for an overload says how long the consumer is to wait. Starts the real open5gs-mbstfd (its path is the
 * first argument) with the limits of mbstf.maxNfRequestRate, mbstf.maxRequestRate, mbstf.maxResources and mbstf.maxDistributionSessions, with and without mbstf.retryAfter.
 *
 * TS 29.500 V19.7.1 clause 6.4.2.3: “The HTTP header field "Retry-After" may be added in the response to indicate how long the NF Service Consumer has to wait before making a new request.”
 *
 * TS 29.500 V19.7.1 clause 6.4.2.2: “Also, the HTTP header field "Retry-After" may be added in the response to convey an estimated time (in number of seconds) for the recovery of the service.”
 *
 * The 429 of the limits of a rate counts requests in windows of a second, so the NF knows when a request is counted in a new window and says it: Retry-After 1, or the operator's
 * mbstf.retryAfter. The 503 of a limit on what the NF holds has nothing to estimate the recovery from (a session ends when its owner ends it), so the header field is
 * given with it only when the operator gives the estimate in mbstf.retryAfter.
 */

#include "ApiDaemonSupport.hh"

using namespace apitest;

/* A burst of requests at the NF, and the first answer that is 429. */
static std::optional<Reply> firstTooMany(const std::string &url, int requests)
{
    for (int i = 0; i < requests; i++) {
        const Reply reply = request("GET", url + "/00000000-0000-0000-0000-000000000000");
        if (reply.answered && reply.status == 429) return reply;
    }
    return std::nullopt;
}

int main(int argc, char **argv)
{
    if (argc < 2) { std::printf("usage: %s <path of open5gs-mbstfd>\n", argv[0]); return 2; }
    const std::string daemon_path(argv[1]);
    if (!makeTestDirectory("/tmp/mbstf-retry-after-XXXXXX")) { std::printf("mkdtemp failed\n"); return 2; }
    curl_global_init(CURL_GLOBAL_DEFAULT);

    const std::string first = "11111111-1111-4111-8111-111111111111", second = "22222222-2222-4222-8222-222222222222";

    /* the 429 of the limits of the rate, with the second of the window that they count in */
    for (const char *limit : {"maxNfRequestRate", "maxRequestRate"}) {
        const unsigned api_port = freePort();
        Daemon running(daemon_path, configuration(api_port, std::string("  ") + limit + ": 2\n"), std::string("rate-") + limit);
        const std::string url = base(api_port);
        waitForDaemon(url);
        const auto refused = firstTooMany(url, 30);
        check(refused.has_value(), std::string("with ") + limit + " of 2 a burst of requests is answered 429");
        if (refused) check(refused->header("retry-after") == "1", std::string("the 429 of ") + limit + " says to wait 1 second, the window that it counts in (got \"" + refused->header("retry-after") + "\")");
    }

    /* the 429 with the operator's estimate */
    {
        const unsigned api_port = freePort();
        Daemon running(daemon_path, configuration(api_port, "  maxNfRequestRate: 2\n  retryAfter: 30\n"), "rate-set");
        const std::string url = base(api_port);
        waitForDaemon(url);
        const auto refused = firstTooMany(url, 30);
        check(refused.has_value() && refused->header("retry-after") == "30", "with mbstf.retryAfter of 30 the 429 says 30");
    }

    /* the 503 of the limits on what the NF holds, with and without the estimate */
    struct Congestion { const char *limit; const char *cause; };
    for (const Congestion &c : {Congestion{"maxResources", "NF_CONGESTION"}, Congestion{"maxDistributionSessions", "NF_SERVICE_CONGESTION"}}) {
        for (const bool estimate : {false, true}) {
            const unsigned api_port = freePort();
            Daemon running(daemon_path, configuration(api_port, std::string("  ") + c.limit + ": 1\n" + (estimate ? "  retryAfter: 45\n" : "")), std::string("held-") + c.limit + (estimate ? "-set" : ""));
            const std::string url = base(api_port);
            waitForDaemon(url);
            check(request("POST", url, session(first)).status == 201, std::string("with ") + c.limit + " of 1 the first Distribution Session is created");
            const Reply refused = request("POST", url, session(second));
            check(refused.answered && refused.status == 503 && causeIs(refused, c.cause), std::string("the second is answered 503 with the cause ") + c.cause + " (got " + std::to_string(refused.status) + ")");
            if (estimate) check(refused.header("retry-after") == "45", std::string("with mbstf.retryAfter of 45 the 503 of ") + c.limit + " says 45 (got \"" + refused.header("retry-after") + "\")");
            else check(refused.header("retry-after").empty(), std::string("without mbstf.retryAfter the 503 of ") + c.limit + " has no Retry-After, there is nothing to estimate the recovery from");
        }
    }

    /* an answer that is not for an overload has none */
    {
        const unsigned api_port = freePort();
        Daemon running(daemon_path, configuration(api_port, "  retryAfter: 30\n"), "not-overload");
        const std::string url = base(api_port);
        waitForDaemon(url);
        const Reply missing = request("GET", url + "/00000000-0000-0000-0000-000000000000");
        check(missing.answered && missing.status == 404 && missing.header("retry-after").empty(), "a 404 has no Retry-After (got " + std::to_string(missing.status) + ")");
    }

    /* what is no number of seconds stops the daemon */
    for (const char *bad : {"0", "-5", "soon", "86401"}) {
        Daemon d(daemon_path, configuration(freePort(), std::string("  retryAfter: ") + bad + "\n"), std::string("bad-") + bad);
        check(d.stoppedWithin(10s), std::string("mbstf.retryAfter: ") + bad + " stops the daemon at start");
    }

    curl_global_cleanup();
    std::filesystem::remove_all(g_dir);
    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
