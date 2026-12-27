/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: the NF and the NF service that are not available, test of the daemon
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Case 1279e15560da (Distribution Session control in the MBSTF, the errors of TS 29.500 table 5.2.7.2-1 that a producer shall be able to generate), the daemon: starts the real
 * open5gs-mbstfd (its path is the first argument) with mbstf.unavailable and sends requests to its Nmbstf-distsession API over HTTP/2. The rules are tested on their own in
 * test_1279e15560da_unavailable_nf_and_services.cc; what this test proves is that the daemon answers with the 500 and the cause of the table when the operator has named the NF
 * or the service of the request, answers as before otherwise (without the setting, for a request that is no API of the service), and does not start with a name that is no
 * service of the MBSTF.
 *
 * TS 29.500 V19.7.1 Table 5.2.7.2-1: “The request is rejected due to the unavailability of the NF, and the requester may trigger an immediate re-selection of an alternative NF based on this information.”
 *
 * TS 29.500 V19.7.1 Table 5.2.7.2-1: “The request is rejected due to the unavailability of the NF service, and the requester may trigger an immediate re-selection of an alternative NF service based on this information.” */

#include "ApiDaemonSupport.hh"

using namespace apitest;

static bool answeredWith(const Reply &r, long status, const std::string &cause)
{
    const bool ok = r.answered && r.status == status && r.header("content-type").find("application/problem+json") != std::string::npos && causeIs(r, cause);
    if (!ok) std::printf("      status %ld%s, body %s\n", r.status, r.answered ? "" : " (no answer)", r.body.c_str());
    return ok;
}

/* A request that the API handler itself answered (the Distribution Session does not exist, the 404 of the handler), not refused before it. */
static bool reachedTheHandler(const Reply &r)
{
    const bool ok = r.answered && r.status == 404 && r.body.find("FAILOVER") == std::string::npos;
    if (!ok) std::printf("      status %ld%s, body %s\n", r.status, r.answered ? "" : " (no answer)", r.body.c_str());
    return ok;
}

int main(int argc, char **argv)
{
    if (argc < 2) { std::printf("usage: %s <path of open5gs-mbstfd>\n", argv[0]); return 2; }
    const std::string daemon_path(argv[1]);
    if (!makeTestDirectory("/tmp/mbstf-unavailable-XXXXXX")) { std::printf("mkdtemp failed\n"); return 2; }
    curl_global_init(CURL_GLOBAL_ALL);
    const std::string unknown = "/00000000-0000-0000-0000-000000000001";

    {
        const unsigned port = freePort();
        Daemon d(daemon_path, configuration(port, ""), "none");
        const bool up = waitForDaemon(base(port));
        check(up, "no mbstf.unavailable: the daemon starts");
        if (up) check(reachedTheHandler(request("GET", base(port) + unknown)), "no mbstf.unavailable, Nmbstf-distsession: the request reaches the API handler");
    }
    {
        const unsigned port = freePort();
        Daemon d(daemon_path, configuration(port, "  unavailable: nf\n"), "nf");
        for (int i = 0; i < 100 && !request("GET", base(port) + unknown).answered; i++) std::this_thread::sleep_for(200ms);
        check(answeredWith(request("GET", base(port) + unknown), 500, "NF_FAILOVER"), "the NF is not available, GET: 500 and the cause NF_FAILOVER");
        check(answeredWith(request("POST", base(port), session("3f5c2c1a-7d1e-4b57-9c53-0a1b2c3d4e5f")), 500, "NF_FAILOVER"), "the NF is not available, POST: 500 and the cause NF_FAILOVER");
        check(answeredWith(request("GET", std::string("http://") + API_HOST + ":" + std::to_string(port) + "/notify/v1/no-such-session/no-such-key"), 500, "NF_FAILOVER"),
              "the NF is not available, a request that is no API of the service: 500 and the cause NF_FAILOVER");
    }
    {
        const unsigned port = freePort();
        Daemon d(daemon_path, configuration(port, "  unavailable: nmbstf-distsession\n"), "service");
        for (int i = 0; i < 100 && !request("GET", base(port) + unknown).answered; i++) std::this_thread::sleep_for(200ms);
        check(answeredWith(request("GET", base(port) + unknown), 500, "NF_SERVICE_FAILOVER"), "the service is not available, GET: 500 and the cause NF_SERVICE_FAILOVER");
        check(answeredWith(request("POST", base(port), session("3f5c2c1a-7d1e-4b57-9c53-0a1b2c3d4e5f")), 500, "NF_SERVICE_FAILOVER"), "the service is not available, POST: 500 and the cause NF_SERVICE_FAILOVER");
        const Reply other = request("GET", std::string("http://") + API_HOST + ":" + std::to_string(port) + "/notify/v1/no-such-session/no-such-key");
        check(other.answered && other.body.find("FAILOVER") == std::string::npos, "a request that is no API of the service is answered as before");
    }
    {
        const unsigned port = freePort();
        Daemon d(daemon_path, configuration(port, "  unavailable: nmbstf-nothing\n"), "nothing");
        check(d.stoppedWithin(10s), "mbstf.unavailable with a name that is no service of the MBSTF: the daemon does not start");
        check(d.log().find("mbstf.unavailable") != std::string::npos && d.log().find("nmbstf-nothing") != std::string::npos, "the log names the setting and the name that cannot be used");
    }

    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
