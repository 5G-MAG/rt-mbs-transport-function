/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: limits of the NF as a whole that turn requests away when the MBSTF would be overloaded, test of the daemon
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Case 1279e15560da (Distribution Session control in the MBSTF, the errors of TS 29.500 table 5.2.7.2-1 that a producer shall be able to generate), the two causes of the NF
 * as a whole: 429 with NF_CONGESTION_RISK and 503 with NF_CONGESTION. The causes of the service (NF_SERVICE_CONGESTION_RISK, NF_SERVICE_CONGESTION) are those of
 * test_1279e15560da_overload_limits.cc. Starts the real open5gs-mbstfd (its path is the first argument), with and without mbstf.maxNfRequestRate and mbstf.maxResources,
 * and asks its Nmbstf-distsession API over HTTP/2. The window of a second and the other logic of the limits (AdmissionControl) are also checked without the daemon.
 *
 * TS 29.581 V19.3.0 clause 6.1.7.1: “Protocol errors and application errors specified in table 5.2.7.2-1 of 3GPP TS 29.500 [4] shall be supported for an HTTP method if the corresponding HTTP status codes are specified as mandatory for that HTTP method in table 5.2.7.1-1 of 3GPP TS 29.500 [4].”
 *
 * TS 29.500 V19.7.1 Table 5.2.7.2-1: “The request is rejected due to excessive traffic which, if continued over time, may lead to (or may increase) an overload situation of the NF instance.”
 *
 * TS 29.500 V19.7.1 Table 5.2.7.2-1: “The NF instance experiences congestion and performs overload control, which does not allow the request to be processed.”
 *
 * How full an NF is before it is overloaded is for the NF to say (TS 29.500 clause 6.4.2), so the two limits are the operator's, and neither is set unless the configuration
 * sets it. mbstf.maxResources counts the resources that the NF holds, the Distribution Sessions and the Status Subscriptions together, and turns away the request to create
 * one more with 503 NF_CONGESTION; mbstf.maxNfRequestRate turns away the requests over the number of a second with 429 NF_CONGESTION_RISK. The limits of the NF come before
 * those of the service, so that over both it is the NF that is said to be congested or at risk, as the MBSF does (mbsf.overloadControl). The MBSTF has one service, so the
 * requests that the service counts are the requests of the NF as well; it is the cause that differs.
 */

#include "ApiDaemonSupport.hh"
#include "AdmissionControl.hh"

using namespace apitest;
using namespace com::fiveg_mag::ref_tools::mbstf;

static void the_limits_work_without_the_daemon()
{
    using clock = AdmissionControl::clock;
    AdmissionControl::maxNfRequestRate(std::nullopt);
    AdmissionControl::maxResources(std::nullopt);
    const auto t0 = clock::now();
    bool refused = false;
    for (int i = 0; i < 1000; i++) refused = refused || AdmissionControl::nfRequestRateExceeded(t0);
    check(!AdmissionControl::resourceLimitReached(1000000) && !refused, "with no limit set nothing is turned away");

    AdmissionControl::maxResources(std::size_t(3));
    check(!AdmissionControl::resourceLimitReached(0) && !AdmissionControl::resourceLimitReached(2), "below the resource limit a request is taken");
    check(AdmissionControl::resourceLimitReached(3) && AdmissionControl::resourceLimitReached(4), "at the resource limit and over it a request is turned away");

    AdmissionControl::maxNfRequestRate(2u);
    check(!AdmissionControl::nfRequestRateExceeded(t0) && !AdmissionControl::nfRequestRateExceeded(t0 + 100ms), "the requests up to the rate limit in a second are taken");
    check(AdmissionControl::nfRequestRateExceeded(t0 + 200ms) && AdmissionControl::nfRequestRateExceeded(t0 + 999ms), "the request over it, until the second is out, is turned away");
    check(!AdmissionControl::nfRequestRateExceeded(t0 + 1000ms) && !AdmissionControl::nfRequestRateExceeded(t0 + 1100ms) && AdmissionControl::nfRequestRateExceeded(t0 + 1200ms),
          "the first request after the second is taken, and the window counts again from there");

    /* the limits of the NF and those of the service count apart */
    AdmissionControl::maxNfRequestRate(std::nullopt);
    AdmissionControl::maxRequestRate(1u);
    check(!AdmissionControl::nfRequestRateExceeded(t0) && !AdmissionControl::nfRequestRateExceeded(t0), "a limit of the service does not turn away at the limit of the NF");
    AdmissionControl::maxRequestRate(std::nullopt);
    AdmissionControl::maxResources(std::nullopt);
    check(!AdmissionControl::resourceLimitReached(10), "unsetting the limit takes it off");
}

static void a_resource_over_the_limit_is_answered_503(const std::string &daemon)
{
    const unsigned api_port = freePort();
    Daemon running(daemon, configuration(api_port, "  maxResources: 1\n"), "resources");
    const std::string url = base(api_port);
    waitForDaemon(url);

    const std::string first = "11111111-1111-4111-8111-111111111111", second = "22222222-2222-4222-8222-222222222222";
    const Reply created = request("POST", url, session(first));
    check(created.answered && created.status == 201, "with a limit of one resource the first Distribution Session is created (201, got " + std::to_string(created.status) + ")");

    const Reply refused = request("POST", url, session(second));
    check(refused.answered && refused.status == 503, "a second is answered 503 (got " + std::to_string(refused.status) + ")");
    const bool cause = causeIs(refused, "NF_CONGESTION");
    if (!cause) std::printf("      the answer: %s\n", refused.body.substr(0, 300).c_str());
    check(cause, "with the cause NF_CONGESTION, that of the NF and not that of the service");

    const Reply subscription = request("POST", url + "/" + first + "/subscriptions", R"({"subscription": {"eventList": ["SESSION_ACTIVATED"], "notifyUri": "http://127.0.0.1:1/notify"}})");
    check(subscription.answered && subscription.status == 503 && causeIs(subscription, "NF_CONGESTION"),
          "a Status Subscription is one more resource: 503 with the cause NF_CONGESTION (got " + std::to_string(subscription.status) + ")");

    const Reply read = request("GET", url + "/" + first);
    check(read.answered && read.status == 200, "the Distribution Session that is held is still served (200, got " + std::to_string(read.status) + ")");

    const Reply deleted = request("DELETE", url + "/" + first);
    check(deleted.answered && deleted.status == 204, "and can be released (204, got " + std::to_string(deleted.status) + ")");
    const Reply again = request("POST", url, session(second));
    check(again.answered && again.status == 201, "after which the second is created (201, got " + std::to_string(again.status) + ")");
}

static void a_subscription_counts_as_a_resource(const std::string &daemon)
{
    const unsigned api_port = freePort();
    Daemon running(daemon, configuration(api_port, "  maxResources: 2\n"), "subscriptions");
    const std::string url = base(api_port);
    waitForDaemon(url);

    const std::string first = "11111111-1111-4111-8111-111111111111", second = "22222222-2222-4222-8222-222222222222";
    check(request("POST", url, session(first)).status == 201, "with a limit of two resources the Distribution Session is created");
    const Reply subscription = request("POST", url + "/" + first + "/subscriptions", R"({"subscription": {"eventList": ["SESSION_ACTIVATED"], "notifyUri": "http://127.0.0.1:1/notify"}})");
    check(subscription.answered && subscription.status == 201, "and the Status Subscription is the second resource (201, got " + std::to_string(subscription.status) + ": " + subscription.body.substr(0, 200) + ")");
    const Reply refused = request("POST", url, session(second));
    check(refused.answered && refused.status == 503 && causeIs(refused, "NF_CONGESTION"), "a second Distribution Session is then turned away: 503 and NF_CONGESTION (got " + std::to_string(refused.status) + ")");
}

static void a_request_over_the_rate_is_answered_429(const std::string &daemon)
{
    const unsigned api_port = freePort();
    Daemon running(daemon, configuration(api_port, "  maxNfRequestRate: 5\n"), "rate");
    const std::string url = base(api_port);
    waitForDaemon(url);
    std::this_thread::sleep_for(1200ms); // a window of its own

    int admitted = 0, turned_away = 0;
    Reply last_429;
    for (int i = 0; i < 30; i++) {
        const Reply reply = request("GET", url + "/00000000-0000-0000-0000-000000000000");
        if (reply.status == 404) admitted++;
        if (reply.status == 429) { turned_away++; last_429 = reply; }
    }
    check(admitted >= 1 && admitted <= 12, "of thirty requests in a burst, with a limit of five a second, those taken are answered as before (404, " + std::to_string(admitted) + " of them)");
    check(turned_away >= 15, "and the rest are answered 429 (" + std::to_string(turned_away) + " of them)");
    const bool cause = causeIs(last_429, "NF_CONGESTION_RISK");
    if (!cause) std::printf("      the answer: %s\n", last_429.body.substr(0, 300).c_str());
    check(cause, "with the cause NF_CONGESTION_RISK, that of the NF and not that of the service");

    std::this_thread::sleep_for(1200ms);
    const Reply after = request("GET", url + "/00000000-0000-0000-0000-000000000000");
    check(after.answered && after.status == 404, "a request after the second is out is taken again (404, got " + std::to_string(after.status) + ")");
}

static void the_limit_of_the_nf_comes_before_that_of_the_service(const std::string &daemon)
{
    const unsigned api_port = freePort();
    Daemon running(daemon, configuration(api_port, "  maxNfRequestRate: 2\n  maxRequestRate: 2\n"), "both");
    const std::string url = base(api_port);
    waitForDaemon(url);
    std::this_thread::sleep_for(1200ms);

    Reply last_429;
    for (int i = 0; i < 10; i++) {
        const Reply reply = request("GET", url + "/00000000-0000-0000-0000-000000000000");
        if (reply.status == 429) last_429 = reply;
    }
    check(last_429.status == 429 && causeIs(last_429, "NF_CONGESTION_RISK"), "over both limits it is the NF that is said to be at risk");
}

static void without_the_limits_nothing_is_turned_away(const std::string &daemon)
{
    const unsigned api_port = freePort();
    Daemon running(daemon, configuration(api_port, ""), "unlimited");
    const std::string url = base(api_port);
    waitForDaemon(url);

    int turned_away = 0;
    for (int i = 0; i < 40; i++) {
        const long status = request("GET", url + "/00000000-0000-0000-0000-000000000000").status;
        if (status == 429 || status == 503) turned_away++;
    }
    check(turned_away == 0, "without the limits no request is answered 429 or 503");
    const Reply a = request("POST", url, session("33333333-3333-4333-8333-333333333333"));
    const Reply b = request("POST", url, session("44444444-4444-4444-8444-444444444444"));
    check(a.status == 201 && b.status == 201, "and Distribution Sessions are created without a limit (" + std::to_string(a.status) + " and " + std::to_string(b.status) + ")");
}

static void a_limit_that_is_not_a_positive_number_stops_the_daemon_at_start(const std::string &daemon)
{
    int n = 0;
    for (const std::string setting : {"maxNfRequestRate: 0", "maxNfRequestRate: many", "maxResources: 0", "maxResources: -3"}) {
        Daemon running(daemon, configuration(freePort(), "  " + setting + "\n"), "bad-" + std::to_string(n++));
        check(running.stoppedWithin(20s), "mbstf." + setting + " stops the daemon at start");
    }
}

int main(int argc, char **argv)
{
    if (argc < 2) { std::printf("usage: %s <path of open5gs-mbstfd>\n", argv[0]); return 2; }
    const std::string daemon(argv[1]);
    if (!makeTestDirectory("/tmp/mbstf-nf-overload-XXXXXX")) { std::printf("mkdtemp failed\n"); return 2; }
    curl_global_init(CURL_GLOBAL_DEFAULT);

    the_limits_work_without_the_daemon();
    a_resource_over_the_limit_is_answered_503(daemon);
    a_subscription_counts_as_a_resource(daemon);
    a_request_over_the_rate_is_answered_429(daemon);
    the_limit_of_the_nf_comes_before_that_of_the_service(daemon);
    without_the_limits_nothing_is_turned_away(daemon);
    a_limit_that_is_not_a_positive_number_stops_the_daemon_at_start(daemon);

    curl_global_cleanup();
    std::filesystem::remove_all(g_dir);
    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
