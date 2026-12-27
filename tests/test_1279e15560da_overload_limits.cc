/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: limits that turn requests away when the MBSTF would be overloaded, test of the daemon
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Case 1279e15560da (ProjectTrackers #451, Distribution Session control in the MBSTF), the part of it that is the HTTP statuses 429 and 503.
 * Starts the real open5gs-mbstfd (its path is the first argument), with and without the limits of mbstf.maxDistributionSessions and
 * mbstf.maxRequestRate, and asks its Nmbstf-distsession API over HTTP/2.
 *
 * TS 29.581 V19.3.0 clause 6.1.7.1: “Protocol errors and application errors specified in table 5.2.7.2-1 of 3GPP TS 29.500 [4] shall be supported for an HTTP method if the corresponding HTTP status codes are specified as mandatory for that HTTP method in table 5.2.7.1-1 of 3GPP TS 29.500 [4].”
 *
 * TS 29.500 V19.7.1 clause 5.2.7.2: “A NF acting as an HTTP server shall be able to generate HTTP status codes specified in clause 5.2.7.1 per indicated HTTP method.”
 *
 * TS 29.500 V19.7.1 clause 6.4.2.1: “An NF Service Producer may mitigate a potential overload status by sending the NF Service Consumer the following HTTP status codes as a response to requests received during, or close to reaching, an overload situation:”
 *
 * TS 29.500 V19.7.1 Table 5.2.7.2-1: “NF_SERVICE_CONGESTION_RISK | 429 Too Many Requests | The request is rejected due to excessive traffic which, if continued over time, may lead to (or may increase) an overload situation of the NF service instance.”
 *
 * TS 29.500 V19.7.1 Table 5.2.7.2-1: “NF_SERVICE_CONGESTION | 503 Service Unavailable | The NF service instance experiences congestion and performs overload control, which does not allow the request to be processed.”
 *
 * The MBSTF never answered 429 or 503. Whether it is overloaded is for the NF to say, so the two limits are the operator's, and neither is set
 * unless the configuration sets it: with mbstf.maxDistributionSessions a request to create one more Distribution Session than the limit is
 * answered 503 with the cause NF_SERVICE_CONGESTION (the other requests, and the creation when a session is gone, are not), and with
 * mbstf.maxRequestRate a request over the number of requests of a second is answered 429 with the cause NF_SERVICE_CONGESTION_RISK. The window
 * of a second and the other logic of the limits (AdmissionControl) are also checked without the daemon.
 */

#include <fcntl.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <netinet/in.h>

#include <curl/curl.h>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <optional>
#include <regex>
#include <string>
#include <thread>

#include "AdmissionControl.hh"

using namespace com::fiveg_mag::ref_tools::mbstf;
using namespace std::literals;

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

/* ---- the limits without the daemon ---- */

static void the_limits_work_without_the_daemon()
{
    using clock = AdmissionControl::clock;
    AdmissionControl::maxDistributionSessions(std::nullopt);
    AdmissionControl::maxRequestRate(std::nullopt);
    const auto t0 = clock::now();
    bool refused = false;
    for (int i = 0; i < 1000; i++) refused = refused || AdmissionControl::requestRateExceeded(t0);
    check(!AdmissionControl::sessionLimitReached(1000000) && !refused, "with no limit set nothing is turned away");

    AdmissionControl::maxDistributionSessions(2);
    check(!AdmissionControl::sessionLimitReached(0) && !AdmissionControl::sessionLimitReached(1), "below the session limit a request is taken");
    check(AdmissionControl::sessionLimitReached(2) && AdmissionControl::sessionLimitReached(3), "at the session limit and over it a request is turned away");

    AdmissionControl::maxRequestRate(3);
    check(!AdmissionControl::requestRateExceeded(t0) && !AdmissionControl::requestRateExceeded(t0 + 100ms) && !AdmissionControl::requestRateExceeded(t0 + 200ms),
          "the requests up to the rate limit in a second are taken");
    check(AdmissionControl::requestRateExceeded(t0 + 300ms) && AdmissionControl::requestRateExceeded(t0 + 999ms),
          "the request over it, until the second is out, is turned away");
    check(!AdmissionControl::requestRateExceeded(t0 + 1000ms), "the first request after the second is taken, and starts a window");
    check(!AdmissionControl::requestRateExceeded(t0 + 1100ms) && !AdmissionControl::requestRateExceeded(t0 + 1200ms) &&
          AdmissionControl::requestRateExceeded(t0 + 1300ms), "and the window counts again from there");
    check(!AdmissionControl::requestRateExceeded(t0 + 500ms), "a clock that went back starts a window of its own");
    AdmissionControl::maxRequestRate(std::nullopt);
    AdmissionControl::maxDistributionSessions(std::nullopt);
    check(!AdmissionControl::requestRateExceeded(t0) && !AdmissionControl::sessionLimitReached(10), "unsetting the limits takes them off");
}

/* ---- the daemon ---- */

static std::string g_dir;

static std::string writeFile(const std::string &name, const std::string &text)
{
    const std::string path = g_dir + "/" + name;
    std::ofstream out(path, std::ios::binary);
    out << text;
    return path;
}

/* A port that nothing listens on at the moment. */
static unsigned freePort()
{
    const int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a{};
    a.sin_family = AF_INET;
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    bind(fd, reinterpret_cast<struct sockaddr *>(&a), sizeof(a));
    socklen_t len = sizeof(a);
    getsockname(fd, reinterpret_cast<struct sockaddr *>(&a), &len);
    close(fd);
    return ntohs(a.sin_port);
}

struct Reply {
    bool answered = false;
    long status = 0;
    std::string body;
};

static size_t onBody(char *buffer, size_t size, size_t count, void *userdata)
{
    static_cast<Reply *>(userdata)->body.append(buffer, size * count);
    return size * count;
}

static Reply request(const std::string &method, const std::string &url, const std::string &body = std::string())
{
    Reply reply;
    CURL *curl = curl_easy_init();
    if (!curl) return reply;
    struct curl_slist *headers = curl_slist_append(nullptr, "Content-Type: application/json");
    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, method.c_str());
    if (!body.empty()) {
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body.c_str());
        curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE_LARGE, static_cast<curl_off_t>(body.size()));
    }
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_HTTP_VERSION, static_cast<long>(CURL_HTTP_VERSION_2_PRIOR_KNOWLEDGE));
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, onBody);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &reply);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 30L);
    if (curl_easy_perform(curl) == CURLE_OK) {
        reply.answered = true;
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &reply.status);
    }
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);
    return reply;
}

/* The daemon, started on a configuration and stopped at the end. */
class Daemon {
public:
    Daemon(const std::string &daemon, const std::string &config_text, const std::string &name)
    {
        const std::string config = writeFile(name + ".yaml", config_text);
        const std::string log = g_dir + "/" + name + ".log";
        m_pid = fork();
        if (m_pid == 0) {
            const int fd = open(log.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
            dup2(fd, 1);
            dup2(fd, 2);
            execl(daemon.c_str(), daemon.c_str(), "-c", config.c_str(), static_cast<char *>(nullptr));
            _exit(127);
        }
    }
    ~Daemon()
    {
        if (m_pid <= 0) return;
        kill(m_pid, SIGTERM);
        int status = 0;
        for (int i = 0; i < 100 && waitpid(m_pid, &status, WNOHANG) != m_pid; i++) std::this_thread::sleep_for(100ms);
        if (waitpid(m_pid, &status, WNOHANG) == 0) { kill(m_pid, SIGKILL); waitpid(m_pid, &status, 0); }
    }
    /* Whether the daemon has stopped by itself within the time. */
    bool stoppedWithin(std::chrono::milliseconds time)
    {
        int status = 0;
        const auto until = std::chrono::steady_clock::now() + time;
        while (std::chrono::steady_clock::now() < until) {
            if (waitpid(m_pid, &status, WNOHANG) == m_pid) { m_pid = -1; return true; }
            std::this_thread::sleep_for(100ms);
        }
        return false;
    }

private:
    pid_t m_pid = -1;
};

static const char *const API_HOST = "127.0.0.2";

static std::string configuration(unsigned api_port, const std::string &limits)
{
    return "logger:\n  level: info\n"
           "global:\n"
           "mbstf:\n"
           "  sbi:\n    server:\n      - address: 127.0.0.1\n        port: " + std::to_string(freePort()) + "\n"
           "    client:\n      nrf:\n        - uri: http://127.0.0.1:" + std::to_string(freePort()) + "\n"
           "  distSessionAPI:\n    - addr: " + API_HOST + "\n      port: " + std::to_string(api_port) + "\n" + limits;
}

static std::string base(unsigned api_port)
{
    return std::string("http://") + API_HOST + ":" + std::to_string(api_port) + "/nmbstf-distsession/v1/dist-sessions";
}

/* A Distribution Session that is not active, so that it asks nothing of the network. */
static std::string session(const std::string &id)
{
    return R"({"distSession": {"distSessionId": ")" + id + R"(", "distSessionState": "INACTIVE",
        "mbUpfTunAddr": {"ipv4Addr": "127.0.0.7", "portNumber": 5678}, "mbr": "10 Mbps",
        "upTrafficFlowInfo": {"transportSessionId": 1001, "srcIpAddr": {"ipv4Addr": "127.0.0.7"},
                              "destIpAddr": {"ipv4Addr": "232.0.0.1"}, "portNumber": 5000},
        "objDistributionData": {"objDistributionOperatingMode": "STREAMING", "objAcquisitionMethod": "PULL",
                                "objIngestBaseUrl": "http://origin.example/live/", "objAcquisitionIdsPull": ["master.m3u8"]}}})";
}

static bool causeIs(const Reply &reply, const std::string &cause)
{
    return std::regex_search(reply.body, std::regex("\"cause\"\\s*:\\s*\"" + cause + "\""));
}

/* waits for the daemon to answer at start-up */
static void waitForDaemon(const std::string &url)
{
    for (int attempt = 0; attempt < 100; attempt++) {
        if (request("GET", url + "/00000000-0000-0000-0000-000000000000").answered) return;
        std::this_thread::sleep_for(200ms);
    }
}

static void a_session_over_the_limit_is_answered_503(const std::string &daemon)
{
    const unsigned api_port = freePort();
    Daemon running(daemon, configuration(api_port, "  maxDistributionSessions: 1\n"), "sessions");
    const std::string url = base(api_port);
    waitForDaemon(url);

    const std::string first = "11111111-1111-4111-8111-111111111111", second = "22222222-2222-4222-8222-222222222222";
    const Reply created = request("POST", url, session(first));
    check(created.answered && created.status == 201, "with a limit of one Distribution Session the first is created (201, got " + std::to_string(created.status) + ")");

    const Reply refused = request("POST", url, session(second));
    check(refused.answered && refused.status == 503, "a second is answered 503 (got " + std::to_string(refused.status) + ")");
    const bool cause = causeIs(refused, "NF_SERVICE_CONGESTION");
    if (!cause) std::printf("      the answer: %s\n", refused.body.substr(0, 300).c_str());
    check(cause, "with the cause NF_SERVICE_CONGESTION");

    const Reply read = request("GET", url + "/" + first);
    check(read.answered && read.status == 200, "the Distribution Session that is held is still served (200, got " + std::to_string(read.status) + ")");

    const Reply deleted = request("DELETE", url + "/" + first);
    check(deleted.answered && deleted.status == 204, "and can be released (204, got " + std::to_string(deleted.status) + ")");
    const Reply again = request("POST", url, session(second));
    check(again.answered && again.status == 201, "after which the second is created (201, got " + std::to_string(again.status) + ")");
}

static void a_request_over_the_rate_is_answered_429(const std::string &daemon)
{
    const unsigned api_port = freePort();
    Daemon running(daemon, configuration(api_port, "  maxRequestRate: 5\n"), "rate");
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
    const bool cause = causeIs(last_429, "NF_SERVICE_CONGESTION_RISK");
    if (!cause) std::printf("      the answer: %s\n", last_429.body.substr(0, 300).c_str());
    check(cause, "with the cause NF_SERVICE_CONGESTION_RISK");

    std::this_thread::sleep_for(1200ms);
    const Reply after = request("GET", url + "/00000000-0000-0000-0000-000000000000");
    check(after.answered && after.status == 404, "a request after the second is out is taken again (404, got " + std::to_string(after.status) + ")");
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
    for (const std::string value : {"0", "-3", "many"}) {
        Daemon running(daemon, configuration(freePort(), "  maxRequestRate: " + value + "\n"), "bad-rate-" + std::to_string(std::hash<std::string>{}(value) % 1000));
        check(running.stoppedWithin(20s), "mbstf.maxRequestRate: " + value + " stops the daemon at start");
    }
    {
        Daemon running(daemon, configuration(freePort(), "  maxDistributionSessions: 0\n"), "bad-sessions");
        check(running.stoppedWithin(20s), "mbstf.maxDistributionSessions: 0 stops the daemon at start");
    }
}

int main(int argc, char **argv)
{
    if (argc < 2) { std::printf("usage: %s <path of open5gs-mbstfd>\n", argv[0]); return 2; }
    const std::string daemon(argv[1]);
    char dir[] = "/tmp/mbstf-overload-XXXXXX";
    if (!mkdtemp(dir)) { std::printf("mkdtemp failed\n"); return 2; }
    g_dir = dir;
    curl_global_init(CURL_GLOBAL_DEFAULT);

    the_limits_work_without_the_daemon();
    a_session_over_the_limit_is_answered_503(daemon);
    a_request_over_the_rate_is_answered_429(daemon);
    without_the_limits_nothing_is_turned_away(daemon);
    a_limit_that_is_not_a_positive_number_stops_the_daemon_at_start(daemon);

    curl_global_cleanup();
    std::filesystem::remove_all(g_dir);
    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
