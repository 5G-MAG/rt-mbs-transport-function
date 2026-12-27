/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: redirection of a request of the Nmbstf-distsession API to another MBSTF instance
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Cases 62a201bbbb9b (POST), 7cc5160914c9 (PATCH), cce73607f3c6 (DELETE) and 2513e3a1c08d (GET) of ProjectTrackers #451 (Distribution Session
 * control in the MBSTF), 190b42d76c06 (307) and 5dd1d5bd2465 (308) of #276, 859d473c7033 and b5775a7aa783 of #634, 54b7da23c023 of #276 and
 * 8dc9ec010459 of #452.
 * Starts the real open5gs-mbstfd (its path is the first argument), with and without the mbstf.redirect settings, and asks its Nmbstf-distsession
 * API over HTTP/2.
 *
 * The same sentence is step 2c of the Update (clause 5.2.2.3.1, "PATCH response"), the Destroy (clause 5.2.2.4.1, "DELETE response") and the Retrieve
 * (clause 5.2.2.5.1, "GET response"), and of the subscription operations of clauses 5.2.2.6.2, 5.2.2.6.3 and 5.2.2.7.1.
 *
 * TS 29.581 V19.3.0 clause 5.2.2.2.1: “On redirection, "307 Temporary Redirect" or "308 Permanent Redirect" shall be returned. A RedirectResponse IE shall be included in the content of POST response.”
 *
 * TS 29.581 V19.3.0 Table 6.1.3.2.3.1-6: “Location | string | M | 1 | An alternative URI of the resource located on an alternative service instance within the same MBSTF or MBSTF (service) set.”
 *
 * The 308 response of Table 6.1.3.2.3.1-7 has the same two headers.
 *
 * TS 29.581 V19.3.0 Table 6.1.3.2.3.1-6:
 * “3gpp-Sbi-Target-Nf-Id | string | O | 0..1 | Identifier of the target MBSTF (service) instance ID towards which the request is redirected”
 *
 * TS 29.581 V19.3.0 clause 6.1.10:
 * “If an MBSTF redirects a service request to a different MBSTF using an 307 Temporary Redirect or 308 Permanent Redirect status code, the identity of the new MBSTF towards which the service request is redirected shall be indicated in the 3gpp-Sbi-Target-Nf-Id header of the 307 Temporary Redirect or 308 Permanent Redirect response as specified in clause 6.10.9.1 of 3GPP TS 29.500 [4].”
 *
 * TS 29.581 V19.3.0 clause 6.1.10:
 * “An HTTP request may be redirected to a different MBSTF service instance within the same MBSTF, or to a different MBSTF of an MBSTF set, when using direct or indirect communications (see 3GPP TS 29.500 [4]).”
 *
 * TS 29.500 V19.7.1 clause 5.2.3.2.13: “Sbi-Target-Nf-Id-Header = "3gpp-Sbi-Target-Nf-Id:" OWS "nfinst=" nfinst [ ";" OWS "nfservinst=" nfservinst ] OWS”
 *
 * The table has the header optional and clause 6.1.10 says shall, so every redirect carries it: the NF instance ID of the target is not optional in
 * mbstf.redirect, and a target without one stops the daemon at start.
 *
 * The specification gives no condition on which an MBSTF redirects (clause 6.1.10 says a request "may be redirected"), so when it redirects is the
 * operator's: the MBSTF redirects only what mbstf.redirect names. mbstf.redirect.create is the apiRoot (and the NF instance) that new Distribution
 * Sessions are sent to (a POST on the collection), and mbstf.redirect.sessions lists Distribution Sessions that are served elsewhere, for which every
 * request on the session and on its subscriptions is redirected, whether or not this MBSTF holds it. permanent: true gives 308 instead of 307. The
 * RedirectResponse has no content: its only attribute that can apply, cause, is present only for the redirection of an SCP or a SEPP
 * (TS 29.571 V19.8.0 clause 5.2.4.21). The Location is the request URI with the apiRoot of the target, which is how a request that is repeated at the
 * target reaches the same resource there. */

#include <fcntl.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <netinet/in.h>

#include <curl/curl.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <map>
#include <optional>
#include <regex>
#include <string>
#include <thread>
#include <vector>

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
    std::map<std::string, std::string> headers; // names in lower case
};

static size_t onBody(char *buffer, size_t size, size_t count, void *userdata)
{
    static_cast<Reply *>(userdata)->body.append(buffer, size * count);
    return size * count;
}

static size_t onHeader(char *buffer, size_t size, size_t count, void *userdata)
{
    const std::string line(buffer, size * count);
    const auto colon = line.find(':');
    if (colon != std::string::npos) {
        std::string name = line.substr(0, colon);
        std::transform(name.begin(), name.end(), name.begin(), [](unsigned char c) { return std::tolower(c); });
        std::string value = line.substr(colon + 1);
        const auto first = value.find_first_not_of(" \t");
        const auto last = value.find_last_not_of(" \t\r\n");
        value = first == std::string::npos ? std::string() : value.substr(first, last - first + 1);
        static_cast<Reply *>(userdata)->headers[name] = value;
    }
    return size * count;
}

static Reply request(const std::string &method, const std::string &url, const std::string &body = std::string(),
                     const std::string &content_type = "application/json")
{
    Reply reply;
    CURL *curl = curl_easy_init();
    if (!curl) return reply;
    struct curl_slist *headers = curl_slist_append(nullptr, ("Content-Type: " + content_type).c_str());
    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, method.c_str());
    if (!body.empty()) {
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body.c_str());
        curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE_LARGE, static_cast<curl_off_t>(body.size()));
    }
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_HTTP_VERSION, static_cast<long>(CURL_HTTP_VERSION_2_PRIOR_KNOWLEDGE));
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L); /* what is answered is what is checked */
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, onBody);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &reply);
    curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, onHeader);
    curl_easy_setopt(curl, CURLOPT_HEADERDATA, &reply);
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

static std::string configuration(unsigned api_port, const std::string &redirect)
{
    return "logger:\n  level: info\n"
           "global:\n"
           "mbstf:\n"
           "  sbi:\n    server:\n      - address: 127.0.0.1\n        port: " + std::to_string(freePort()) + "\n"
           "    client:\n      nrf:\n        - uri: http://127.0.0.1:" + std::to_string(freePort()) + "\n"
           "  distSessionAPI:\n    - addr: " + API_HOST + "\n      port: " + std::to_string(api_port) + "\n" + redirect;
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

/* waits for the daemon to answer at start-up */
static void waitForDaemon(const std::string &url)
{
    for (int attempt = 0; attempt < 100; attempt++) {
        if (request("GET", url + "/00000000-0000-0000-0000-000000000000").answered) return;
        std::this_thread::sleep_for(200ms);
    }
}

static std::string header(const Reply &reply, const std::string &name)
{
    const auto it = reply.headers.find(name);
    return it == reply.headers.end() ? std::string() : it->second;
}

/* a RedirectResponse with no attribute: a JSON object with no member */
static bool bodyIsEmptyObject(const Reply &reply)
{
    return std::regex_match(reply.body, std::regex("\\s*\\{\\s*\\}\\s*"));
}

static const std::string TARGET_API_ROOT = "https://mbstf-two.example:7777";
static const std::string TARGET_NF_ID = "54804518-4191-46b3-955c-ac631f953ed8";
static const std::string MOVED = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
static const std::string SUBSCRIPTION = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";

static void a_creation_is_redirected_with_307(const std::string &daemon)
{
    const unsigned api_port = freePort();
    Daemon running(daemon, configuration(api_port,
        "  redirect:\n"
        "    create:\n"
        "      apiRoot: " + TARGET_API_ROOT + "\n"
        "      nfInstanceId: " + TARGET_NF_ID + "\n"
        "      nfServiceInstanceId: nmbstf-distsession-2\n"), "create307");
    const std::string url = base(api_port);
    waitForDaemon(url);

    const Reply reply = request("POST", url, session("11111111-1111-4111-8111-111111111111"));
    check(reply.answered && reply.status == 307, "a POST that creates a Distribution Session is answered 307 (got " + std::to_string(reply.status) + ")");
    check(header(reply, "location") == TARGET_API_ROOT + "/nmbstf-distsession/v1/dist-sessions",
          "with the same request URI at the apiRoot of the target as Location (got \"" + header(reply, "location") + "\")");
    check(header(reply, "3gpp-sbi-target-nf-id") == "nfinst=" + TARGET_NF_ID + "; nfservinst=nmbstf-distsession-2",
          "and the target in 3gpp-Sbi-Target-Nf-Id (got \"" + header(reply, "3gpp-sbi-target-nf-id") + "\")");
    check(bodyIsEmptyObject(reply), "and a RedirectResponse in the content, with no cause since no SCP or SEPP redirects (got \"" + reply.body + "\")");
    check(header(reply, "content-type").rfind("application/json", 0) == 0, "of the media type application/json (got \"" + header(reply, "content-type") + "\")");

    /* nothing was created here: the other requests are served as before */
    const Reply read = request("GET", url + "/11111111-1111-4111-8111-111111111111");
    check(read.answered && read.status == 404, "and the Distribution Session was not created here (404, got " + std::to_string(read.status) + ")");
}

static void a_creation_is_redirected_with_308_when_the_target_is_permanent(const std::string &daemon)
{
    const unsigned api_port = freePort();
    Daemon running(daemon, configuration(api_port,
        "  redirect:\n"
        "    create:\n"
        "      apiRoot: " + TARGET_API_ROOT + "/\n"
        "      nfInstanceId: " + TARGET_NF_ID + "\n"
        "      permanent: true\n"), "create308");
    const std::string url = base(api_port);
    waitForDaemon(url);

    const Reply reply = request("POST", url, session("11111111-1111-4111-8111-111111111111"));
    check(reply.answered && reply.status == 308, "with permanent: true the answer is 308 (got " + std::to_string(reply.status) + ")");
    check(header(reply, "location") == TARGET_API_ROOT + "/nmbstf-distsession/v1/dist-sessions",
          "the Location has one slash between the apiRoot and the path (got \"" + header(reply, "location") + "\")");
    check(header(reply, "3gpp-sbi-target-nf-id") == "nfinst=" + TARGET_NF_ID,
          "the target is in 3gpp-Sbi-Target-Nf-Id of the 308 as well, with no service instance when none is named (got \"" + header(reply, "3gpp-sbi-target-nf-id") + "\")");
    check(bodyIsEmptyObject(reply), "and the RedirectResponse is in the content");
}

static void the_requests_for_a_moved_session_are_redirected(const std::string &daemon)
{
    const unsigned api_port = freePort();
    Daemon running(daemon, configuration(api_port,
        "  redirect:\n"
        "    sessions:\n"
        "      - distSessionId: " + MOVED + "\n"
        "        apiRoot: " + TARGET_API_ROOT + "\n"
        "        nfInstanceId: " + TARGET_NF_ID + "\n"), "moved");
    const std::string url = base(api_port);
    waitForDaemon(url);

    const std::string target = TARGET_API_ROOT + "/nmbstf-distsession/v1/dist-sessions/" + MOVED;
    const std::string nf_id = "nfinst=" + TARGET_NF_ID;

    for (const std::string method : {"GET", "DELETE"}) {
        const Reply reply = request(method, url + "/" + MOVED);
        check(reply.answered && reply.status == 307, "a " + method + " of the moved session is answered 307 (got " + std::to_string(reply.status) + ")");
        check(header(reply, "location") == target, "with its URI at the target as Location (" + method + ", got \"" + header(reply, "location") + "\")");
        check(header(reply, "3gpp-sbi-target-nf-id") == nf_id && bodyIsEmptyObject(reply),
              "the target NF instance, and the RedirectResponse (" + method + ")");
    }
    {
        const Reply reply = request("PATCH", url + "/" + MOVED, R"([{"op": "replace", "path": "/mbr", "value": "5 Mbps"}])", "application/json-patch+json");
        check(reply.answered && reply.status == 307, "a PATCH of the moved session is answered 307 (got " + std::to_string(reply.status) + ")");
        check(header(reply, "location") == target && header(reply, "3gpp-sbi-target-nf-id") == nf_id && bodyIsEmptyObject(reply),
              "with the Location, the target NF instance and the RedirectResponse (PATCH)");
    }
    {
        const Reply reply = request("POST", url + "/" + MOVED + "/subscriptions", R"({"eventList": []})");
        check(reply.answered && reply.status == 307, "a POST of a subscription to the moved session is answered 307 (got " + std::to_string(reply.status) + ")");
        check(header(reply, "location") == target + "/subscriptions", "with the subscriptions collection at the target as Location (got \"" + header(reply, "location") + "\")");
    }
    for (const std::string method : {"DELETE", "PATCH"}) {
        const Reply reply = request(method, url + "/" + MOVED + "/subscriptions/" + SUBSCRIPTION,
                                    method == "PATCH" ? R"([{"op": "replace", "path": "/expiryTime", "value": "2099-01-01T00:00:00Z"}])" : "", "application/json-patch+json");
        check(reply.answered && reply.status == 307, "a " + method + " of a subscription to the moved session is answered 307 (got " + std::to_string(reply.status) + ")");
        check(header(reply, "location") == target + "/subscriptions/" + SUBSCRIPTION, "with the subscription at the target as Location (" + method + ", got \"" + header(reply, "location") + "\")");
    }

    /* the rest is served here as before */
    const Reply other = request("GET", url + "/00000000-0000-4000-8000-000000000000");
    check(other.answered && other.status == 404, "a session that is not named is served as before (404, got " + std::to_string(other.status) + ")");
    const Reply created = request("POST", url, session("22222222-2222-4222-8222-222222222222"));
    check(created.answered && created.status == 201, "a creation is taken here, as no mbstf.redirect.create is set (201, got " + std::to_string(created.status) + ")");
}

static void without_the_setting_nothing_is_redirected(const std::string &daemon)
{
    const unsigned api_port = freePort();
    Daemon running(daemon, configuration(api_port, ""), "none");
    const std::string url = base(api_port);
    waitForDaemon(url);

    const Reply created = request("POST", url, session("33333333-3333-4333-8333-333333333333"));
    check(created.answered && created.status == 201, "without mbstf.redirect a creation is taken (201, got " + std::to_string(created.status) + ")");
    const Reply read = request("GET", url + "/" + MOVED);
    check(read.answered && read.status == 404, "and a session that is not held is answered 404 (got " + std::to_string(read.status) + ")");
}

static void a_setting_that_cannot_be_used_stops_the_daemon_at_start(const std::string &daemon)
{
    struct Bad { const char *name; std::string text; };
    const std::vector<Bad> bad = {
        {"no-api-root", "  redirect:\n    create:\n      nfInstanceId: " + TARGET_NF_ID + "\n"},
        {"no-nf-instance-id", "  redirect:\n    create:\n      apiRoot: " + TARGET_API_ROOT + "\n"},
        {"session-no-nf-instance-id", "  redirect:\n    sessions:\n      - distSessionId: " + MOVED + "\n        apiRoot: " + TARGET_API_ROOT + "\n"},
        {"api-root-not-a-url", "  redirect:\n    create:\n      apiRoot: mbstf-two.example\n"},
        {"api-root-with-path-query", "  redirect:\n    create:\n      apiRoot: https://mbstf-two.example/path?x=1\n"},
        {"permanent-not-a-bool", "  redirect:\n    create:\n      apiRoot: " + TARGET_API_ROOT + "\n      permanent: sometimes\n"},
        {"session-no-id", "  redirect:\n    sessions:\n      - apiRoot: " + TARGET_API_ROOT + "\n"},
        {"session-no-api-root", "  redirect:\n    sessions:\n      - distSessionId: " + MOVED + "\n"},
        {"nf-instance-not-a-uuid", "  redirect:\n    create:\n      apiRoot: " + TARGET_API_ROOT + "\n      nfInstanceId: not-a-uuid\n"},
        {"service-instance-without-instance", "  redirect:\n    create:\n      apiRoot: " + TARGET_API_ROOT + "\n      nfServiceInstanceId: x\n"},
    };
    for (const Bad &entry : bad) {
        Daemon running(daemon, configuration(freePort(), entry.text), std::string("bad-") + entry.name);
        check(running.stoppedWithin(20s), std::string("mbstf.redirect that has ") + entry.name + " stops the daemon at start");
    }
}

int main(int argc, char **argv)
{
    if (argc < 2) { std::printf("usage: %s <path of open5gs-mbstfd>\n", argv[0]); return 2; }
    const std::string daemon(argv[1]);
    char dir[] = "/tmp/mbstf-redirect-XXXXXX";
    if (!mkdtemp(dir)) { std::printf("mkdtemp failed\n"); return 2; }
    g_dir = dir;
    curl_global_init(CURL_GLOBAL_DEFAULT);

    a_creation_is_redirected_with_307(daemon);
    a_creation_is_redirected_with_308_when_the_target_is_permanent(daemon);
    the_requests_for_a_moved_session_are_redirected(daemon);
    without_the_setting_nothing_is_redirected(daemon);
    a_setting_that_cannot_be_used_stops_the_daemon_at_start(daemon);

    curl_global_cleanup();
    std::filesystem::remove_all(g_dir);
    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
