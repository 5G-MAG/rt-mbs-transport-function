/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: redirection of object repair to a broadcast/multicast repair session, test of the daemon
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Cases 5d9ff15cc40a, 255676dc688c, 8da9040ce5ba and ad3f7658010b (ProjectTrackers #300).
 * Starts the real open5gs-mbstfd (its path is the first argument) with the MBS AS of the MBSTF (mbstf.mbsAs) and mbstf.broadcastRepair, creates
 * Distribution Sessions over the Nmbstf API, pushes objects to them and asks the MBS AS for the objects, as an MBS Client that repairs does.
 *
 * TS 26.346 V19.3.0 clause 9.3.7.3: “Details of how a file repair server decides, or is instructed, to use broadcast/multicast repair instead of point-to-point over HTTP are implementation specific and beyond the scope of the present document.”
 *
 * TS 26.346 V19.3.0 clause 9.3.7.3: “The file repair server uses the HTTP response status code 302 (Found - Redirection) to indicate to the UE that the resource (file repair data) is temporarily available via a different URI.”
 *
 * TS 26.346 V19.3.0 clause 9.3.7.1: “In the case of a redirect to a broadcast/multicast delivery, the temporary URI shall be the URI of the Session Description (SDP file) of the broadcast/multicast (repair) session as described in clause 9.3.7.3.”
 *
 * TS 26.346 V19.3.0 clause 9.3.7.3: “Where feasible, it is recommended that the same download session that delivered the original data be used for the broadcast/multicast repair.”
 *
 * TS 26.346 V19.3.0 clause 9.3.7.3: “In some cases this may not be feasible and a different (possibly new) download session may be defined for the repair.”
 *
 * TS 26.346 V19.3.0 clause 9.3.7.3: “The SDP file for broadcast/multicast repair session may be carried as payload (entity-body) in the HTTP response”
 *
 * The decision is the operator's, as the clause leaves it: mbstf.broadcastRepair.requests repair requests (an object request that the MBS AS could
 * answer) for the objects of one Distribution Session within mbstf.broadcastRepair.windowSeconds make the MBS AS answer the requests that follow, for
 * as long as the window lasts, with 302 and the Location of the Session Description of the repair session, that of the session that delivered the
 * objects (mbstf.broadcastRepair.sessionDescriptionUri) or, for a session of mbstf.broadcastRepair.sessions, a different one that the entry names. The
 * Session Description that the operator announces is the body of the answer when mbstf.broadcastRepair.sessionDescriptionFile names it. Nothing is
 * redirected when the option is not set.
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
#include <sstream>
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

static std::string readFile(const std::string &path)
{
    std::ifstream in(path, std::ios::binary);
    std::ostringstream text;
    text << in.rdbuf();
    return text.str();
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

/* What came back for a request: whether there was an answer at all, its status and its body. */
struct Reply {
    bool answered = false;
    long status = 0;
    std::string body;
    std::map<std::string, std::string> headers; // names in lower case
};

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
        static_cast<Reply *>(userdata)->headers[name] = first == std::string::npos ? std::string() : value.substr(first, last - first + 1);
    }
    return size * count;
}

static size_t onBody(char *buffer, size_t size, size_t count, void *userdata)
{
    static_cast<Reply *>(userdata)->body.append(buffer, size * count);
    return size * count;
}

static Reply request(const std::string &method, const std::string &url, const std::string &body, const std::string &content_type,
                     bool http2 = false)
{
    Reply reply;
    CURL *curl = curl_easy_init();
    if (!curl) return reply;
    struct curl_slist *headers = nullptr;
    if (!content_type.empty()) headers = curl_slist_append(headers, ("Content-Type: " + content_type).c_str());
    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, method.c_str());
    if (method == "HEAD") curl_easy_setopt(curl, CURLOPT_NOBODY, 1L);
    if (!body.empty()) {
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body.c_str());
        curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, static_cast<long>(body.size()));
    }
    if (headers) curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    if (http2) curl_easy_setopt(curl, CURLOPT_HTTP_VERSION, static_cast<long>(CURL_HTTP_VERSION_2_PRIOR_KNOWLEDGE));
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, onBody);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &reply);
    curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, onHeader);
    curl_easy_setopt(curl, CURLOPT_HEADERDATA, &reply);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 10L);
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
    Daemon(const std::string &daemon, const std::string &config_text, const std::string &name) : m_log(g_dir + "/" + name + ".log")
    {
        const std::string config = writeFile(name + ".yaml", config_text);
        m_pid = fork();
        if (m_pid == 0) {
            const int fd = open(m_log.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
            dup2(fd, 1);
            dup2(fd, 2);
            execl(daemon.c_str(), daemon.c_str(), "-c", config.c_str(), static_cast<char *>(nullptr));
            _exit(127);
        }
    }
    Daemon(const Daemon &) = delete;
    Daemon &operator=(const Daemon &) = delete;
    ~Daemon()
    {
        if (m_pid <= 0) return;
        kill(m_pid, SIGTERM);
        int status = 0;
        for (int i = 0; i < 100 && waitpid(m_pid, &status, WNOHANG) != m_pid; i++) std::this_thread::sleep_for(std::chrono::milliseconds(100));
        if (waitpid(m_pid, &status, WNOHANG) == 0) { kill(m_pid, SIGKILL); waitpid(m_pid, &status, 0); }
    }
    /* What the daemon has written so far, for a failure to be read from. */
    std::string log() const { return readFile(m_log); }

private:
    pid_t m_pid = -1;
    std::string m_log;
};

static const char *const API_HOST = "127.0.0.2";

static std::string configuration(unsigned api_port, const std::string &extra)
{
    return "logger:\n  level: info\n"
           "global:\n"
           "mbstf:\n"
           "  sbi:\n    server:\n      - address: 127.0.0.1\n        port: " + std::to_string(freePort()) + "\n"
           "    client:\n      nrf:\n        - uri: http://127.0.0.1:" + std::to_string(freePort()) + "\n"
           "  distSessionAPI:\n    - addr: " + API_HOST + "\n      port: " + std::to_string(api_port) + "\n" + extra;
}

static std::string collectionUrl(unsigned api_port)
{
    return std::string("http://") + API_HOST + ":" + std::to_string(api_port) + "/nmbstf-distsession/v1/dist-sessions";
}

/* The create request of an object Distribution Session with the push-based object acquisition method, in the operating mode SINGLE, with the
 * attributes of \p extra added to its objDistributionData. */
static std::string createRequest(const std::string &id, int transport_session_id, const std::string &extra)
{
    return R"({"distSession": {"distSessionId": ")" + id + R"(", "distSessionState": "INACTIVE",
        "mbUpfTunAddr": {"ipv4Addr": "127.0.0.7", "portNumber": 5678}, "mbr": "10 Mbps",
        "upTrafficFlowInfo": {"transportSessionId": )" + std::to_string(transport_session_id) + R"(, "srcIpAddr": {"ipv4Addr": "127.0.0.7"},
                              "destIpAddr": {"ipv4Addr": "232.0.0.1"}, "portNumber": 5000},
        "objDistributionData": {"objDistributionOperatingMode": "SINGLE", "objAcquisitionMethod": "PUSH",
                                "objDistributionBaseUrl": "http://127.0.0.2/")" + extra + "}}}";
}

/* The answer to the create request, waiting for the daemon to answer at start-up. */
static Reply create(unsigned api_port, const std::string &id, int transport_session_id, const std::string &extra)
{
    for (int attempt = 0; attempt < 100; attempt++) {
        const Reply reply = request("POST", collectionUrl(api_port), createRequest(id, transport_session_id, extra), "application/json", true);
        if (reply.answered) return reply;
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
    return Reply();
}

/* The object ingest base URL that the MBSTF answered the create request with, or an empty string. */
static std::string ingestBaseUrl(const Reply &reply)
{
    std::smatch found;
    if (reply.status == 201 && std::regex_search(reply.body, found, std::regex(R"re("objIngestBaseUrl":\s*"([^"]+)")re"))) return found[1];
    std::printf("      the session was not created: status %ld, body %s\n", reply.status, reply.body.c_str());
    return std::string();
}


static bool acknowledged(const Reply &reply) { return reply.answered && reply.status == 200; }

static std::string header(const Reply &reply, const std::string &name)
{
    const auto it = reply.headers.find(name);
    return it == reply.headers.end() ? std::string() : it->second;
}

static const std::string SESSION_1 = "3e3dc3fb-0677-42a3-86c6-bc44e3544b01";
static const std::string SESSION_2 = "3e3dc3fb-0677-42a3-86c6-bc44e3544b02";
static const std::string SESSION_3 = "3e3dc3fb-0677-42a3-86c6-bc44e3544b03";

static const std::string SDP =
    "v=0\r\no=user123 2890844526 2890842807 IN IP4 127.0.0.7\r\ns=Object Distribution session\r\nt=0 0\r\n"
    "a=source-filter: incl IN IP4 * 127.0.0.7\r\na=flute-tsi:1001\r\nm=application 5000 FLUTE/UDP 0\r\nc=IN IP4 232.0.0.1/1\r\n";

/* The configuration of a daemon whose MBS AS listens on \p as_port, with the mbstf.broadcastRepair block \p repair. */
static std::string withRepair(unsigned api_port, unsigned as_port, const std::string &repair)
{
    return configuration(api_port, "  mbsAs:\n    - addr: 127.0.0.1\n      port: " + std::to_string(as_port) + "\n" + repair);
}

/* Creates a session and pushes one object to it, and returns the URL at which the MBS AS serves the object. */
static std::string sessionWithObject(unsigned api_port, unsigned as_port, const std::string &id, int tsi, const std::string &name)
{
    const std::string ingest = ingestBaseUrl(create(api_port, id, tsi, ""));
    if (ingest.empty()) return std::string();
    if (!acknowledged(request("PUT", ingest + name, "an object", "text/plain"))) return std::string();
    const std::string url = "http://127.0.0.1:" + std::to_string(as_port) + "/" + id + "/" + name;
    for (int attempt = 0; attempt < 50; attempt++) {
        if (request("HEAD", url, "", "").status == 200) return url;
        std::this_thread::sleep_for(100ms);
    }
    return std::string();
}

/* Cases 5d9ff15cc40a, 255676dc688c, 8da9040ce5ba and ad3f7658010b. */
static void many_repair_requests_are_redirected_to_the_repair_session(const std::string &daemon)
{
    const unsigned api_port = freePort();
    const unsigned as_port = freePort();
    const std::string sd_file = writeFile("repair.sdp", SDP);
    Daemon running(daemon, withRepair(api_port, as_port,
        "  broadcastRepair:\n    requests: 3\n    windowSeconds: 3\n    sessionDescriptionUri: http://sd.example/original.sdp\n    sessionDescriptionFile: " + sd_file +
        "\n    sessions:\n      - distSessionId: " + SESSION_2 + "\n        sessionDescriptionUri: http://sd.example/repair-only.sdp\n"), "redirect");

    const std::string url = sessionWithObject(api_port, as_port, SESSION_1, 1001, "pushed.txt");
    check(!url.empty(), "a session is created and its object is served by the MBS AS");
    if (url.empty()) { std::printf("%s\n", running.log().c_str()); return; }

    /* the HEAD requests of the wait above are not repair requests: the decision counts the requests that fetch an object */
    Reply first = request("GET", url, "", "");
    Reply second = request("GET", url, "", "");
    check(first.status == 200 && second.status == 200 && first.body == "an object", "the first repair requests are answered with the object, over HTTP");
    Reply third = request("GET", url, "", "");
    check(third.status == 302, "the request that makes the third within the window is answered 302");
    if (third.status != 302) std::printf("      status %ld\n", third.status);
    check(header(third, "location") == "http://sd.example/original.sdp", "the Location is the URI of the Session Description of the repair session");
    check(third.body == SDP, "the Session Description is the body of the answer when the operator gives its file");
    check(header(third, "content-type") == "application/sdp", "the body is typed application/sdp");
    const Reply head = request("HEAD", url, "", "");
    check(head.status == 302 && header(head, "location") == "http://sd.example/original.sdp", "a HEAD request is redirected as well");

    /* a different (possibly new) download session defined for the repair */
    const std::string other = sessionWithObject(api_port, as_port, SESSION_2, 1002, "pushed.txt");
    check(!other.empty(), "a second session, which has a repair session of its own, is created");
    if (!other.empty()) {
        request("GET", other, "", "");
        request("GET", other, "", "");
        const Reply redirected = request("GET", other, "", "");
        check(redirected.status == 302 && header(redirected, "location") == "http://sd.example/repair-only.sdp",
              "a session named in mbstf.broadcastRepair.sessions is redirected to the Session Description of its own repair session");
    }

    /* the requests are counted for each session, and the redirection lasts as long as the window */
    const std::string third_url = sessionWithObject(api_port, as_port, SESSION_3, 1003, "pushed.txt");
    if (!third_url.empty()) {
        check(request("GET", third_url, "", "").status == 200, "the requests of one session do not count for another one");
    }
    std::this_thread::sleep_for(3500ms);
    check(request("GET", url, "", "").status == 200, "once the window is over the objects are answered with the object again");
}

static void without_the_option_nothing_is_redirected(const std::string &daemon)
{
    const unsigned api_port = freePort();
    const unsigned as_port = freePort();
    Daemon running(daemon, withRepair(api_port, as_port, ""), "none");
    const std::string url = sessionWithObject(api_port, as_port, SESSION_1, 1001, "pushed.txt");
    bool all_ok = !url.empty();
    for (int i = 0; i < 10 && all_ok; i++) all_ok = request("GET", url, "", "").status == 200;
    check(all_ok, "without mbstf.broadcastRepair ten repair requests are all answered with the object");
}

/* A setting that cannot be used stops the daemon at start. */
static void a_setting_that_cannot_be_used_stops_the_daemon(const std::string &daemon, const std::string &repair, const std::string &what)
{
    const unsigned api_port = freePort();
    Daemon running(daemon, withRepair(api_port, freePort(), repair), "bad");
    bool started = false;
    for (int attempt = 0; attempt < 15 && !started; attempt++) {
        std::this_thread::sleep_for(200ms);
        started = request("GET", collectionUrl(api_port) + "/" + SESSION_1, "", "", true).answered;
    }
    check(!started, what + ": the daemon does not start");
}

int main(int argc, char **argv)
{
    if (argc < 2) { std::printf("usage: %s <path of open5gs-mbstfd>\n", argv[0]); return 2; }
    const std::string daemon(argv[1]);
    char dir[] = "/tmp/mbstf-repair-redirect-XXXXXX";
    if (!mkdtemp(dir)) { std::printf("mkdtemp failed\n"); return 2; }
    g_dir = dir;
    curl_global_init(CURL_GLOBAL_DEFAULT);

    many_repair_requests_are_redirected_to_the_repair_session(daemon);
    without_the_option_nothing_is_redirected(daemon);
    a_setting_that_cannot_be_used_stops_the_daemon(daemon, "  broadcastRepair:\n    requests: 0\n    sessionDescriptionUri: http://sd.example/a.sdp\n", "requests 0");
    a_setting_that_cannot_be_used_stops_the_daemon(daemon, "  broadcastRepair:\n    requests: 3\n", "no Session Description URI");
    a_setting_that_cannot_be_used_stops_the_daemon(daemon, "  broadcastRepair:\n    requests: 3\n    sessionDescriptionUri: not a uri\n", "a Session Description URI that is not a URL");
    a_setting_that_cannot_be_used_stops_the_daemon(daemon, "  broadcastRepair:\n    requests: 3\n    sessionDescriptionUri: http://sd.example/a.sdp\n    sessionDescriptionFile: /nonexistent/repair.sdp\n", "a Session Description file that cannot be read");

    curl_global_cleanup();
    std::filesystem::remove_all(g_dir);
    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
