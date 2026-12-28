/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: pull-based ingest of objects by the MBS AS (MBS-12), test of the daemon
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Cases 6851aaca7745 and c0455609191b (ProjectTrackers #306), 3cfe47e2d50b and 66c89fcee768 (#304), eed84d37f556 (#481).
 * Starts the real open5gs-mbstfd (its path is the first argument), creates Distribution Sessions with the push-based object acquisition method
 * over the Nmbstf API, pushes objects to the object ingest base URL that the MBSTF answers with, and fetches them from the endpoint that the MBSTF
 * answers with for an MBS AS that ingests by pull.
 *
 * TS 26.502 V19.6.0 clause 4.3.4: “Pull-based ingest at reference point MBS-12: The MBS AS fetches one or more objects from the MBSTF.”
 *
 * TS 26.502 V19.6.0 clause 4.3.3.2: “Pull-based egest at reference point MBS-12: To support object repair, the Object ingest subfunction provides a content server from which the MBS AS may be configured to fetch one or more objects that have been ingested from the MBS Application Provider (AF/AS).”
 *
 * TS 26.502 V19.6.0 clause 5.3: “In the case of the Object Distribution Method with pull-based ingest of objects by the MBS AS at reference point MBS-12 (i.e., step 10a below), the response includes an endpoint nominated by the MBSTF from which objects it has ingested may be pulled by the MBS AS.”
 *
 * TS 29.581 V19.3.0 clause 6.1.6.2.5: “It contains an endpoint on the MBSTF from which objects are additionally made available to the MBS AS.”
 *
 * TS 26.502 V19.6.0 clause 4.5.6: “This parameter is therefore mutually exclusive with Object repair ingest base URL.”
 *
 * The content server of the MBSTF is its MBS AS server (mbstf.mbsAs), which serves each object of a Distribution Session at
 * {base URL}/{Distribution Session id}/{path of the object}. mbstf.repairExposureBaseUrl is the base URL at which an MBS AS outside the MBSTF reaches
 * that server; the Object repair exposure base URL of a session is it followed by the id of the session and a slash. The MBSTF assigns it, in the
 * answer to the create request, to an object Distribution Session that names no ingest endpoint of an MBS AS (objRepairIngestBaseUrl), and takes back
 * the one that a request brings (the assigner is the MBSTF). Without the option the base URL is the address and port that the MBS AS listens on
 * (http, or https when it has a certificate), and when that is a wildcard address, which no MBS AS can reach, nothing is assigned. An update cannot
 * change it, only remove it.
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
};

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
    if (!body.empty()) {
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body.c_str());
        curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, static_cast<long>(body.size()));
    }
    if (headers) curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    if (http2) curl_easy_setopt(curl, CURLOPT_HTTP_VERSION, static_cast<long>(CURL_HTTP_VERSION_2_PRIOR_KNOWLEDGE));
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, onBody);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &reply);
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

/* The value of a string attribute of the answer, or an empty string when it has none. */
static std::string attribute(const Reply &reply, const std::string &name)
{
    std::smatch found;
    if (std::regex_search(reply.body, found, std::regex("\"" + name + R"re("\s*:\s*"([^"]*)")re"))) return found[1];
    return std::string();
}

static const std::string SESSION_1 = "3e3dc3fb-0677-42a3-86c6-bc44e3544b01";
static const std::string SESSION_2 = "3e3dc3fb-0677-42a3-86c6-bc44e3544b02";
static const std::string SESSION_3 = "3e3dc3fb-0677-42a3-86c6-bc44e3544b03";
static const std::string SESSION_4 = "3e3dc3fb-0677-42a3-86c6-bc44e3544b04";

/* The configuration of a daemon whose MBS AS listens on \p as_port and is reached by an MBS AS outside the MBSTF at \p exposure (none when empty). */
static std::string withMbsAs(unsigned api_port, unsigned as_port, const std::string &exposure)
{
    std::string extra = "  mbsAs:\n    - addr: 127.0.0.1\n      port: " + std::to_string(as_port) + "\n";
    if (!exposure.empty()) extra += "  repairExposureBaseUrl: " + exposure + "\n";
    return configuration(api_port, extra);
}

/* Cases 6851aaca7745, c0455609191b, 3cfe47e2d50b, 66c89fcee768 and eed84d37f556. */
static void an_MBS_AS_that_ingests_by_pull_is_given_an_endpoint_to_fetch_from(const std::string &daemon)
{
    const unsigned api_port = freePort();
    const unsigned as_port = freePort();
    const std::string exposure = "http://127.0.0.1:" + std::to_string(as_port) + "/";
    Daemon running(daemon, withMbsAs(api_port, as_port, exposure), "pull");

    const Reply created = create(api_port, SESSION_1, 1001, "");
    check(created.status == 201, "a session is created");
    if (created.status != 201) std::printf("%s\n%s\n", created.body.c_str(), running.log().c_str());
    const std::string assigned = attribute(created, "objRepairExpBaseUrl");
    check(assigned == exposure + SESSION_1 + "/", "the answer carries the Object repair exposure base URL: the exposure base URL and the id of the session");
    if (assigned != exposure + SESSION_1 + "/") std::printf("      objRepairExpBaseUrl: %s\n", assigned.c_str());

    const std::string ingest = ingestBaseUrl(created);
    if (!ingest.empty() && !assigned.empty()) {
        check(acknowledged(request("PUT", ingest + "pushed.txt", "an object", "text/plain")), "an object is pushed to the MBSTF and acknowledged");
        Reply fetched;
        for (int attempt = 0; attempt < 50 && fetched.status != 200; attempt++) {
            fetched = request("GET", assigned + "pushed.txt", "", "");
            if (fetched.status != 200) std::this_thread::sleep_for(100ms);
        }
        check(fetched.status == 200 && fetched.body == "an object", "the MBS AS fetches the object from the endpoint that was assigned");
        check(request("GET", assigned + "other.txt", "", "").status == 404, "an object that was not ingested is not found there");
    }

    /* the two ways of feeding the MBS AS exclude each other */
    const Reply pushing = create(api_port, SESSION_2, 1002, ", \"objRepairIngestBaseUrl\": \"http://127.0.0.1:9/ingest/\"");
    check(pushing.status == 201 && attribute(pushing, "objRepairExpBaseUrl").empty() && !attribute(pushing, "objRepairIngestBaseUrl").empty(),
          "a session that names the ingest endpoint of an MBS AS is given no exposure base URL");

    /* the assigner is the MBSTF */
    const Reply claimed = create(api_port, SESSION_3, 1003, ", \"objRepairExpBaseUrl\": \"http://elsewhere.example/objects/\"");
    check(claimed.status == 201 && attribute(claimed, "objRepairExpBaseUrl") == exposure + SESSION_3 + "/",
          "an exposure base URL that a request brings is replaced by the one that the MBSTF assigns");

    /* an update cannot change it, it can remove it, and then the session can name an ingest endpoint */
    const std::string session_url = collectionUrl(api_port) + "/" + SESSION_1;
    const Reply changed = request("PATCH", session_url, R"([{"op": "replace", "path": "/objDistributionData/objRepairExpBaseUrl", "value": "http://elsewhere.example/objects/"}])",
                                  "application/json-patch+json", true);
    /* the MBSTF assigns it, so a change of it is a change of an IE that may not be changed: 403 MODIFICATION_NOT_ALLOWED (case 1279e15560da) */
    check(changed.answered && changed.status == 403, "an update that changes the exposure base URL is refused with 403");
    const Reply both = request("PATCH", session_url, R"([{"op": "add", "path": "/objDistributionData/objRepairIngestBaseUrl", "value": "http://127.0.0.1:9/ingest/"}])",
                               "application/json-patch+json", true);
    check(both.answered && both.status == 400, "an update that adds an ingest endpoint beside the exposure base URL is refused with 400");
    const Reply switched = request("PATCH", session_url, R"([{"op": "remove", "path": "/objDistributionData/objRepairExpBaseUrl"},
                                   {"op": "add", "path": "/objDistributionData/objRepairIngestBaseUrl", "value": "http://127.0.0.1:9/ingest/"}])",
                                   "application/json-patch+json", true);
    check(switched.answered && switched.status / 100 == 2, "an update that removes the exposure base URL and adds an ingest endpoint is accepted");
    if (switched.status / 100 != 2) std::printf("      status %ld, body %s\n", switched.status, switched.body.c_str());
}

/* The clause has the MBSTF nominate the endpoint in its response, so a deployment that does not say how the MBS AS reaches the server gets the address
 * that the server listens on; one that listens on a wildcard address has no address to give. */
static void without_the_option_the_endpoint_is_the_address_of_the_MBS_AS(const std::string &daemon)
{
    const unsigned api_port = freePort();
    const unsigned as_port = freePort();
    Daemon running(daemon, withMbsAs(api_port, as_port, ""), "derived");

    const Reply created = create(api_port, SESSION_1, 1001, "");
    check(created.status == 201, "no exposure base URL configured: a session is created");
    const std::string derived = "http://127.0.0.1:" + std::to_string(as_port) + "/" + SESSION_1 + "/";
    check(attribute(created, "objRepairExpBaseUrl") == derived,
          "no exposure base URL configured: the endpoint is the address and port of the MBS AS and the id of the session");
    if (attribute(created, "objRepairExpBaseUrl") != derived) std::printf("      objRepairExpBaseUrl: %s\n", attribute(created, "objRepairExpBaseUrl").c_str());
    check(request("GET", derived + "missing.txt", "", "").status == 404, "no exposure base URL configured: the endpoint is served");
    const Reply claimed = create(api_port, SESSION_2, 1002, ", \"objRepairExpBaseUrl\": \"http://elsewhere.example/objects/\"");
    check(claimed.status == 201 && attribute(claimed, "objRepairExpBaseUrl") == "http://127.0.0.1:" + std::to_string(as_port) + "/" + SESSION_2 + "/",
          "no exposure base URL configured: one that a request brings is replaced by the endpoint of the MBS AS");
}

static void on_a_wildcard_address_without_the_option_nothing_is_assigned(const std::string &daemon)
{
    const unsigned api_port = freePort();
    Daemon running(daemon, configuration(api_port, "  mbsAs:\n    - addr: 0.0.0.0\n      port: " + std::to_string(freePort()) + "\n"), "wildcard");

    const Reply created = create(api_port, SESSION_1, 1001, "");
    check(created.status == 201, "MBS AS on a wildcard address: a session is created");
    check(attribute(created, "objRepairExpBaseUrl").empty(), "MBS AS on a wildcard address, no exposure base URL configured: none is assigned");
    const Reply claimed = create(api_port, SESSION_2, 1002, ", \"objRepairExpBaseUrl\": \"http://elsewhere.example/objects/\"");
    check(claimed.status == 201 && attribute(claimed, "objRepairExpBaseUrl").empty(),
          "MBS AS on a wildcard address, no exposure base URL configured: one that a request brings is not kept");
}

/* An exposure base URL that nothing is served at, or that cannot be used, stops the daemon at start rather than being handed out. */
static void a_setting_that_cannot_be_used_stops_the_daemon(const std::string &daemon, const std::string &extra, const std::string &what)
{
    const unsigned api_port = freePort();
    Daemon running(daemon, configuration(api_port, extra), "bad");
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
    char dir[] = "/tmp/mbstf-repair-exposure-XXXXXX";
    if (!mkdtemp(dir)) { std::printf("mkdtemp failed\n"); return 2; }
    g_dir = dir;
    curl_global_init(CURL_GLOBAL_DEFAULT);

    an_MBS_AS_that_ingests_by_pull_is_given_an_endpoint_to_fetch_from(daemon);
    without_the_option_the_endpoint_is_the_address_of_the_MBS_AS(daemon);
    on_a_wildcard_address_without_the_option_nothing_is_assigned(daemon);
    a_setting_that_cannot_be_used_stops_the_daemon(daemon, "  repairExposureBaseUrl: http://127.0.0.1:9/\n", "repairExposureBaseUrl with no mbsAs");
    a_setting_that_cannot_be_used_stops_the_daemon(daemon, "  mbsAs:\n    - addr: 127.0.0.1\n      port: " + std::to_string(freePort()) +
                                                          "\n  repairExposureBaseUrl: not a url\n", "repairExposureBaseUrl that is not a URL");

    curl_global_cleanup();
    std::filesystem::remove_all(g_dir);
    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
