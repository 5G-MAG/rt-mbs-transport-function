/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: Server header of the answers of the object push endpoint, test of the daemon
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Starts the real open5gs-mbstfd (its path is the first argument), creates object Distribution Sessions with the push-based object
 * acquisition method over the Nmbstf API, and pushes objects to the object ingest base URL that the MBSTF answers with. The same rules are
 * on the cards of the 5G-MAG project boards as case ad3e7023db9a and case 6c8bc5b3aad0 (ProjectTrackers #343, Release 17 HTTP usage
 * and API conventions of the MBSTF).
 *
 * Every answer of the push endpoint has to carry the Server header, whatever it answers: the acknowledgement of an object (200), and the
 * refusals (405 for a method that is not a push, 400 for a path that the session does not take, 404 for an ingest session that does
 * not exist on the shared port).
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

#include "common.hh"
#include "ServerIdentification.hh"

using namespace com::fiveg_mag::ref_tools::mbstf;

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

/* What came back for a request: whether there was an answer, its status, and the value of its Server header if it had one. */
struct Reply {
    bool answered = false;
    long status = 0;
    std::optional<std::string> server;
    std::string body;
};

static size_t onHeader(char *buffer, size_t size, size_t count, void *userdata)
{
    Reply &reply = *static_cast<Reply *>(userdata);
    std::string line(buffer, size * count);
    while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
    const auto colon = line.find(':');
    if (colon == std::string::npos) return size * count;
    std::string name = line.substr(0, colon);
    std::transform(name.begin(), name.end(), name.begin(), [](unsigned char c) { return std::tolower(c); });
    if (name == "server") {
        std::string value = line.substr(colon + 1);
        value.erase(0, value.find_first_not_of(" \t"));
        reply.server = value;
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
    if (!body.empty()) {
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body.c_str());
        curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, static_cast<long>(body.size()));
    }
    if (headers) curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    if (http2) curl_easy_setopt(curl, CURLOPT_HTTP_VERSION, static_cast<long>(CURL_HTTP_VERSION_2_PRIOR_KNOWLEDGE));
    curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, onHeader);
    curl_easy_setopt(curl, CURLOPT_HEADERDATA, &reply);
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
        for (int i = 0; i < 100 && waitpid(m_pid, &status, WNOHANG) != m_pid; i++) std::this_thread::sleep_for(std::chrono::milliseconds(100));
        if (waitpid(m_pid, &status, WNOHANG) == 0) { kill(m_pid, SIGKILL); waitpid(m_pid, &status, 0); }
    }

private:
    pid_t m_pid = -1;
};

static const char *const API_HOST = "127.0.0.2";

static std::string configuration(unsigned api_port, const std::optional<unsigned> &push_port)
{
    return "logger:\n  level: info\n"
           "global:\n"
           "mbstf:\n"
           "  sbi:\n    server:\n      - address: 127.0.0.1\n        port: " + std::to_string(freePort()) + "\n"
           "    client:\n      nrf:\n        - uri: http://127.0.0.1:" + std::to_string(freePort()) + "\n"
           "  distSessionAPI:\n    - addr: " + API_HOST + "\n      port: " + std::to_string(api_port) + "\n"
           "  httpPushIngest:\n    - addr: 127.0.0.1\n      port: " + std::to_string(push_port.value_or(0)) + "\n";
}

/* The create request of an object Distribution Session with the push-based object acquisition method. The operating mode and the
 * object acquisition identifier are given, or none. */
static std::string createRequest(const std::string &id, int transport_session_id, const std::string &mode,
                                 const std::optional<std::string> &push_id)
{
    std::string json = R"({"distSession": {"distSessionId": ")" + id + R"(", "distSessionState": "INACTIVE",
        "mbUpfTunAddr": {"ipv4Addr": "127.0.0.7", "portNumber": 5678}, "mbr": "10 Mbps",
        "upTrafficFlowInfo": {"transportSessionId": )" + std::to_string(transport_session_id) + R"(, "srcIpAddr": {"ipv4Addr": "127.0.0.7"},
                              "destIpAddr": {"ipv4Addr": "232.0.0.1"}, "portNumber": 5000},
        "objDistributionData": {"objDistributionOperatingMode": ")" + mode + R"(", "objAcquisitionMethod": "PUSH")";
    if (push_id) json += ", \"objAcquisitionIdPush\": \"" + push_id.value() + "\"";
    json += R"(, "objDistributionBaseUrl": "http://127.0.0.2/"}}})";
    return json;
}

/* Creates a session, waiting for the daemon to answer at start-up. Returns the object ingest base URL that the MBSTF answers with, or an
 * empty string. */
static std::string createSession(const unsigned api_port, const std::string &id, int transport_session_id, const std::string &mode,
                                 const std::optional<std::string> &push_id)
{
    const std::string url = std::string("http://") + API_HOST + ":" + std::to_string(api_port) + "/nmbstf-distsession/v1/dist-sessions";
    for (int attempt = 0; attempt < 100; attempt++) {
        const Reply reply = request("POST", url, createRequest(id, transport_session_id, mode, push_id), "application/json", true);
        if (reply.answered) {
            std::smatch found;
            if (reply.status == 201 && std::regex_search(reply.body, found, std::regex(R"re("objIngestBaseUrl":\s*"([^"]+)")re"))) return found[1];
            std::printf("      the session was not created: status %ld, body %s\n", reply.status, reply.body.c_str());
            return std::string();
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
    return std::string();
}

/* The Server header that the answer has to carry: the type MBSTF (clause 8.2.3.3.3), a single hyphen, the host name, and the release number as the
 * product version (clause 8.2.3.3.1).
 *
 * TS 26.517 V19.3.0 clause 8.2.3.3.1: "The server type and host name shall be separated by a single hyphen ('-') character."
 */
static std::string expectedProduct()
{
    return serverident::productIdentifier("MBSTF", serverident::localHostName());
}

static bool carriesServerHeader(const Reply &reply)
{
    if (!reply.server) return false;
    const std::string product = expectedProduct();
    const std::string &value = reply.server.value();
    return value == product || value.starts_with(product + " ");
}

static void expect(const Reply &reply, long status, const std::string &what)
{
    check(reply.answered && reply.status == status, what + ": the answer is " + std::to_string(status));
    const bool has_header = carriesServerHeader(reply);
    if (!has_header) {
        std::printf("      Server header: %s; expected a value that starts with %s\n",
                    reply.server ? reply.server.value().c_str() : "(none)", expectedProduct().c_str());
    }
    check(has_header, what + ": the answer has a Server header that names the type MBSTF, the host name and the release number");
}

/* Case ad3e7023db9a (ProjectTrackers #343) and case 6c8bc5b3aad0 (ProjectTrackers #343):
 *
 * TS 26.517 V19.3.0 clause 8.2.3.3.1: "When one of the MBS User Services functions defined in TS 26.502 [6] responds to an HTTP request, it shall identify itself to the requesting client using a Server response header (see clause 10.2.4 of RFC 9110 [19]) that includes a product identifier indicating the type and host name of the responding server in its token element."
 *
 * TS 26.517 V19.3.0 clause 8.2.3.3.3: "When acknowledging objects published using the push-based object acquisition method by the MBSF at reference point Nmb2 or by the MBS Application Provider (AF/AS) at reference point Nmb10, the MBSTF shall identify itself using a Server response header field that complies with the general provisions specified in clause 8.2.3.3.1."
 *
 * TS 26.517 V19.3.0 clause 8.2.3.3.3: "The product identifier token shall be set to the value MBSTF."
 */
static void case_ad3e7023db9a_6c8bc5b3aad0_the_answers_of_the_push_endpoint_have_a_Server_header(const std::string &daemon)
{
    /* an ingest session of its own for each Distribution Session (a port chosen by the system) */
    {
        const unsigned api_port = freePort();
        Daemon running(daemon, configuration(api_port, std::nullopt), "own");

        const std::string any = createSession(api_port, "3e3dc3fb-0677-42a3-86c6-bc44e3544b0f", 1002, "SINGLE", std::nullopt);
        check(!any.empty(), "a Distribution Session with the push-based object acquisition method is created and the MBSTF names its object ingest base URL");
        if (!any.empty()) {
            expect(request("PUT", any + "pushed.txt", "an object", "text/plain"), 200, "the acknowledgement of a pushed object");
            expect(request("GET", any + "pushed.txt", "", ""), 405, "the refusal of a request that is not a push");
        }

        const std::string only = createSession(api_port, "5d3a1c8e-77a1-4a52-9b1d-2f86a0c2b001", 1003, "COLLECTION", "/manifest.json");
        check(!only.empty(), "a Distribution Session that takes one object path is created");
        if (!only.empty()) expect(request("PUT", only + "other.txt", "an object", "text/plain"), 400, "the refusal of a push to a path that the session does not take");
    }

    /* one daemon on a port of its own for every ingest session: a push to a session that does not exist */
    {
        const unsigned api_port = freePort();
        const unsigned push_port = freePort();
        Daemon running(daemon, configuration(api_port, push_port), "shared");

        const std::string shared = createSession(api_port, "3e3dc3fb-0677-42a3-86c6-bc44e3544b0f", 1002, "SINGLE", std::nullopt);
        check(!shared.empty() && shared.find(":" + std::to_string(push_port) + "/") != std::string::npos,
              "with a fixed port configured, the object ingest base URL is on that port");
        if (!shared.empty()) {
            expect(request("PUT", shared + "pushed.txt", "an object", "text/plain"), 200, "on the shared port, the acknowledgement of a pushed object");
            expect(request("PUT", "http://127.0.0.1:" + std::to_string(push_port) + "/no-such-session/pushed.txt", "an object", "text/plain"), 404,
                   "on the shared port, the refusal of a push to an ingest session that does not exist");
        }
    }
}

int main(int argc, char **argv)
{
    if (argc < 2) { std::printf("usage: %s <path of open5gs-mbstfd>\n", argv[0]); return 2; }
    const std::string daemon(argv[1]);
    char dir[] = "/tmp/mbstf-push-server-XXXXXX";
    if (!mkdtemp(dir)) { std::printf("mkdtemp failed\n"); return 2; }
    g_dir = dir;
    curl_global_init(CURL_GLOBAL_DEFAULT);

    case_ad3e7023db9a_6c8bc5b3aad0_the_answers_of_the_push_endpoint_have_a_Server_header(daemon);

    curl_global_cleanup();
    std::filesystem::remove_all(g_dir);
    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
