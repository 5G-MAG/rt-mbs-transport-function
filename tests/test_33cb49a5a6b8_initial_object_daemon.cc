/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: ESTABLISHED after the initial object, test of the daemon
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Case 33cb49a5a6b8 (ProjectTrackers #604, the MBSF and the MBSTF in the User Service provisioning procedure), the part of it that is the establishment of
 * the ingest of an Object Distribution Session that pulls its objects. Starts the real open5gs-mbstfd (its path is the first argument) with and without
 * mbstf.objectSessionRequiresInitialObject, gives it a carousel whose origin is a server of the test, and reads the log of the daemon and the state that
 * its Nmbstf-distsession API gives for the session. The state machine of the session is also checked without the daemon, in
 * test_33cb49a5a6b8_established_after_initial_object.cc.
 *
 * TS 26.502 V19.6.0 clause 5.3: “On success, the state of the MBS Distribution Session in the MBSTF becomes ESTABLISHED; on failure, it remains INACTIVE (see step 2 in clause 4.6.1).”
 *
 * TS 26.502 V19.6.0 clause 5.3: “Success may, for example, be defined as establishing a network association with the MBS Application Provider (using the additional parameters defined in table 4.5.6-3), or it may require successful ingest of an initial object from the MBS Application Provider (using the additional parameters defined in table 4.5.6-2).”
 *
 * TS 26.502 V19.6.0 clause 4.6.1: “Successfully establishing the MBS User Data Ingest Session requires, in the case of the Object Distribution Method, successful retrieval of at least an initial object from the MBS Application Provider via reference point Nmb8.”
 *
 * The MBSTF reported the session ESTABLISHED as soon as the ingest was started. With the option set it reports it when the first object has come in:
 * an origin that never answers (the first fetch times out) leaves the session INACTIVE, with the failure reported as DATA_INGEST_FAILURE, and never
 * has it ACTIVE even when that is what was requested; an origin that answers has the session reported ESTABLISHED and then taken to the requested state.
 * Without the option the session is ESTABLISHED, and goes on to ACTIVE, at once, whether or not the origin answers.
 *
 * The Packet Distribution Method has the same rule for its first packet, which is case 900b2f236374 (ProjectTrackers #274): with
 * mbstf.packetSessionRequiresFirstPacket a session is reported ESTABLISHED when the first packet of the Application Provider has come in through the unicast
 * tunnel, and a packet of another source does not count.
 *
 * TS 26.502 V19.6.0 clause 4.6.1: “In the case of the Packet Distribution Method, successful establishment of the MBS User Data Ingest Session may require a data ingest tunnel to be established successfully with the MBS Application Provider at reference point Nmb8 and receipt of at least one data packet through that tunnel.”
 *
 * The messages of the log that the checks look for are the ones of DistributionSession::initialDataIngested() ("the initial data of the ingest has arrived"),
 * of ObjectController::processEvent() ("could not be ingested") and of the ACTIVE state of the session ("entering ACTIVE state", debug level).
 */

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <netinet/in.h>

#include <curl/curl.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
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

/* The origin of the objects: it answers with a carousel manifest and one object, or it takes the connection and never answers. */
class Origin {
public:
    enum Mode { ANSWERS, SILENT };

    Origin(Mode mode) : m_mode(mode), m_port(0), m_stop(false)
    {
        m_listener = socket(AF_INET, SOCK_STREAM, 0);
        const int one = 1;
        setsockopt(m_listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        struct sockaddr_in a{};
        a.sin_family = AF_INET;
        inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
        bind(m_listener, reinterpret_cast<struct sockaddr *>(&a), sizeof(a));
        listen(m_listener, 16);
        socklen_t len = sizeof(a);
        getsockname(m_listener, reinterpret_cast<struct sockaddr *>(&a), &len);
        m_port = ntohs(a.sin_port);
        m_thread = std::thread([this]() { serve(); });
    }
    ~Origin()
    {
        m_stop = true;
        m_thread.join();
        for (int fd : m_held) close(fd);
        close(m_listener);
    }
    unsigned port() const { return m_port; }

private:
    void serve()
    {
        while (!m_stop) {
            struct pollfd listener = {m_listener, POLLIN, 0};
            if (poll(&listener, 1, 100) <= 0) continue;
            const int fd = accept(m_listener, nullptr, nullptr);
            if (fd < 0) continue;
            if (m_mode == SILENT) {
                m_held.push_back(fd); // kept open, never answered
                continue;
            }
            char request[4096];
            const ssize_t got = read(fd, request, sizeof(request) - 1);
            if (got <= 0) { close(fd); continue; }
            request[got] = 0;
            const bool manifest = std::string(request).find("manifest.json") != std::string::npos;
            const std::string body = manifest ? R"({"objects":[{"locator":"object-1.bin","keepUpdatedInterval":60}]})" : std::string(1000, 'x');
            const std::string type = manifest ? "application/3gpp-mbs-object-manifest+json" : "application/octet-stream";
            const std::string reply = "HTTP/1.1 200 OK\r\nContent-Type: " + type + "\r\nContent-Length: " + std::to_string(body.size()) +
                                      "\r\nConnection: close\r\n\r\n" + body;
            const ssize_t written = write(fd, reply.data(), reply.size());
            (void)written;
            close(fd);
        }
    }

    Mode m_mode;
    unsigned m_port;
    std::atomic_bool m_stop;
    int m_listener;
    std::thread m_thread;
    std::vector<int> m_held;
};

/* The daemon, started on a configuration and stopped at the end. */
class Daemon {
public:
    Daemon(const std::string &daemon, const std::string &config_text, const std::string &name)
        : m_log(g_dir + "/" + name + ".log")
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
    ~Daemon()
    {
        if (m_pid <= 0) return;
        kill(m_pid, SIGTERM);
        int status = 0;
        for (int i = 0; i < 100 && waitpid(m_pid, &status, WNOHANG) != m_pid; i++) std::this_thread::sleep_for(100ms);
        if (waitpid(m_pid, &status, WNOHANG) == 0) { kill(m_pid, SIGKILL); waitpid(m_pid, &status, 0); }
    }
    std::string log() const { return readFile(m_log); }
    /* Waits until the log holds the text, or the time is out. */
    bool waitForLog(const std::string &text, std::chrono::milliseconds time) const
    {
        const auto until = std::chrono::steady_clock::now() + time;
        while (std::chrono::steady_clock::now() < until) {
            if (log().find(text) != std::string::npos) return true;
            std::this_thread::sleep_for(200ms);
        }
        return false;
    }

private:
    pid_t m_pid = -1;
    std::string m_log;
};

static const char *const API_HOST = "127.0.0.2";

static std::string configuration(unsigned api_port, const std::string &options)
{
    return "logger:\n  level: debug\n"
           "global:\n"
           "mbstf:\n"
           "  sbi:\n    server:\n      - address: 127.0.0.1\n        port: " + std::to_string(freePort()) + "\n"
           "    client:\n      nrf:\n        - uri: http://127.0.0.1:" + std::to_string(freePort()) + "\n"
           "  distSessionAPI:\n    - addr: " + API_HOST + "\n      port: " + std::to_string(api_port) + "\n" + options;
}

static std::string base(unsigned api_port)
{
    return std::string("http://") + API_HOST + ":" + std::to_string(api_port) + "/nmbstf-distsession/v1/dist-sessions";
}

/* A carousel that pulls its object manifest from the origin, in the state given. */
static std::string session(const std::string &id, const std::string &state, unsigned origin_port)
{
    return R"({"distSession": {"distSessionId": ")" + id + R"(", "distSessionState": ")" + state + R"(",
        "mbUpfTunAddr": {"ipv4Addr": "127.0.0.7", "portNumber": 5678}, "mbr": "10 Mbps",
        "upTrafficFlowInfo": {"transportSessionId": 1001, "srcIpAddr": {"ipv4Addr": "127.0.0.7"},
                              "destIpAddr": {"ipv4Addr": "232.0.0.1"}, "portNumber": 5000},
        "objDistributionData": {"objDistributionOperatingMode": "CAROUSEL", "objAcquisitionMethod": "PULL",
                                "objIngestBaseUrl": "http://127.0.0.1:)" + std::to_string(origin_port) + R"(/",
                                "objAcquisitionIdsPull": ["manifest.json"]}}})";
}

/* waits for the daemon to answer at start-up */
static void waitForDaemon(const std::string &url)
{
    for (int attempt = 0; attempt < 100; attempt++) {
        if (request("GET", url + "/00000000-0000-0000-0000-000000000000").answered) return;
        std::this_thread::sleep_for(200ms);
    }
}

/* The state of the session that the API gives, or an empty string. */
static std::string stateOf(const std::string &url, const std::string &id)
{
    const Reply reply = request("GET", url + "/" + id);
    std::smatch m;
    if (reply.status == 200 && std::regex_search(reply.body, m, std::regex("\"distSessionState\"\\s*:\\s*\"([A-Z_]+)\""))) return m[1];
    return std::string();
}

static bool waitForState(const std::string &url, const std::string &id, const std::string &state, std::chrono::milliseconds time)
{
    const auto until = std::chrono::steady_clock::now() + time;
    while (std::chrono::steady_clock::now() < until) {
        if (stateOf(url, id) == state) return true;
        std::this_thread::sleep_for(500ms);
    }
    return false;
}

static const std::string ID = "5c0c3b52-1a8e-4a63-8e44-0b7f0f2f6c11";
static const char *const ESTABLISHED_LOG = "the initial data of the ingest has arrived";
static const char *const FAILED_LOG = "could not be ingested";
static const char *const ACTIVE_LOG = "entering ACTIVE state";

static void an_origin_that_never_answers_leaves_the_session_inactive(const std::string &daemon)
{
    Origin origin(Origin::SILENT);
    const unsigned api_port = freePort();
    Daemon running(daemon, configuration(api_port, "  objectSessionRequiresInitialObject: true\n"), "silent-required");
    const std::string url = base(api_port);
    waitForDaemon(url);

    const Reply created = request("POST", url, session(ID, "ACTIVE", origin.port()));
    check(created.answered && created.status == 201, "with the option set a session is created whatever its origin does (201, got " + std::to_string(created.status) + ")");
    // the first fetch gives up after ten seconds
    check(waitForState(url, ID, "INACTIVE", 40s), "the session is INACTIVE once the first fetch has failed (it is " + stateOf(url, ID) + ")");
    check(running.waitForLog(FAILED_LOG, 5s), "the log says that the initial object could not be ingested");
    const std::string log = running.log();
    check(log.find(ESTABLISHED_LOG) == std::string::npos, "the session was not reported ESTABLISHED");
    check(log.find(ACTIVE_LOG) == std::string::npos, "and it was never ACTIVE, which was what was requested");
}

static void without_the_option_the_session_is_established_and_active_at_once(const std::string &daemon)
{
    Origin origin(Origin::SILENT);
    const unsigned api_port = freePort();
    Daemon running(daemon, configuration(api_port, ""), "silent-default");
    const std::string url = base(api_port);
    waitForDaemon(url);

    const Reply created = request("POST", url, session(ID, "ACTIVE", origin.port()));
    check(created.answered && created.status == 201, "without the option a session is created (201, got " + std::to_string(created.status) + ")");
    check(running.waitForLog(ACTIVE_LOG, 10s), "the session is ACTIVE while the origin has not answered");
    // past the first fetch, which gives up after ten seconds, and short of the failures that end the session
    std::this_thread::sleep_for(14s);
    check(stateOf(url, ID) == "ACTIVE", "and it still is after the first fetch has failed (it is " + stateOf(url, ID) + ")");
    const std::string log = running.log();
    check(log.find(FAILED_LOG) == std::string::npos, "the first fetch that fails does not stop the session from being established");
}

/* A Packet Distribution Session (proxy mode, unicast ingest) whose Application Provider sends from the loopback address and the port given. */
static std::string packetSession(const std::string &id, const std::string &state, unsigned source_port)
{
    return R"({"distSession": {"distSessionId": ")" + id + R"(", "distSessionState": ")" + state + R"(",
        "mbUpfTunAddr": {"ipv4Addr": "127.0.0.7", "portNumber": 5678}, "mbr": "10 Mbps",
        "upTrafficFlowInfo": {"transportSessionId": 1001, "srcIpAddr": {"ipv4Addr": "127.0.0.7"},
                              "destIpAddr": {"ipv4Addr": "232.0.0.1"}, "portNumber": 5000},
        "pktDistributionData": {"pktDistributionOperatingMode": "PACKET_PROXY", "pktIngestMethod": "UNICAST",
                                "mbStfIngestAddr": {"afEgressTunAddr": {"ipv4Addr": "127.0.0.1", "portNumber": )" + std::to_string(source_port) + R"(}}}}})";
}

/* A UDP socket on the loopback address, which gives its port. */
static int udpSocket(unsigned &port)
{
    const int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a{};
    a.sin_family = AF_INET;
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    bind(fd, reinterpret_cast<struct sockaddr *>(&a), sizeof(a));
    socklen_t len = sizeof(a);
    getsockname(fd, reinterpret_cast<struct sockaddr *>(&a), &len);
    port = ntohs(a.sin_port);
    return fd;
}

static void a_packet_session_is_established_when_its_first_packet_has_arrived(const std::string &daemon)
{
    unsigned source_port = 0, stranger_port = 0;
    const int source = udpSocket(source_port);
    const int stranger = udpSocket(stranger_port);
    const unsigned api_port = freePort();
    Daemon running(daemon, configuration(api_port, "  packetSessionRequiresFirstPacket: true\n"), "packets-required");
    const std::string url = base(api_port);
    waitForDaemon(url);

    const Reply created = request("POST", url, packetSession(ID, "ESTABLISHED", source_port));
    check(created.answered && created.status == 201, "with the option set a Packet Distribution Session is created (201, got " + std::to_string(created.status) + ")");
    std::smatch listen;
    const bool found = std::regex_search(created.body, listen, std::regex("\"mbStfListenAddr\"\\s*:\\s*\\{[^}]*\"ipv4Addr\"\\s*:\\s*\"([0-9.]+)\"[^}]*\"portNumber\"\\s*:\\s*([0-9]+)")) ||
                       std::regex_search(created.body, listen, std::regex("\"mbStfListenAddr\"\\s*:\\s*\\{[^}]*\"portNumber\"\\s*:\\s*([0-9]+)[^}]*\"ipv4Addr\"\\s*:\\s*\"([0-9.]+)\""));
    if (!found) std::printf("      the answer: %s\n", created.body.substr(0, 600).c_str());
    check(found, "the answer names the address that the ingest listens on");
    if (found) {
        // the group 1 and 2 of the match are the address and the port, in the order that the answer has them
        const bool address_first = std::string(listen[1]).find('.') != std::string::npos;
        const std::string address = address_first ? std::string(listen[1]) : std::string(listen[2]);
        const unsigned port = static_cast<unsigned>(std::stoul(address_first ? std::string(listen[2]) : std::string(listen[1])));
        struct sockaddr_in to{};
        to.sin_family = AF_INET;
        to.sin_port = htons(port);
        inet_pton(AF_INET, address.c_str(), &to.sin_addr);

        std::this_thread::sleep_for(2s);
        check(running.log().find(ESTABLISHED_LOG) == std::string::npos, "no packet has come in, and the session is not reported ESTABLISHED");
        const char data[] = "not from the source";
        const ssize_t sent_stranger = sendto(stranger, data, sizeof(data), 0, reinterpret_cast<struct sockaddr *>(&to), sizeof(to));
        (void)sent_stranger;
        std::this_thread::sleep_for(1s);
        check(running.log().find(ESTABLISHED_LOG) == std::string::npos, "a packet from another source than the Application Provider's does not make it ESTABLISHED");
        const char first[] = "first packet";
        const ssize_t sent = sendto(source, first, sizeof(first), 0, reinterpret_cast<struct sockaddr *>(&to), sizeof(to));
        (void)sent;
        check(running.waitForLog(ESTABLISHED_LOG, 10s), "the first packet of the Application Provider makes the session ESTABLISHED");
    }
    close(source);
    close(stranger);
}

static void an_origin_that_answers_has_the_session_established_and_then_active(const std::string &daemon)
{
    Origin origin(Origin::ANSWERS);
    const unsigned api_port = freePort();
    Daemon running(daemon, configuration(api_port, "  objectSessionRequiresInitialObject: true\n"), "answers-required");
    const std::string url = base(api_port);
    waitForDaemon(url);

    const Reply created = request("POST", url, session(ID, "ACTIVE", origin.port()));
    check(created.answered && created.status == 201, "with the option set a session of an origin that answers is created (201, got " + std::to_string(created.status) + ")");
    check(running.waitForLog(ESTABLISHED_LOG, 20s), "the session is reported ESTABLISHED once the object manifest has been ingested");
    check(running.waitForLog(ACTIVE_LOG, 10s), "and goes on to the ACTIVE state that was requested");
    const std::string log = running.log();
    const auto established = log.find(ESTABLISHED_LOG);
    const auto active = log.find(ACTIVE_LOG);
    check(established != std::string::npos && active != std::string::npos && established < active, "in that order");
    check(log.find(FAILED_LOG) == std::string::npos, "and nothing failed");
    /* The state that the API gives is not checked here: the object manifest holds one object, and a list that is pulled and finished takes the
       session to INACTIVE (ObjectListController), so the API gives INACTIVE or ACTIVE depending on how soon the request comes. */
}

int main(int argc, char **argv)
{
    if (argc < 2) { std::printf("usage: %s <path of open5gs-mbstfd>\n", argv[0]); return 2; }
    const std::string daemon(argv[1]);
    char dir[] = "/tmp/mbstf-initial-object-XXXXXX";
    if (!mkdtemp(dir)) { std::printf("mkdtemp failed\n"); return 2; }
    g_dir = dir;
    curl_global_init(CURL_GLOBAL_DEFAULT);

    an_origin_that_answers_has_the_session_established_and_then_active(daemon);
    an_origin_that_never_answers_leaves_the_session_inactive(daemon);
    without_the_option_the_session_is_established_and_active_at_once(daemon);
    a_packet_session_is_established_when_its_first_packet_has_arrived(daemon);

    curl_global_cleanup();
    std::filesystem::remove_all(g_dir);
    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
