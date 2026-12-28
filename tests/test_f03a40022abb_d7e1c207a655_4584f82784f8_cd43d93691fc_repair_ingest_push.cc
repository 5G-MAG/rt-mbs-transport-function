/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: push-based ingest of objects by the MBS AS (MBS-12), test of the daemon
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Cases f03a40022abb (ProjectTrackers #481), d7e1c207a655 (#306), 4584f82784f8 and cd43d93691fc (#304).
 * Starts the real open5gs-mbstfd (its path is the first argument), creates Distribution Sessions with the push-based object acquisition method
 * over the Nmbstf API, pushes objects to the object ingest base URL that the MBSTF answers with, and has a stand-in for the MBS AS (an HTTP
 * server of the test) say what the MBSTF publishes to it.
 *
 * TS 26.502 V19.6.0 clause 4.3.4: “Push-based ingest at reference point MBS-12: The MBSTF publishes one or more objects to the MBS AS. The MBS AS ingest endpoint is included in the configuration provided to the MBSTF at reference point Nmb2.”
 *
 * TS 26.502 V19.6.0 clause 4.3.3.2: “Push-based egest at reference point MBS-12: To support object repair, the Object ingest subfunction may be configured to forward one or more objects that it has ingested from the MBS Application Provider (AF/AS) to the MBS AS.”
 *
 * TS 29.581 V19.3.0 clause 6.1.6.2.5: “It contains an endpoint on the MBS AS to which objects ingested by the MBSTF are additionally pushed.”
 *
 * TS 29.581 V19.3.0 clause 6.1.6.2.5: “"objRepairExpBaseUrl" attribute and "objRepairIngestBaseUrl" attribute are mutually exclusive as specified in 3GPP TS 26.502 [17].”
 *
 * The MBS AS ingest endpoint is the objRepairIngestBaseUrl of the ObjDistributionData of the Distribution Session. Each object that the MBSTF
 * ingests is published to that base URL followed by the repair path of the object, with the media type of the object as Content-Type, once for each
 * version of the object. Neither clause names the HTTP method of a publication; TS 26.502 uses HTTP PUT for the push of objects at Nmb8, so PUT is
 * the method unless mbstf.repairIngestMethod says POST. A publication that the MBS AS refuses is repeated. Nothing is published for a session
 * that has no objRepairIngestBaseUrl, which is also how the in-process MBS AS (mbstf.mbsAs) keeps being fed, and a request that carries both
 * repair base URLs, or one that is not an http or https URL, is refused with 400.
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

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <mutex>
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

/* One request that the stand-in MBS AS received. */
struct Received {
    std::string method;
    std::string target;
    std::string content_type;
    std::string body;
};

/* A stand-in for the MBS AS: an HTTP server that records what it is sent and answers 201, apart from the first \p refuse_first requests, which it
 * answers with 503. */
class StandInMbsAs {
public:
    explicit StandInMbsAs(int refuse_first = 0) : m_refuse(refuse_first)
    {
        m_fd = socket(AF_INET, SOCK_STREAM, 0);
        const int on = 1;
        setsockopt(m_fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
        struct sockaddr_in a{};
        a.sin_family = AF_INET;
        inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
        bind(m_fd, reinterpret_cast<struct sockaddr *>(&a), sizeof(a));
        listen(m_fd, 8);
        socklen_t len = sizeof(a);
        getsockname(m_fd, reinterpret_cast<struct sockaddr *>(&a), &len);
        m_port = ntohs(a.sin_port);
        m_thread = std::thread([this] { serve(); });
    }
    StandInMbsAs(const StandInMbsAs &) = delete;
    StandInMbsAs &operator=(const StandInMbsAs &) = delete;
    ~StandInMbsAs()
    {
        m_stop = true;
        m_thread.join();
        close(m_fd);
    }

    unsigned port() const { return m_port; }
    std::string base(const std::string &path) const { return "http://127.0.0.1:" + std::to_string(m_port) + path; }

    std::vector<Received> received() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_received;
    }

    /* Waits until \p count requests have arrived, and tells whether they did. */
    bool waitFor(std::size_t count, std::chrono::milliseconds limit) const
    {
        const auto end = std::chrono::steady_clock::now() + limit;
        while (std::chrono::steady_clock::now() < end) {
            if (received().size() >= count) return true;
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        return received().size() >= count;
    }

private:
    void serve()
    {
        while (!m_stop) {
            struct pollfd p{m_fd, POLLIN, 0};
            if (poll(&p, 1, 100) <= 0) continue;
            const int fd = accept(m_fd, nullptr, nullptr);
            if (fd < 0) continue;
            struct timeval timeout{2, 0};
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
            handle(fd);
            close(fd);
        }
    }

    void handle(int fd)
    {
        std::string data;
        char buffer[4096];
        std::size_t header_end = std::string::npos;
        while ((header_end = data.find("\r\n\r\n")) == std::string::npos) {
            const ssize_t n = recv(fd, buffer, sizeof(buffer), 0);
            if (n <= 0) return;
            data.append(buffer, static_cast<std::size_t>(n));
        }
        const std::string head = data.substr(0, header_end);
        std::string body = data.substr(header_end + 4);

        Received received;
        std::istringstream lines(head);
        std::string line;
        std::getline(lines, line);
        std::istringstream request_line(line);
        std::string version;
        request_line >> received.method >> received.target >> version;
        std::size_t length = 0;
        bool expect = false;
        while (std::getline(lines, line)) {
            const auto colon = line.find(':');
            if (colon == std::string::npos) continue;
            std::string name = line.substr(0, colon);
            std::transform(name.begin(), name.end(), name.begin(), [](unsigned char c) { return std::tolower(c); });
            std::string value = line.substr(colon + 1);
            value.erase(0, value.find_first_not_of(" \t"));
            while (!value.empty() && (value.back() == '\r' || value.back() == ' ')) value.pop_back();
            if (name == "content-length") length = static_cast<std::size_t>(std::strtoul(value.c_str(), nullptr, 10));
            else if (name == "content-type") received.content_type = value;
            else if (name == "expect" && value.find("100-continue") != std::string::npos) expect = true;
        }
        if (expect && body.empty() && length > 0) {
            const std::string go = "HTTP/1.1 100 Continue\r\n\r\n";
            send(fd, go.data(), go.size(), MSG_NOSIGNAL);
        }
        while (body.size() < length) {
            const ssize_t n = recv(fd, buffer, sizeof(buffer), 0);
            if (n <= 0) break;
            body.append(buffer, static_cast<std::size_t>(n));
        }
        received.body = body.substr(0, length);

        bool refuse = false;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            refuse = static_cast<int>(m_received.size()) < m_refuse;
            m_received.push_back(received);
        }
        const std::string answer = refuse ? "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                          : "HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        send(fd, answer.data(), answer.size(), MSG_NOSIGNAL);
    }

    int m_refuse;
    int m_fd = -1;
    unsigned m_port = 0;
    std::atomic<bool> m_stop{false};
    std::thread m_thread;
    mutable std::mutex m_mutex;
    std::vector<Received> m_received;
};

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

static std::string repairIngest(const std::string &url) { return ", \"objRepairIngestBaseUrl\": \"" + url + "\""; }

static bool acknowledged(const Reply &reply) { return reply.answered && reply.status == 200; }

static const std::string SESSION_1 = "3e3dc3fb-0677-42a3-86c6-bc44e3544b01";
static const std::string SESSION_2 = "3e3dc3fb-0677-42a3-86c6-bc44e3544b02";
static const std::string SESSION_3 = "3e3dc3fb-0677-42a3-86c6-bc44e3544b03";
static const std::string SESSION_4 = "3e3dc3fb-0677-42a3-86c6-bc44e3544b04";

/* Cases f03a40022abb, d7e1c207a655, 4584f82784f8 and cd43d93691fc. */
static void the_ingested_objects_are_published_to_the_MBS_AS(const std::string &daemon)
{
    StandInMbsAs as;
    StandInMbsAs refusing(1);
    const unsigned api_port = freePort();
    Daemon running(daemon, configuration(api_port, ""), "put");

    const Reply created = create(api_port, SESSION_1, 1001, repairIngest(as.base("/ingest/")));
    check(created.status == 201, "a session that names the MBS AS ingest endpoint is created");
    if (created.status != 201) std::printf("%s\n%s\n", created.body.c_str(), running.log().c_str());
    check(created.body.find(as.base("/ingest/")) != std::string::npos, "the objRepairIngestBaseUrl is part of the session that the MBSTF answers with");
    const std::string ingest = ingestBaseUrl(created);

    if (!ingest.empty()) {
        check(acknowledged(request("PUT", ingest + "pushed.txt", "an object", "text/plain")), "an object is pushed to the MBSTF and acknowledged");
        check(as.waitFor(1, 5s), "the MBS AS is sent the object");
        const auto first = as.received();
        if (!first.empty()) {
            check(first[0].method == "PUT", "the object is published with PUT");
            check(first[0].target == "/ingest/pushed.txt", "the object is published to the ingest base URL followed by its repair path");
            if (first[0].target != "/ingest/pushed.txt") std::printf("      target: %s\n", first[0].target.c_str());
            check(first[0].content_type == "text/plain", "the object is published with its media type");
            check(first[0].body == "an object", "the object is published whole");
        }
        std::this_thread::sleep_for(1500ms);
        check(as.received().size() == 1, "an object is published once for a version, not once for each event that reports it");

        check(acknowledged(request("PUT", ingest + "pushed.txt", "a newer version", "text/plain")), "a new version of the object is pushed and acknowledged");
        check(as.waitFor(2, 5s), "the MBS AS is sent the new version");
        const auto second = as.received();
        check(second.size() >= 2 && second[1].body == "a newer version" && second[1].target == "/ingest/pushed.txt",
              "the new version is published to the same path");
    }

    /* an MBS AS that refuses the first publication is sent the object again */
    const Reply again = create(api_port, SESSION_2, 1002, repairIngest(refusing.base("/mbs-as/")));
    const std::string again_ingest = ingestBaseUrl(again);
    if (!again_ingest.empty()) {
        check(acknowledged(request("PUT", again_ingest + "second.bin", "other octets", "application/octet-stream")), "an object is pushed to the second session");
        check(refusing.waitFor(2, 15s), "a publication that the MBS AS refused with 503 is repeated");
        const auto got = refusing.received();
        check(got.size() >= 2 && got[1].body == "other octets" && got[1].target == "/mbs-as/second.bin",
              "the repeated publication is the same object at the same path");
    }

    /* a session with no MBS AS ingest endpoint publishes nothing */
    const std::size_t before = as.received().size();
    const std::string plain_ingest = ingestBaseUrl(create(api_port, SESSION_3, 1003, ""));
    if (!plain_ingest.empty()) {
        check(acknowledged(request("PUT", plain_ingest + "plain.txt", "not for repair", "text/plain")), "an object is pushed to a session that has no MBS AS endpoint");
        std::this_thread::sleep_for(1500ms);
        check(as.received().size() == before, "nothing is published for a session that has no objRepairIngestBaseUrl");
    }

    /* the endpoint of a session is given by an update, and is checked as it is at creation */
    const std::string patched_ingest = ingestBaseUrl(create(api_port, SESSION_4, 1004, ""));
    if (!patched_ingest.empty()) {
        const std::string session_url = collectionUrl(api_port) + "/" + SESSION_4;
        const Reply patched = request("PATCH", session_url, R"([{"op": "add", "path": "/objDistributionData/objRepairIngestBaseUrl", "value": ")" + as.base("/patched/") + R"("}])",
                                      "application/json-patch+json", true);
        check(patched.answered && patched.status / 100 == 2, "an update that adds an objRepairIngestBaseUrl is accepted");
        if (patched.status / 100 != 2) std::printf("      status %ld, body %s\n", patched.status, patched.body.c_str());
        const std::size_t sent = as.received().size();
        check(acknowledged(request("PUT", patched_ingest + "patched.txt", "after the update", "text/plain")), "an object is pushed after the update");
        check(as.waitFor(sent + 1, 5s), "the MBS AS is sent the object of a session that was given the endpoint by an update");
        const auto after = as.received();
        check(after.size() > sent && after[sent].target == "/patched/patched.txt" && after[sent].body == "after the update",
              "the object is published to the endpoint that the update gave");

        const Reply conflicting = request("PATCH", session_url, R"([{"op": "add", "path": "/objDistributionData/objRepairExpBaseUrl", "value": "http://127.0.0.1:1/exposed/"}])",
                                          "application/json-patch+json", true);
        /* the exposure base URL is assigned by the MBSTF, so an update that gives one is a change of an IE that may not be changed: 403 MODIFICATION_NOT_ALLOWED (case 1279e15560da) */
        check(conflicting.answered && conflicting.status == 403, "an update that leaves both repair base URLs is refused with 403");
    }
}

static void a_request_that_cannot_be_served_is_refused(const std::string &daemon)
{
    const unsigned api_port = freePort();
    Daemon running(daemon, configuration(api_port, ""), "refuse");

    const Reply both = create(api_port, SESSION_1, 1001, repairIngest("http://127.0.0.1:9/ingest/") + ", \"objRepairExpBaseUrl\": \"http://127.0.0.1:9/exposed/\"");
    check(both.status == 400, "a request with both objRepairIngestBaseUrl and objRepairExpBaseUrl is refused with 400");
    if (both.status != 400) std::printf("      status %ld, body %s\n%s\n", both.status, both.body.c_str(), running.log().c_str());
    check(both.body.find("objRepair") != std::string::npos, "the refusal names the attribute");

    const Reply text = create(api_port, SESSION_2, 1002, repairIngest("this is not a URL"));
    check(text.status == 400, "an objRepairIngestBaseUrl that is not a URL is refused with 400");

    const Reply other_scheme = create(api_port, SESSION_3, 1003, repairIngest("ftp://127.0.0.1/ingest/"));
    check(other_scheme.status == 400, "an objRepairIngestBaseUrl that is not an http or https URL is refused with 400");

    const Reply fine = create(api_port, SESSION_4, 1004, repairIngest("https://mbs-as.example/ingest/"));
    check(fine.status == 201, "an https URL that nothing listens on yet is a good objRepairIngestBaseUrl");
}

static void the_method_of_the_publication_can_be_POST(const std::string &daemon)
{
    StandInMbsAs as;
    const unsigned api_port = freePort();
    Daemon running(daemon, configuration(api_port, "  repairIngestMethod: POST\n"), "post");

    const std::string ingest = ingestBaseUrl(create(api_port, SESSION_1, 1001, repairIngest(as.base("/ingest/"))));
    if (!ingest.empty()) {
        check(acknowledged(request("PUT", ingest + "pushed.txt", "an object", "text/plain")), "with repairIngestMethod POST: an object is pushed and acknowledged");
        check(as.waitFor(1, 5s), "with repairIngestMethod POST: the MBS AS is sent the object");
        const auto got = as.received();
        check(!got.empty() && got[0].method == "POST" && got[0].body == "an object", "with repairIngestMethod POST: the object is published with POST");
    }
}

/* A method that the MBSTF cannot publish with stops it at start, and does not leave it publishing with another one. */
static void a_method_that_is_not_PUT_or_POST_stops_the_daemon(const std::string &daemon)
{
    const unsigned api_port = freePort();
    Daemon running(daemon, configuration(api_port, "  repairIngestMethod: PATCH\n"), "badmethod");
    bool started = false;
    for (int attempt = 0; attempt < 15 && !started; attempt++) {
        std::this_thread::sleep_for(200ms);
        started = request("GET", collectionUrl(api_port) + "/" + SESSION_1, "", "", true).answered;
    }
    check(!started, "repairIngestMethod PATCH: the daemon does not start");
}

int main(int argc, char **argv)
{
    if (argc < 2) { std::printf("usage: %s <path of open5gs-mbstfd>\n", argv[0]); return 2; }
    const std::string daemon(argv[1]);
    char dir[] = "/tmp/mbstf-repair-ingest-XXXXXX";
    if (!mkdtemp(dir)) { std::printf("mkdtemp failed\n"); return 2; }
    g_dir = dir;
    curl_global_init(CURL_GLOBAL_DEFAULT);

    the_ingested_objects_are_published_to_the_MBS_AS(daemon);
    a_request_that_cannot_be_served_is_refused(daemon);
    the_method_of_the_publication_can_be_POST(daemon);
    a_method_that_is_not_PUT_or_POST_stops_the_daemon(daemon);

    curl_global_cleanup();
    std::filesystem::remove_all(g_dir);
    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
