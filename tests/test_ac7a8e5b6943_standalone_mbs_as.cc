/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: the MBS AS as a standalone entity (open5gs-mbsasd), test of the daemon
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Case ac7a8e5b6943 (ProjectTrackers #339), the MBS AS that is not inside the MBSTF: the MBS AS may be hosted in the domain of the MBS Application Provider.
 * Starts the real open5gs-mbsasd (its path is the first argument): the MBS AS server of the MBSTF as a process of its own, with a configuration of its own
 * (the section mbsasd), and no MBSTF. It takes the objects that an MBSTF publishes to it with PUT or POST (push-based ingest at MBS-12), or fetches them
 * from an endpoint of an MBSTF (pull-based ingest), and serves them with byte ranges to the client of the repair.
 *
 * TS 26.502 V19.6.0 clause 4.3.4: “The MBS AS may be deployed as a standalone entity, or its functions may be co-located with other Network Functions such as the MBSTF (see clause 4.3.3) or the 5GMS AS defined in TS 26.501 [7].”
 *
 * TS 26.502 V19.6.0 clause 4.3.1: “As an example, the MBS AS may be hosted in the MBS Application Provider domain, or it may be hosted in a 5GMS AS.”
 *
 * TS 26.502 V19.6.0 clause 4.3.4: “Push-based ingest at reference point MBS-12: The MBSTF publishes one or more objects to the MBS AS.”
 *
 * TS 26.502 V19.6.0 clause 4.3.4: “Pull-based ingest at reference point MBS-12: The MBS AS fetches one or more objects from the MBSTF.”
 *
 * TS 26.502 V19.6.0 clause 4.3.4: “the MBS AS may be configured separately for each MBS Distribution Session to ingest content from the MBSTF via reference point MBS-12 by one of the two following methods:”
 *
 * TS 26.502 V19.6.0 clause 4.3.4: “This interaction is not further defined in this document.”
 *
 * The configuration of the MBS AS at MBS-9 is not further defined, so the standalone MBS AS is configured by a file: the Distribution Sessions that it serves
 * (sessions, and those of pull.sessions), where it listens (addr, port, tls), which clients may publish (ingest.allowFrom) and where it fetches from (pull). A
 * publication for a session that is not listed is answered 404, unless createSessionsOnPush is set (it is not by default), and an object of a session that is not
 * listed is not fetched. A file that gives neither ingest nor pull, nor sessions or createSessionsOnPush, nor an address, stops the daemon at start.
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

/* What came back for a request: whether there was an answer at all, its status, its body and its header fields (names in lower case). */
struct Reply {
    bool answered = false;
    long status = 0;
    std::string body;
    std::map<std::string, std::string> headers;
    std::string header(const std::string &name) const { const auto it = headers.find(name); return it == headers.end() ? std::string() : it->second; }
};

static size_t onBody(char *buffer, size_t size, size_t count, void *userdata)
{
    static_cast<Reply *>(userdata)->body.append(buffer, size * count);
    return size * count;
}

static size_t onHeader(char *buffer, size_t size, size_t count, void *userdata)
{
    std::string line(buffer, size * count);
    const auto colon = line.find(':');
    if (colon != std::string::npos) {
        std::string name = line.substr(0, colon), value = line.substr(colon + 1);
        std::transform(name.begin(), name.end(), name.begin(), [](unsigned char c) { return std::tolower(c); });
        while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) value.erase(value.begin());
        while (!value.empty() && (value.back() == '\r' || value.back() == '\n' || value.back() == ' ')) value.pop_back();
        static_cast<Reply *>(userdata)->headers[name] = value;
    }
    return size * count;
}

static Reply request(const std::string &method, const std::string &url, const std::string &body = "", const std::vector<std::string> &header_fields = {},
                     bool http2 = false)
{
    Reply reply;
    CURL *curl = curl_easy_init();
    if (!curl) return reply;
    struct curl_slist *headers = nullptr;
    for (const auto &field : header_fields) headers = curl_slist_append(headers, field.c_str());
    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, method.c_str());
    if (method == "HEAD") curl_easy_setopt(curl, CURLOPT_NOBODY, 1L);
    if (method == "PUT" || method == "POST") {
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


static const std::string SESSION = "3e3dc3fb-0677-42a3-86c6-bc44e3544b01";
static const std::string OTHER = "9a5b1c3e-0d6f-4a2b-8c7d-1e2f3a4b5c6d";

static std::string asUrl(unsigned port) { return "http://127.0.0.1:" + std::to_string(port); }

/* The file of a standalone MBS AS that listens on the port given, with the sections that follow. */
static std::string configuration(unsigned port, const std::string &sections)
{
    return "logger:\n  level: info\nglobal:\nmbsasd:\n  addr: 127.0.0.1\n  port: " + std::to_string(port) + "\n" + sections;
}

static bool await(unsigned port)
{
    for (int attempt = 0; attempt < 100; attempt++) {
        if (request("GET", asUrl(port) + "/" + SESSION + "/probe").answered) return true;
        std::this_thread::sleep_for(200ms);
    }
    return false;
}

/* The endpoint of an MBSTF that an MBS AS fetches from: it has one object for the session, and counts what it was asked for. */
class Origin {
public:
    Origin() : m_port(0), m_stop(false), m_requests(0)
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
        close(m_listener);
    }
    unsigned port() const { return m_port; }
    int requests() const { return m_requests; }

private:
    void serve()
    {
        while (!m_stop) {
            struct pollfd listener = {m_listener, POLLIN, 0};
            if (poll(&listener, 1, 100) <= 0) continue;
            const int fd = accept(m_listener, nullptr, nullptr);
            if (fd < 0) continue;
            char buffer[4096];
            const ssize_t got = read(fd, buffer, sizeof(buffer) - 1);
            if (got <= 0) { close(fd); continue; }
            buffer[got] = 0;
            m_requests++;
            const std::string text(buffer);
            const bool found = text.find("GET /" + SESSION + "/segment-1.m4s ") == 0;
            const std::string body = found ? std::string(3000, 'p') : std::string("not here");
            const std::string reply = std::string(found ? "HTTP/1.1 200 OK" : "HTTP/1.1 404 Not Found") + "\r\nContent-Type: video/mp4\r\nContent-Length: " + std::to_string(body.size()) +
                                      "\r\nConnection: close\r\n\r\n" + body;
            const ssize_t written = write(fd, reply.data(), reply.size());
            (void)written;
            close(fd);
        }
    }

    unsigned m_port;
    std::atomic_bool m_stop;
    std::atomic_int m_requests;
    int m_listener;
    std::thread m_thread;
};

static void objects_that_are_published_are_served_with_byte_ranges(const std::string &daemon)
{
    const unsigned port = freePort();
    Daemon running(daemon, configuration(port, "  sessions:\n    - " + SESSION + "\n  ingest:\n    allowFrom:\n      - 127.0.0.0/8\n"), "push");
    check(await(port), "the standalone MBS AS answers");
    const std::string object = asUrl(port) + "/" + SESSION + "/video/segment-1.m4s";
    const std::string body(1000, 'x');
    const Reply put = request("PUT", object, body, {"Content-Type: video/mp4"});
    check(put.answered && put.status == 201, "an object that an MBSTF publishes to a listed session is taken in (201, got " + std::to_string(put.status) + ")");
    const Reply got = request("GET", object);
    check(got.status == 200 && got.body == body && got.header("content-type") == "video/mp4", "and is served with its media type");
    check(got.header("accept-ranges") == "bytes", "as one that can be repaired by byte range (Accept-Ranges: bytes)");
    const Reply part = request("GET", object, "", {"Range: bytes=100-199"});
    check(part.status == 206 && part.body == body.substr(100, 100) && part.header("content-range") == "bytes 100-199/1000",
          "a byte range of it is served (206, Content-Range bytes 100-199/1000, got " + std::to_string(part.status) + " " + part.header("content-range") + ")");
    const Reply again = request("POST", object, std::string(500, 'y'), {"Content-Type: video/mp4"});
    check(again.status == 204, "a second publication replaces it (204, got " + std::to_string(again.status) + ")");
    const Reply unlisted = request("PUT", asUrl(port) + "/" + OTHER + "/video/segment-1.m4s", body, {"Content-Type: video/mp4"});
    check(unlisted.status == 404, "a publication for a session that the MBS AS is not told of is refused (404, got " + std::to_string(unlisted.status) + ")");
    check(request("GET", asUrl(port) + "/" + OTHER + "/video/segment-1.m4s").status == 404, "and nothing of that session is served");
    const Reply time = request("GET", asUrl(port) + "/time");
    check(time.status == 200 && !time.body.empty(), "the time service is there as well (GET /time, 200)");
    check(got.header("server").find("MBSAS") == 0, "the Server header names an MBSAS (" + got.header("server") + ")");
    check(running.log().find("MBS AS listening on port " + std::to_string(port)) != std::string::npos, "the log says where the MBS AS listens");
}

static void a_client_that_may_not_publish_is_refused(const std::string &daemon)
{
    const unsigned port = freePort();
    Daemon running(daemon, configuration(port, "  sessions:\n    - " + SESSION + "\n  ingest:\n    allowFrom: 10.9.9.9\n"), "not-allowed");
    check(await(port), "(a client that is not listed) the MBS AS answers");
    const Reply put = request("PUT", asUrl(port) + "/" + SESSION + "/a.bin", "data", {"Content-Type: application/octet-stream"});
    check(put.status == 403, "a client that is not in ingest.allowFrom is refused (403, got " + std::to_string(put.status) + ")");
}

static void a_session_may_be_created_by_the_first_publication_when_that_is_set(const std::string &daemon)
{
    const unsigned port = freePort();
    Daemon running(daemon, configuration(port, "  createSessionsOnPush: true\n  ingest:\n    allowFrom: 127.0.0.1\n"), "create");
    check(await(port), "(createSessionsOnPush) the MBS AS answers");
    const std::string object = asUrl(port) + "/" + OTHER + "/a.bin";
    check(request("GET", object).status == 404, "a session that nobody has published to has nothing");
    const Reply put = request("PUT", object, "data", {"Content-Type: application/octet-stream"});
    check(put.status == 201, "with createSessionsOnPush a publication for a session that is not listed is taken (201, got " + std::to_string(put.status) + ")");
    const Reply got = request("GET", object);
    check(got.status == 200 && got.body == "data", "and the object is served");
}

static void objects_are_fetched_from_the_mbstf_endpoint_for_the_listed_sessions(const std::string &daemon)
{
    Origin origin;
    const unsigned port = freePort();
    Daemon running(daemon, configuration(port, "  sessions:\n    - " + SESSION + "\n  pull:\n    origin: " + asUrl(origin.port()) + "\n"), "pull");
    check(await(port), "(pull) the MBS AS answers");
    const int before = origin.requests();
    const std::string object = asUrl(port) + "/" + SESSION + "/segment-1.m4s";
    const Reply first = request("GET", object);
    check(first.status == 200 && first.body == std::string(3000, 'p'), "an object that the MBS AS does not hold is fetched from the endpoint of the MBSTF (200, got " + std::to_string(first.status) + ")");
    const Reply second = request("GET", object, "", {"Range: bytes=0-9"});
    check(second.status == 206 && second.body == std::string(10, 'p'), "and is then served by byte range from what the MBS AS kept");
    check(origin.requests() == before + 1, "the endpoint was asked once (" + std::to_string(origin.requests() - before) + ")");
    const int asked = origin.requests();
    const Reply other = request("GET", asUrl(port) + "/" + OTHER + "/segment-1.m4s");
    check(other.status == 404 && origin.requests() == asked, "a session that is not listed is not fetched for (404, and the endpoint was not asked)");
}

static void a_file_that_cannot_be_used_stops_the_daemon(const std::string &daemon, const std::string &text, const std::string &what, const std::string &name)
{
    Daemon running(daemon, text, name);
    bool found = false;
    for (int i = 0; i < 50 && !found; i++) {
        found = running.log().find(what) != std::string::npos;
        if (!found) std::this_thread::sleep_for(200ms);
    }
    check(found, "the daemon says why it does not start: " + what);
}

/* The file that is installed as mbsasd.yaml: with its port changed to a free one, it starts, serves the time, and refuses a publication from an address that its
   ingest.allowFrom does not list (the example lists a documentation prefix, so 127.0.0.1 is not one of them). */
static void the_installed_example_starts(const std::string &daemon, const std::string &example)
{
    std::ifstream in(example);
    std::stringstream text;
    text << in.rdbuf();
    std::string content = text.str();
    check(!content.empty(), "the installed example mbsasd.yaml can be read (" + example + ")");
    if (content.empty()) return;
    const unsigned port = freePort();
    const std::string::size_type at = content.find("port: 8889");
    check(at != std::string::npos, "the example gives the port of the MBS AS (8889)");
    if (at == std::string::npos) return;
    content.replace(at, 10, "port: " + std::to_string(port));
    Daemon running(daemon, content, "example");
    check(await(port), "the daemon started with the example answers");
    const Reply time = request("GET", asUrl(port) + "/time");
    check(time.status == 200, "the example serves the time (GET /time, 200, got " + std::to_string(time.status) + ")");
    const Reply put = request("PUT", asUrl(port) + "/" + SESSION + "/video/segment-1.m4s", std::string(10, 'x'), {"Content-Type: video/mp4"});
    check(put.status == 403, "and refuses a publication from an address that is not in its allowFrom (403, got " + std::to_string(put.status) + ")");
}

int main(int argc, char **argv)
{
    if (argc < 2) { std::printf("usage: %s <path of open5gs-mbsasd> [path of the installed mbsasd.yaml]\n", argv[0]); return 2; }
    const std::string daemon(argv[1]);
    char dir[] = "/tmp/mbsasd-XXXXXX";
    if (!mkdtemp(dir)) { std::printf("mkdtemp failed\n"); return 2; }
    g_dir = dir;
    curl_global_init(CURL_GLOBAL_DEFAULT);

    objects_that_are_published_are_served_with_byte_ranges(daemon);
    a_client_that_may_not_publish_is_refused(daemon);
    a_session_may_be_created_by_the_first_publication_when_that_is_set(daemon);
    objects_are_fetched_from_the_mbstf_endpoint_for_the_listed_sessions(daemon);

    const unsigned p = freePort();
    a_file_that_cannot_be_used_stops_the_daemon(daemon, configuration(p, "  sessions:\n    - " + SESSION + "\n"), "mbsasd needs ingest or pull", "bad-nothing-to-serve");
    a_file_that_cannot_be_used_stops_the_daemon(daemon, configuration(p, "  ingest:\n    allowFrom: 127.0.0.1\n"), "mbsasd needs sessions", "bad-no-sessions");
    a_file_that_cannot_be_used_stops_the_daemon(daemon, "logger:\n  level: info\nglobal:\nmbsasd:\n  port: 8889\n  createSessionsOnPush: true\n  ingest:\n    allowFrom: 127.0.0.1\n", "mbsasd.addr is needed", "bad-no-addr");
    a_file_that_cannot_be_used_stops_the_daemon(daemon, "logger:\n  level: info\nglobal:\nmbsasd:\n  addr: example.org\n  createSessionsOnPush: true\n  ingest:\n    allowFrom: 127.0.0.1\n", "not an IP address", "bad-addr");
    a_file_that_cannot_be_used_stops_the_daemon(daemon, configuration(p, "  createSessionsOnPush: true\n  ingest: {}\n"), "mbsasd.ingest needs allowFrom", "bad-ingest");
    a_file_that_cannot_be_used_stops_the_daemon(daemon, configuration(p, "  createSessionsOnPush: true\n  pull:\n    origin: ftp://example.org/\n"), "mbsasd.pull.origin", "bad-pull");

    if (argc > 2) the_installed_example_starts(daemon, argv[2]);

    curl_global_cleanup();
    std::filesystem::remove_all(g_dir);
    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
