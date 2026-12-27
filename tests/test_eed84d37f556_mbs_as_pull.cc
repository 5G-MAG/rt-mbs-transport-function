/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: pull-based ingest by the MBS AS (MBS-12), test of the daemon
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Case eed84d37f556 (ProjectTrackers #481), the MBS AS half: the MBS AS server of the MBSTF behaves as a reverse proxy that fetches the objects it is
 * asked for from an endpoint of the MBSTF, and caches them.
 * Starts the real open5gs-mbstfd (its path is the first argument) with mbstf.mbsAs and mbstf.mbsAsPull, has a stand-in for the endpoint of the MBSTF
 * (an HTTP server of the test) that says what is fetched from it, and asks the MBS AS for objects as a client of the repair does.
 *
 * TS 26.502 V19.6.0 clause 4.3.4: “Pull-based ingest at reference point MBS-12: The MBS AS fetches one or more objects from the MBSTF.”
 *
 * TS 26.502 V19.6.0 clause 4.3.4: “The MBSTF endpoint from which objects are fetched is included in the MBS AS configuration provided at reference point MBS-9.”
 *
 * TS 26.502 V19.6.0 clause 4.3.4: “In this mode of operation, the MBS AS behaves as a reverse proxy and may cache the objects for reasons of scalability and efficiency.”
 *
 * TS 26.502 V19.6.0 clause 4.3.4: “the MBS AS may be configured separately for each MBS Distribution Session to ingest content from the MBSTF via reference point MBS-12 by one of the two following methods:”
 *
 * The configuration of the MBS AS at MBS-9 is left undefined by the specification, so mbstf.mbsAsPull is where this MBS AS has the endpoint: an
 * origin for every Distribution Session (the object is fetched from {origin}/{Distribution Session id}/{path}, which is the layout of an MBS AS server
 * of the MBSTF), and sessions that have an endpoint of their own (baseUrl, the Object repair exposure base URL that the MBSTF gave for the session,
 * which ends with the id of the session, followed by the path). An object that the MBS AS does not hold is fetched from there, once, and kept as any
 * object is kept (retention and octet limit), so that the next request is not passed on; what the MBSTF answers is the object (its ETag, Content-Type
 * and Last-Modified are kept) when it is 200, 404 when it is 404, 504 when it does not answer within timeoutSeconds (default 10) and 502 for anything
 * else. A request whose path could leave the endpoint of the session (a segment that is a dot or two dots, written as such or percent-encoded, or a backslash) is not passed on.
 * Without mbstf.mbsAsPull nothing is fetched. A setting that cannot be used (no mbsAs, no origin or session, a URL that is not http or https,
 * a timeout that is not a positive number) stops the daemon at start.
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
                     bool http2 = false, bool path_as_is = false)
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
    if (path_as_is) curl_easy_setopt(curl, CURLOPT_PATH_AS_IS, 1L);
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


static const std::string SESSION = "3e3dc3fb-0677-42a3-86c6-bc44e3544b01";
static const std::string OTHER_SESSION = "3e3dc3fb-0677-42a3-86c6-bc44e3544b02";


/* What the stand-in endpoint of the MBSTF answers for a request target. */
struct Item {
    std::string body;
    std::string etag;
    std::string type = "application/octet-stream";
    int status = 200;
    int delay_ms = 0;
};

/* A stand-in for the endpoint of the MBSTF that the MBS AS fetches from: an HTTP server that answers what it is told to and counts the requests it gets
 * for each target. Each connection is served on a thread of its own, so a slow answer does not hold the others up. */
class StandInMbstf {
public:
    StandInMbstf()
    {
        m_fd = socket(AF_INET, SOCK_STREAM, 0);
        const int on = 1;
        setsockopt(m_fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
        struct sockaddr_in a{};
        a.sin_family = AF_INET;
        inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
        bind(m_fd, reinterpret_cast<struct sockaddr *>(&a), sizeof(a));
        listen(m_fd, 16);
        socklen_t len = sizeof(a);
        getsockname(m_fd, reinterpret_cast<struct sockaddr *>(&a), &len);
        m_port = ntohs(a.sin_port);
        m_thread = std::thread([this] { serve(); });
    }
    StandInMbstf(const StandInMbstf &) = delete;
    StandInMbstf &operator=(const StandInMbstf &) = delete;
    ~StandInMbstf()
    {
        m_stop = true;
        m_thread.join();
        for (auto &worker : m_workers) worker.join();
        close(m_fd);
    }

    unsigned port() const { return m_port; }
    std::string base() const { return "http://127.0.0.1:" + std::to_string(m_port); }

    void set(const std::string &target, const Item &item)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_items[target] = item;
    }
    /* How many requests there were for \p target, or for any target when it is empty. */
    int hits(const std::string &target = "") const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (target.empty()) {
            int total = 0;
            for (const auto &entry : m_hits) total += entry.second;
            return total;
        }
        const auto it = m_hits.find(target);
        return it == m_hits.end() ? 0 : it->second;
    }

private:
    void serve()
    {
        while (!m_stop) {
            struct pollfd p{m_fd, POLLIN, 0};
            if (poll(&p, 1, 100) <= 0) continue;
            const int fd = accept(m_fd, nullptr, nullptr);
            if (fd < 0) continue;
            m_workers.emplace_back([this, fd] { handle(fd); close(fd); });
        }
    }

    void handle(int fd)
    {
        struct timeval timeout{2, 0};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
        std::string data;
        char buffer[4096];
        while (data.find("\r\n\r\n") == std::string::npos) {
            const ssize_t n = recv(fd, buffer, sizeof(buffer), 0);
            if (n <= 0) return;
            data.append(buffer, static_cast<std::size_t>(n));
        }
        std::istringstream line(data.substr(0, data.find("\r\n")));
        std::string method, target, version;
        line >> method >> target >> version;
        Item item;
        item.status = 404;
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_hits[target]++;
            const auto it = m_items.find(target);
            if (it != m_items.end()) item = it->second;
        }
        if (item.delay_ms > 0) std::this_thread::sleep_for(std::chrono::milliseconds(item.delay_ms));
        const std::string reason = item.status == 200 ? "OK" : "Other";
        std::string answer = "HTTP/1.1 " + std::to_string(item.status) + " " + reason + "\r\nContent-Length: " + std::to_string(item.body.size()) +
                             "\r\nContent-Type: " + item.type + "\r\nLast-Modified: Wed, 21 Oct 2015 07:28:00 GMT\r\n";
        if (!item.etag.empty()) answer += "ETag: " + item.etag + "\r\n";
        answer += "Connection: close\r\n\r\n";
        if (method != "HEAD") answer += item.body;
        send(fd, answer.data(), answer.size(), MSG_NOSIGNAL);
    }

    int m_fd = -1;
    unsigned m_port = 0;
    std::atomic<bool> m_stop{false};
    std::thread m_thread;
    std::vector<std::thread> m_workers;
    mutable std::mutex m_mutex;
    std::map<std::string, Item> m_items;
    std::map<std::string, int> m_hits;
};

static std::string asUrl(unsigned as_port) { return "http://127.0.0.1:" + std::to_string(as_port); }

static std::string mbsAsConfiguration(unsigned api_port, unsigned as_port, const std::string &extra)
{
    return configuration(api_port, "  mbsAs:\n    - addr: 127.0.0.1\n      port: " + std::to_string(as_port) + "\n" + extra);
}

/* Waits until the MBS AS answers. */
static bool awaitMbsAs(unsigned as_port)
{
    for (int attempt = 0; attempt < 100; attempt++) {
        if (request("GET", asUrl(as_port) + "/" + SESSION + "/probe").answered) return true;
        std::this_thread::sleep_for(200ms);
    }
    return false;
}

static void objects_are_fetched_once_and_served_from_the_cache(const std::string &daemon)
{
    StandInMbstf mbstf;
    Item object;
    object.body = "ABCDEFGHIJ";
    object.etag = "\"origin-1\"";
    object.type = "video/iso.segment";
    mbstf.set("/" + SESSION + "/dir/a.bin", object);
    Item slow;
    slow.body = "slow object";
    slow.delay_ms = 2000;
    mbstf.set("/" + SESSION + "/slow.bin", slow);
    Item broken;
    broken.status = 500;
    mbstf.set("/" + SESSION + "/broken.bin", broken);
    Item own;
    own.body = "own endpoint";
    mbstf.set("/ingested/" + OTHER_SESSION + "/b.bin", own);
    mbstf.set("/escaped", object);

    const unsigned as_port = freePort();
    Daemon running(daemon, mbsAsConfiguration(freePort(), as_port,
                   "  mbsAsPull:\n    origin: " + mbstf.base() + "/\n    timeoutSeconds: 1\n    sessions:\n"
                   "      - distSessionId: " + OTHER_SESSION + "\n        baseUrl: " + mbstf.base() + "/ingested/" + OTHER_SESSION + "\n"), "pull");
    check(awaitMbsAs(as_port), "the MBS AS is running");
    const std::string base = asUrl(as_port) + "/" + SESSION;
    const std::string target = "/" + SESSION + "/dir/a.bin";

    const Reply first = request("GET", base + "/dir/a.bin");
    check(first.status == 200 && first.body == "ABCDEFGHIJ", "an object that the MBS AS does not hold is fetched from the MBSTF and served");
    if (first.status != 200) std::printf("      status %ld\n", first.status);
    check(first.header("etag") == "\"origin-1\"" && first.header("content-type") == "video/iso.segment",
          "it is served with the entity tag and the media type that the MBSTF gave it");
    check(first.header("last-modified") == "Wed, 21 Oct 2015 07:28:00 GMT", "it is served with the Last-Modified that the MBSTF gave it");
    check(mbstf.hits(target) == 1, "the MBSTF was asked once, at the path of the session and the object");

    Item changed = object;
    changed.body = "0123456789";
    changed.etag = "\"origin-2\"";
    mbstf.set(target, changed);
    const Reply second = request("GET", base + "/dir/a.bin");
    check(second.status == 200 && second.body == "ABCDEFGHIJ" && second.header("etag") == "\"origin-1\"", "the next request is served from the cache");
    check(mbstf.hits(target) == 1, "the MBSTF was not asked again");
    const Reply ranged = request("GET", base + "/dir/a.bin", "", {"Range: bytes=2-4", "If-Match: \"origin-1\""});
    check(ranged.status == 206 && ranged.body == "CDE" && ranged.header("content-range") == "bytes 2-4/10", "a byte range with the entity tag of the MBSTF in If-Match is served");
    const Reply head = request("HEAD", base + "/dir/a.bin");
    check(head.status == 200 && head.header("content-length") == "10", "a HEAD request is answered from the cache");
    check(mbstf.hits(target) == 1, "none of them reached the MBSTF");

    check(request("GET", base + "/absent.bin").status == 404, "an object that the MBSTF does not have is answered 404");
    check(request("GET", base + "/broken.bin").status == 502, "an object that the MBSTF answers with an error is answered 502");
    const auto before = std::chrono::steady_clock::now();
    const Reply timed_out = request("GET", base + "/slow.bin");
    check(timed_out.status == 504, "an object that the MBSTF does not answer within the timeout is answered 504");
    check(std::chrono::steady_clock::now() - before < 1900ms, "the MBS AS gave up at the timeout, not when the MBSTF answered");

    const Reply session_own = request("GET", asUrl(as_port) + "/" + OTHER_SESSION + "/b.bin");
    check(session_own.status == 200 && session_own.body == "own endpoint", "a session with an endpoint of its own is fetched from it, followed by the path");

    const int hits_before = mbstf.hits();
    const Reply up = request("GET", base + "/../escaped", "", {}, false, true);
    check(up.status == 404 && mbstf.hits() == hits_before, "a path with a double-dot segment is not passed on");
    check(request("GET", base + "/%2e%2e/escaped").status == 404 && mbstf.hits() == hits_before, "a path with an encoded dot is not passed on");

    /* what is passed on is a URL again: the octets that the request had percent-encoded are encoded in it */
    Item spaced;
    spaced.body = "with a space";
    mbstf.set("/" + SESSION + "/with%20space.bin", spaced);
    const Reply with_space = request("GET", base + "/with%20space.bin");
    check(with_space.status == 200 && with_space.body == "with a space", "a path with an encoded space is fetched with the space encoded");
    Item percent;
    percent.body = "with a percent";
    mbstf.set("/" + SESSION + "/50%25.bin", percent);
    const Reply with_percent = request("GET", base + "/50%25.bin");
    check(with_percent.status == 200 && with_percent.body == "with a percent", "a path with an encoded percent sign is fetched with it encoded");
}

static void one_fetch_serves_the_requests_that_come_while_it_runs(const std::string &daemon)
{
    StandInMbstf mbstf;
    Item quick;
    quick.body = "quick";
    mbstf.set("/" + SESSION + "/quick.bin", quick);
    Item slow;
    slow.body = "slow object";
    slow.delay_ms = 1500;
    mbstf.set("/" + SESSION + "/slow.bin", slow);

    const unsigned as_port = freePort();
    Daemon running(daemon, mbsAsConfiguration(freePort(), as_port, "  mbsAsPull:\n    origin: " + mbstf.base() + "\n"), "concurrent");
    check(awaitMbsAs(as_port), "concurrent: the MBS AS is running");
    const std::string base = asUrl(as_port) + "/" + SESSION;
    check(request("GET", base + "/quick.bin").body == "quick", "concurrent: an object is fetched and cached");

    std::vector<Reply> replies(4);
    std::vector<std::thread> clients;
    for (std::size_t i = 0; i < replies.size(); i++) clients.emplace_back([&, i] { replies[i] = request("GET", base + "/slow.bin"); });
    std::this_thread::sleep_for(300ms);
    const auto start = std::chrono::steady_clock::now();
    const Reply meanwhile = request("GET", base + "/quick.bin");
    const auto took = std::chrono::steady_clock::now() - start;
    check(meanwhile.status == 200 && took < 1000ms, "an object that is cached is served while another is being fetched");
    for (auto &client : clients) client.join();
    bool all = true;
    for (const auto &reply : replies) all = all && reply.status == 200 && reply.body == "slow object";
    check(all, "the requests for an object that is being fetched are all answered with it");
    check(mbstf.hits("/" + SESSION + "/slow.bin") == 1, "the object was fetched once for all of them");
}

static void sessions_that_are_not_named_are_not_fetched(const std::string &daemon)
{
    StandInMbstf mbstf;
    Item object;
    object.body = "named";
    mbstf.set("/base/" + SESSION + "/x.bin", object);
    mbstf.set("/base/" + OTHER_SESSION + "/x.bin", object);

    const unsigned as_port = freePort();
    Daemon running(daemon, mbsAsConfiguration(freePort(), as_port,
                   "  mbsAsPull:\n    sessions:\n      - distSessionId: " + SESSION + "\n        baseUrl: " + mbstf.base() + "/base/" + SESSION + "\n"), "named");
    check(awaitMbsAs(as_port), "named: the MBS AS is running");
    check(request("GET", asUrl(as_port) + "/" + SESSION + "/x.bin").body == "named", "named: the session that has an endpoint is fetched");
    check(request("GET", asUrl(as_port) + "/" + OTHER_SESSION + "/x.bin").status == 404 && mbstf.hits("/base/" + OTHER_SESSION + "/x.bin") == 0,
          "named: a session that has none, and no origin for all, is not fetched");
}

static void an_endpoint_that_is_not_there_is_answered_502(const std::string &daemon)
{
    const unsigned as_port = freePort();
    Daemon running(daemon, mbsAsConfiguration(freePort(), as_port, "  mbsAsPull:\n    origin: http://127.0.0.1:" + std::to_string(freePort()) + "\n"), "down");
    check(awaitMbsAs(as_port), "down: the MBS AS is running");
    check(request("GET", asUrl(as_port) + "/" + SESSION + "/x.bin").status == 502, "an MBSTF that cannot be reached is answered with 502");
}

static void without_the_setting_nothing_is_fetched(const std::string &daemon)
{
    StandInMbstf mbstf;
    Item object;
    object.body = "never";
    mbstf.set("/" + SESSION + "/x.bin", object);
    const unsigned as_port = freePort();
    Daemon running(daemon, mbsAsConfiguration(freePort(), as_port, ""), "off");
    check(awaitMbsAs(as_port), "off: the MBS AS is running");
    check(request("GET", asUrl(as_port) + "/" + SESSION + "/x.bin").status == 404 && mbstf.hits() == 0, "no mbsAsPull: an object that is not held is answered 404");
}

/* A setting that cannot be used stops the daemon at start rather than serving from an endpoint that is not the one that was meant. */
static void a_setting_that_cannot_be_used_stops_the_daemon(const std::string &daemon, const std::string &extra, bool with_mbs_as, const std::string &what)
{
    const unsigned api_port = freePort();
    Daemon running(daemon, with_mbs_as ? mbsAsConfiguration(api_port, freePort(), extra) : configuration(api_port, extra), "bad");
    bool started = false;
    for (int attempt = 0; attempt < 15 && !started; attempt++) {
        std::this_thread::sleep_for(200ms);
        started = request("GET", collectionUrl(api_port) + "/" + SESSION, "", {}, true).answered;
    }
    check(!started, what + ": the daemon does not start");
}

int main(int argc, char **argv)
{
    if (argc < 2) { std::printf("usage: %s <path of open5gs-mbstfd>\n", argv[0]); return 2; }
    const std::string daemon(argv[1]);
    char dir[] = "/tmp/mbstf-mbs-as-pull-XXXXXX";
    if (!mkdtemp(dir)) { std::printf("mkdtemp failed\n"); return 2; }
    g_dir = dir;
    curl_global_init(CURL_GLOBAL_DEFAULT);

    objects_are_fetched_once_and_served_from_the_cache(daemon);
    one_fetch_serves_the_requests_that_come_while_it_runs(daemon);
    sessions_that_are_not_named_are_not_fetched(daemon);
    an_endpoint_that_is_not_there_is_answered_502(daemon);
    without_the_setting_nothing_is_fetched(daemon);
    a_setting_that_cannot_be_used_stops_the_daemon(daemon, "  mbsAsPull:\n    origin: http://127.0.0.1:9\n", false, "mbsAsPull with no mbsAs");
    a_setting_that_cannot_be_used_stops_the_daemon(daemon, "  mbsAsPull:\n    timeoutSeconds: 5\n", true, "mbsAsPull with no origin and no session");
    a_setting_that_cannot_be_used_stops_the_daemon(daemon, "  mbsAsPull:\n    origin: not a url\n", true, "an origin that is not a URL");
    a_setting_that_cannot_be_used_stops_the_daemon(daemon, "  mbsAsPull:\n    origin: ftp://127.0.0.1/objects\n", true, "an origin that is not http or https");
    a_setting_that_cannot_be_used_stops_the_daemon(daemon, "  mbsAsPull:\n    origin: http://127.0.0.1:9\n    timeoutSeconds: 0\n", true, "a timeout of zero");
    a_setting_that_cannot_be_used_stops_the_daemon(daemon, "  mbsAsPull:\n    sessions:\n      - distSessionId: " + SESSION + "\n", true, "a session with no baseUrl");
    a_setting_that_cannot_be_used_stops_the_daemon(daemon, "  mbsAsPull:\n    sessions:\n      - baseUrl: http://127.0.0.1:9/x\n", true, "a session with no distSessionId");

    curl_global_cleanup();
    std::filesystem::remove_all(g_dir);
    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
