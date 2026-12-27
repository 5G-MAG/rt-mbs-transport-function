/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: push-based ingest at the MBS AS of the MBSTF (MBS-12), test of the daemon
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Case f03a40022abb (ProjectTrackers #481), the MBS AS half: the MBS AS server of the MBSTF takes the objects that an MBSTF publishes to it.
 * Starts the real open5gs-mbstfd (its path is the first argument) with mbstf.mbsAs, publishes objects to it with PUT and POST over HTTP, and reads
 * them back as a client of the MBS AS does.
 *
 * TS 26.502 V19.6.0 clause 4.3.4: “the MBS AS may be configured separately for each MBS Distribution Session to ingest content from the MBSTF via reference point MBS-12 by one of the two following methods:”
 *
 * TS 26.502 V19.6.0 clause 4.3.4: “Push-based ingest at reference point MBS-12: The MBSTF publishes one or more objects to the MBS AS.”
 *
 * TS 26.502 V19.6.0 clause 4.3.4: “The MBS AS may be deployed as a standalone entity, or its functions may be co-located with other Network Functions such as the MBSTF”
 *
 * The ingest endpoint of the MBS AS is at {base URL}/{Distribution Session id}/{path of the object}, the place where the object is then served. It is
 * not there unless mbstf.mbsAsIngest is configured (a PUT or POST is answered 405, as before), and then only for the client addresses of its allowFrom
 * list, which has to be given: any other client is answered 403. A new object is answered 201 and the replacement of one 204; the media type is the
 * Content-Type of the request, and the entity tag is that of an ETag field of the request when it has one. A request that carries a Content-Range is
 * refused with 400, one longer than the octets that a session may keep with 413. The setting stops the daemon at start when it has no allowFrom or an
 * allowFrom that is not a list of addresses or prefixes, or when there is no MBS AS (mbstf.mbsAs) to take the objects.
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

static void objects_that_are_published_are_served(const std::string &daemon)
{
    const unsigned as_port = freePort();
    Daemon running(daemon, mbsAsConfiguration(freePort(), as_port, "  mbsAsIngest:\n    allowFrom:\n      - 127.0.0.0/8\n"), "ingest");
    check(awaitMbsAs(as_port), "the MBS AS is running");
    const std::string base = asUrl(as_port) + "/" + SESSION;

    const Reply created = request("PUT", base + "/video/seg1.m4s", "0123456789", {"Content-Type: video/iso.segment"});
    check(created.status == 201, "a PUT of a new object is answered 201");
    if (created.status != 201) std::printf("      status %ld\n", created.status);
    const Reply fetched = request("GET", base + "/video/seg1.m4s");
    check(fetched.status == 200 && fetched.body == "0123456789", "the object that was published is served at the same URL");
    check(fetched.header("content-type") == "video/iso.segment", "it is served with the media type of the publication");
    check(!fetched.header("last-modified").empty(), "it is served with a Last-Modified");
    const Reply ranged = request("GET", base + "/video/seg1.m4s", "", {"Range: bytes=2-4"});
    check(ranged.status == 206 && ranged.body == "234" && ranged.header("content-range") == "bytes 2-4/10", "a byte range of it is served");
    const Reply head = request("HEAD", base + "/video/seg1.m4s");
    check(head.status == 200 && head.header("content-length") == "10", "a HEAD request is answered with its length");

    const Reply replaced = request("PUT", base + "/video/seg1.m4s", "abcdef", {"Content-Type: video/iso.segment"});
    check(replaced.status == 204, "a PUT of an object that is held is answered 204");
    const Reply again = request("GET", base + "/video/seg1.m4s");
    check(again.status == 200 && again.body == "abcdef", "the object that replaced it is served");

    const Reply posted = request("POST", base + "/info.txt", "posted", {"Content-Type: text/plain"});
    check(posted.status == 201, "a POST of a new object is answered 201");
    const Reply read = request("GET", base + "/info.txt");
    check(read.status == 200 && read.body == "posted" && read.header("content-type") == "text/plain", "an object that was posted is served");

    const Reply tagged = request("PUT", base + "/tagged.bin", "0123456789", {"Content-Type: application/octet-stream", "ETag: \"file-etag-1\""});
    check(tagged.status == 201, "a PUT with an ETag field is answered 201");
    const Reply tag_read = request("GET", base + "/tagged.bin");
    check(tag_read.header("etag") == "\"file-etag-1\"", "the object is served with the entity tag that it was published with");
    const Reply matching = request("GET", base + "/tagged.bin", "", {"Range: bytes=0-3", "If-Match: \"file-etag-1\""});
    check(matching.status == 206 && matching.body == "0123", "a byte range with that entity tag in If-Match is served");
    const Reply other = request("GET", base + "/tagged.bin", "", {"Range: bytes=0-3", "If-Match: \"another\""});
    check(other.status == 412, "a byte range with another entity tag in If-Match is answered 412");

    const Reply partial = request("PUT", base + "/partial.bin", "xx", {"Content-Range: bytes 0-1/10"});
    check(partial.status == 400, "a PUT with a Content-Range is refused with 400");
    check(request("GET", base + "/partial.bin").status == 404, "nothing was kept of it");
    check(request("PUT", asUrl(as_port) + "/" + SESSION, "x").status == 404, "a PUT to a URL that has no path after the session is refused with 404");
    const Reply deleted = request("DELETE", base + "/info.txt");
    check(deleted.status == 405 && deleted.header("allow").find("PUT") != std::string::npos && deleted.header("allow").find("GET") != std::string::npos,
          "a DELETE is answered 405 with the methods that are allowed, PUT among them");
    check(request("GET", base + "/info.txt").status == 200, "the object that the DELETE named is still served");
}

static void an_object_beyond_the_octet_limit_is_refused(const std::string &daemon)
{
    const unsigned as_port = freePort();
    Daemon running(daemon, mbsAsConfiguration(freePort(), as_port, "  repairMaxOctetsPerSession: 100\n  mbsAsIngest:\n    allowFrom:\n      - 127.0.0.1\n"), "limit");
    check(awaitMbsAs(as_port), "limit: the MBS AS is running");
    const std::string base = asUrl(as_port) + "/" + SESSION;
    check(request("PUT", base + "/small.bin", std::string(50, 'a')).status == 201, "an object within the octet limit of a session is kept");
    check(request("PUT", base + "/large.bin", std::string(200, 'b')).status == 413, "an object beyond the octet limit of a session is refused with 413");
    check(request("GET", base + "/large.bin").status == 404, "nothing was kept of it");
}

static void a_client_that_is_not_listed_is_refused(const std::string &daemon)
{
    const unsigned as_port = freePort();
    Daemon running(daemon, mbsAsConfiguration(freePort(), as_port, "  mbsAsIngest:\n    allowFrom:\n      - 10.0.0.0/8\n      - 192.0.2.7\n"), "refused");
    check(awaitMbsAs(as_port), "refused: the MBS AS is running");
    const std::string base = asUrl(as_port) + "/" + SESSION;
    check(request("PUT", base + "/a.bin", "data").status == 403, "a PUT from an address that is not in allowFrom is refused with 403");
    check(request("POST", base + "/b.bin", "data").status == 403, "a POST from an address that is not in allowFrom is refused with 403");
    check(request("GET", base + "/a.bin").status == 404, "nothing was kept of it");
}

static void without_the_setting_a_publication_is_not_accepted(const std::string &daemon)
{
    const unsigned as_port = freePort();
    Daemon running(daemon, mbsAsConfiguration(freePort(), as_port, ""), "off");
    check(awaitMbsAs(as_port), "off: the MBS AS is running");
    const std::string base = asUrl(as_port) + "/" + SESSION;
    const Reply put = request("PUT", base + "/a.bin", "data");
    check(put.status == 405 && put.header("allow") == "GET, HEAD", "no mbsAsIngest: a PUT is answered 405 and only GET and HEAD are allowed");
    check(request("POST", base + "/a.bin", "data").status == 405, "no mbsAsIngest: a POST is answered 405");
    check(request("GET", base + "/a.bin").status == 404, "no mbsAsIngest: nothing was kept");
}

/* A setting that cannot be used stops the daemon at start rather than leaving an endpoint that anybody can write to. */
static void a_setting_that_cannot_be_used_stops_the_daemon(const std::string &daemon, const std::string &extra, bool with_mbs_as, const std::string &what)
{
    const unsigned api_port = freePort();
    const unsigned as_port = freePort();
    Daemon running(daemon, with_mbs_as ? mbsAsConfiguration(api_port, as_port, extra) : configuration(api_port, extra), "bad");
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
    char dir[] = "/tmp/mbstf-mbs-as-ingest-XXXXXX";
    if (!mkdtemp(dir)) { std::printf("mkdtemp failed\n"); return 2; }
    g_dir = dir;
    curl_global_init(CURL_GLOBAL_DEFAULT);

    objects_that_are_published_are_served(daemon);
    an_object_beyond_the_octet_limit_is_refused(daemon);
    a_client_that_is_not_listed_is_refused(daemon);
    without_the_setting_a_publication_is_not_accepted(daemon);
    a_setting_that_cannot_be_used_stops_the_daemon(daemon, "  mbsAsIngest:\n    allowFrom:\n      - 127.0.0.1\n", false, "mbsAsIngest with no mbsAs");
    a_setting_that_cannot_be_used_stops_the_daemon(daemon, "  mbsAsIngest:\n    allowFrom: []\n", true, "mbsAsIngest with an empty allowFrom");
    a_setting_that_cannot_be_used_stops_the_daemon(daemon, "  mbsAsIngest:\n    other: 1\n", true, "mbsAsIngest with no allowFrom");
    a_setting_that_cannot_be_used_stops_the_daemon(daemon, "  mbsAsIngest:\n    allowFrom:\n      - not-an-address\n", true, "allowFrom that is not an address");
    a_setting_that_cannot_be_used_stops_the_daemon(daemon, "  mbsAsIngest:\n    allowFrom:\n      - 10.0.0.0/33\n", true, "allowFrom with a prefix that is too long");

    curl_global_cleanup();
    std::filesystem::remove_all(g_dir);
    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
