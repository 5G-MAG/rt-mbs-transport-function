/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: the Application Service Entry Point of a segment stream, one and with its content type, test of the daemon
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Case 17de911b5185 (ProjectTrackers #280, MBSTF requirements): starts the real open5gs-mbstfd (its path is the first argument) and shows what the MBSTF does with the
 * Application Service Entry Point of a Distribution Session of the segment streaming operating mode.
 *
 * TS 26.502 V19.6.0 clause 6.1: “For both object acquisition methods, the MBS Distribution Session parameters (see table 4.5.6-2) shall cite a single Application Service Entry Point URL of each type in Object acquisition identifiers (see NOTE 2) and the content type of each one shall be explicitly indicated.”
 *
 * TS 26.517 V19.3.0 clause 5.1.1: “When multiple Application Service Entry Point documents are referenced by the same Distribution Session Description (not permitted in this release), an MBS Client shall select only one on the basis of a distinct MIME content type indicated in the Application Service Description object.”
 *
 * TS 26.502 V19.6.0 clause 4.5.6: “Each identifier may be accompanied by a content type which, when the identifier is an Application Service Entry Point locator, shall be present (see also table 4.5.8-2).”
 *
 * Reading, recorded as an assumption. The Nmbstf-distsession API carries the identifiers as a list of URIs (objAcquisitionIdsPull of TS 29.581 V19.3.0 clause 6.1.6.2.5) and has no
 * attribute for a content type, so the content type of an entry point that is "explicitly indicated" is the Content-Type of the object, the one the origin sends with the pulled object
 * or the pushing client sends with the pushed one. The MBSTF takes it from there and does not guess one from the name or the content: an object with no Content-Type is refused. A single
 * entry point "of each type" is read with the release of TS 26.517, which has no more than one entry point for a session in this release: a second identifier is refused.
 *
 * What the test shows: two identifiers for a segment stream are refused with 400 (and one is taken); a pushed object that carries no Content-Type is refused with 400 and one that
 * carries it is taken; a pulled object whose origin sends no Content-Type is not ingested, and the log of the MBSTF says why.
 */

#include <poll.h>

#include <atomic>

#include "ApiDaemonSupport.hh"

using namespace apitest;

/* The origin of a pulled object: it answers every request with an object of a few octets, with the Content-Type given or none. */
class Origin {
public:
    explicit Origin(const std::string &content_type) : m_contentType(content_type)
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
            const ssize_t got = read(fd, buffer, sizeof(buffer));
            if (got <= 0) { close(fd); continue; }
            m_requests++;
            const std::string body = "#EXTM3U\n";
            const std::string type = m_contentType.empty() ? std::string() : "Content-Type: " + m_contentType + "\r\n";
            const std::string reply = "HTTP/1.1 200 OK\r\n" + type + "Content-Length: " + std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
            const ssize_t written = write(fd, reply.data(), reply.size());
            (void)written;
            close(fd);
        }
    }

    std::string m_contentType;
    unsigned m_port = 0;
    std::atomic_bool m_stop{false};
    std::atomic_int m_requests{0};
    int m_listener = -1;
    std::thread m_thread;
};

/* A segment stream that pulls from \p origin_port the identifiers given, in the state given. */
static std::string pullSession(const std::string &id, const std::string &state, unsigned origin_port, const std::string &identifiers)
{
    return R"({"distSession": {"distSessionId": ")" + id + R"(", "distSessionState": ")" + state + R"(",
        "mbUpfTunAddr": {"ipv4Addr": "127.0.0.7", "portNumber": 5678}, "mbr": "10 Mbps",
        "upTrafficFlowInfo": {"transportSessionId": 1001, "srcIpAddr": {"ipv4Addr": "127.0.0.7"},
                              "destIpAddr": {"ipv4Addr": "232.0.0.1"}, "portNumber": 5000},
        "objDistributionData": {"objDistributionOperatingMode": "STREAMING", "objAcquisitionMethod": "PULL",
                                "objIngestBaseUrl": "http://127.0.0.1:)" + std::to_string(origin_port) + R"(/live/",
                                "objAcquisitionIdsPull": [)" + identifiers + R"(]}}})";
}

/* An object manifest of one object, whose locator no origin answers: the push is what is tested, not the fetch of the object. */
static const std::string MANIFEST = R"({"objects":[{"locator":"http://127.0.0.1:1/object.bin"}]})";

static std::string pushSession(const std::string &id)
{
    return R"({"distSession": {"distSessionId": ")" + id + R"(", "distSessionState": "INACTIVE",
        "mbUpfTunAddr": {"ipv4Addr": "127.0.0.7", "portNumber": 5678}, "mbr": "10 Mbps",
        "upTrafficFlowInfo": {"transportSessionId": 1002, "srcIpAddr": {"ipv4Addr": "127.0.0.7"},
                              "destIpAddr": {"ipv4Addr": "232.0.0.2"}, "portNumber": 5000},
        "objDistributionData": {"objDistributionOperatingMode": "COLLECTION", "objAcquisitionMethod": "PUSH",
                                "objAcquisitionIdPush": "/manifest.json", "objDistributionBaseUrl": "http://127.0.0.2/"}}})";
}

static bool waitForLog(const Daemon &daemon, const std::string &text, std::chrono::milliseconds time)
{
    const auto until = std::chrono::steady_clock::now() + time;
    while (std::chrono::steady_clock::now() < until) {
        if (daemon.log().find(text) != std::string::npos) return true;
        std::this_thread::sleep_for(200ms);
    }
    return false;
}

int main(int argc, char **argv)
{
    if (argc < 2) { std::printf("usage: %s <path of open5gs-mbstfd>\n", argv[0]); return 2; }
    const std::string daemon_path(argv[1]);
    if (!makeTestDirectory("/tmp/mbstf-entry-point-XXXXXX")) { std::printf("mkdtemp failed\n"); return 2; }
    curl_global_init(CURL_GLOBAL_DEFAULT);

    /* one entry point, not two */
    {
        const unsigned api_port = freePort();
        Daemon running(daemon_path, configuration(api_port, ""), "identifiers");
        const std::string url = base(api_port);
        waitForDaemon(url);
        const Reply two = request("POST", url, pullSession("3f5c2c1a-7d1e-4b57-9c53-0a1b2c3d4e5f", "INACTIVE", 9, R"("master.m3u8", "manifest.mpd")"));
        check(two.answered && two.status == 400, "a segment stream with two Application Service Entry Points is refused with 400 (got " + std::to_string(two.status) + ")");
        check(causeIs(two, "MANDATORY_IE_INCORRECT") && two.body.find("exactly one item") != std::string::npos, "with the cause MANDATORY_IE_INCORRECT and the reason: exactly one item");
        const Reply one = request("POST", url, pullSession("4a6d3d2b-8e2f-4c68-8d64-1b2c3d4e5f60", "INACTIVE", 9, R"("master.m3u8")"));
        check(one.answered && one.status == 201, "a segment stream with one is created (201, got " + std::to_string(one.status) + ")");
    }

    /* a pushed entry point carries its Content-Type */
    {
        const unsigned api_port = freePort();
        Daemon running(daemon_path, configuration(api_port, ""), "push");
        const std::string url = base(api_port);
        waitForDaemon(url);
        const Reply created = request("POST", url, pushSession("5b7e4e3c-9f3a-4d79-9e75-2c3d4e5f6071"));
        std::smatch found;
        const bool have_url = created.status == 201 && std::regex_search(created.body, found, std::regex(R"re("objIngestBaseUrl":\s*"([^"]+)")re"));
        check(have_url, "a Distribution Session with the push-based object acquisition method is created and names its object ingest base URL");
        if (have_url) {
            const std::string ingest = found[1];
            const Reply none = request("PUT", ingest + "manifest.json", MANIFEST, {}, "", false);
            check(none.answered && none.status == 400, "an object pushed with no Content-Type is refused with 400 (got " + std::to_string(none.status) + ")");
            const Reply typed = request("PUT", ingest + "manifest.json", MANIFEST, {}, "application/3gpp-mbs-object-manifest+json", false);
            check(typed.answered && typed.status == 200, "the same object pushed with its Content-Type is taken (200, got " + std::to_string(typed.status) + (typed.status == 200 ? "" : ": " + typed.body) + ")");
        }
    }

    /* a pulled entry point has its Content-Type from the origin */
    {
        Origin untyped("");
        const unsigned api_port = freePort();
        Daemon running(daemon_path, configuration(api_port, ""), "pull-untyped");
        const std::string url = base(api_port);
        waitForDaemon(url);
        const Reply created = request("POST", url, pullSession("6c8f5f4d-a04b-4e8a-8f86-3d4e5f607182", "ACTIVE", untyped.port(), R"("master.m3u8")"));
        check(created.answered && created.status == 201, "a segment stream in the state ACTIVE is created (201, got " + std::to_string(created.status) + ")");
        check(waitForLog(running, "the origin sent no Content-Type", 20s), "an entry point that the origin sends with no Content-Type is not ingested, and the log says that the origin sent none");
        check(untyped.requests() >= 1, "the MBSTF fetched the entry point from the origin");
    }
    {
        Origin typed("application/vnd.apple.mpegurl");
        const unsigned api_port = freePort();
        Daemon running(daemon_path, configuration(api_port, ""), "pull-typed");
        const std::string url = base(api_port);
        waitForDaemon(url);
        const Reply created = request("POST", url, pullSession("7d9a6a5e-b15c-4f9b-9a97-4e5f60718293", "ACTIVE", typed.port(), R"("master.m3u8")"));
        check(created.answered && created.status == 201, "a segment stream in the state ACTIVE is created (201, got " + std::to_string(created.status) + ")");
        const auto until = std::chrono::steady_clock::now() + 10s;
        while (typed.requests() < 1 && std::chrono::steady_clock::now() < until) std::this_thread::sleep_for(200ms);
        std::this_thread::sleep_for(1s);
        check(typed.requests() >= 1, "the MBSTF fetched the entry point from the origin");
        check(running.log().find("the origin sent no Content-Type") == std::string::npos, "an entry point that the origin sends with its Content-Type is not refused for the lack of one");
    }

    curl_global_cleanup();
    std::filesystem::remove_all(g_dir);
    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
