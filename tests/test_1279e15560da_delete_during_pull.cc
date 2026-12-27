/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: deleting a Distribution Session while the pull of its objects is waiting for the origin, test of the daemon
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Case 1279e15560da (Distribution Session control in the MBSTF). The test of the 502 INBOUND_SERVER_ERROR of that case (test_1279e15560da_inbound_server_errors.cc) found that the
 * answer to a DELETE of a Distribution Session came late, or after the 30 seconds of the client, when the origin of the objects was slow: the MBSTF waited for the transfer that its
 * pull had in flight before it let the session go. A producer that is slow to answer a DELETE keeps the consumer waiting for a release that the MBSTF could do at once.
 *
 * TS 29.581 V19.3.0 clause 5.2.2.4.1: “On success, the MBSTF shall delete the MBS distribution session and return a "204 No Content" response.”
 *
 * This test starts the real open5gs-mbstfd (its path is the first argument), points a segment stream at an origin that accepts the connection of the pull and never answers, makes the
 * session ACTIVE so that the pull is in flight, and deletes it: the answer is 204 and it comes in a time that is much shorter than the 10 seconds that the pull waits for the origin
 * (the origin holds the connection for longer than that). The session is then gone (404), the daemon goes on to answer, and a second session, made and deleted in the same way, has the
 * same answers, so what is released is what the pull of the first held and not a state that stays in the daemon.
 */

#include <poll.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <thread>
#include <vector>

#include "ApiDaemonSupport.hh"

using namespace apitest;

/* A server that accepts the connections and does not answer them. */
class SilentOrigin {
public:
    SilentOrigin()
    {
        m_listener = socket(AF_INET, SOCK_STREAM, 0);
        int on = 1;
        setsockopt(m_listener, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
        struct sockaddr_in a{};
        a.sin_family = AF_INET;
        inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
        bind(m_listener, reinterpret_cast<struct sockaddr *>(&a), sizeof(a));
        listen(m_listener, 16);
        socklen_t len = sizeof(a);
        getsockname(m_listener, reinterpret_cast<struct sockaddr *>(&a), &len);
        m_port = ntohs(a.sin_port);
        m_thread = std::thread([this] { serve(); });
    }
    ~SilentOrigin()
    {
        m_stop = true;
        m_thread.join();
        for (const int fd : m_held) close(fd);
        close(m_listener);
    }
    unsigned port() const { return m_port; }
    int connections() const { return m_connections; }

private:
    void serve()
    {
        while (!m_stop) {
            struct pollfd listener = {m_listener, POLLIN, 0};
            if (poll(&listener, 1, 100) <= 0) continue;
            const int fd = accept(m_listener, nullptr, nullptr);
            if (fd < 0) continue;
            m_held.push_back(fd);
            m_connections++;
        }
    }

    unsigned m_port = 0;
    std::atomic_bool m_stop{false};
    std::atomic_int m_connections{0};
    int m_listener = -1;
    std::vector<int> m_held;
    std::thread m_thread;
};

static std::string pullSession(const std::string &id, unsigned origin_port)
{
    return R"({"distSession": {"distSessionId": ")" + id + R"(", "distSessionState": "INACTIVE",
        "mbUpfTunAddr": {"ipv4Addr": "127.0.0.7", "portNumber": 5678}, "mbr": "10 Mbps",
        "upTrafficFlowInfo": {"transportSessionId": 1001, "srcIpAddr": {"ipv4Addr": "127.0.0.7"},
                              "destIpAddr": {"ipv4Addr": "232.0.0.1"}, "portNumber": 5000},
        "objDistributionData": {"objDistributionOperatingMode": "STREAMING", "objAcquisitionMethod": "PULL",
                                "objIngestBaseUrl": "http://127.0.0.1:)" + std::to_string(origin_port) + R"(/live/",
                                "objAcquisitionIdsPull": ["master.m3u8"]}}})";
}

int main(int argc, char **argv)
{
    if (argc < 2) { std::printf("usage: %s <path of open5gs-mbstfd>\n", argv[0]); return 2; }
    const std::string daemon_path(argv[1]);
    if (!makeTestDirectory("/tmp/mbstf-delete-pull-XXXXXX")) { std::printf("mkdtemp failed\n"); return 2; }
    curl_global_init(CURL_GLOBAL_DEFAULT);

    SilentOrigin origin;
    const unsigned api_port = freePort();
    Daemon running(daemon_path, configuration(api_port, ""), "delete-pull");
    const std::string url = base(api_port);
    waitForDaemon(url);

    for (const std::string id : {"4a6d3d2b-8e2f-4c68-8d64-1b2c3d4e5f61", "4a6d3d2b-8e2f-4c68-8d64-1b2c3d4e5f62"}) {
        const std::string what = "session " + id.substr(id.size() - 1) + ": ";
        const int before = origin.connections();
        const Reply created = request("POST", url, pullSession(id, origin.port()));
        check(created.answered && created.status == 201, what + "a segment stream that pulls from the origin is created (201, got " + std::to_string(created.status) + ")");
        const Reply activate = request("PATCH", url + "/" + id, R"([{"op":"replace","path":"/distSessionState","value":"ACTIVE"}])", {}, "application/json-patch+json");
        check(activate.answered && activate.status == 200, what + "it is made ACTIVE (200, got " + std::to_string(activate.status) + ")");
        for (int i = 0; i < 40 && origin.connections() == before; i++) std::this_thread::sleep_for(250ms);
        check(origin.connections() > before, what + "the pull is in flight: the origin got its connection and does not answer it");

        const auto start = std::chrono::steady_clock::now();
        const Reply released = request("DELETE", url + "/" + id);
        const auto took = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count();
        check(released.answered && released.status == 204, what + "the delete is answered 204 (got " + std::to_string(released.status) + ")");
        check(took < 4000, what + "and does not wait for the pull that is in flight (" + std::to_string(took) + " ms, the pull waits 10 s for the origin)");
        const Reply gone = request("GET", url + "/" + id);
        check(gone.answered && gone.status == 404, what + "the session is gone (404, got " + std::to_string(gone.status) + ")");
    }

    curl_global_cleanup();
    std::filesystem::remove_all(g_dir);
    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
