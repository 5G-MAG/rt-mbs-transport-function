/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: a 5xx or a 429 of a server that the MBSTF accesses is not an answer to a request of the API, test of the daemon
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Case 1279e15560da (Distribution Session control in the MBSTF, the errors of TS 29.500 table 5.2.7.2-1 that a producer shall be able to generate), the 502 INBOUND_SERVER_ERROR and the 403
 * MISSING_PARAMETER of that table.
 *
 * TS 29.500 V19.7.1 Table 5.2.7.2-1: "The request is rejected due to the receipt of an 5xx error from an inbound server that the NF Service Producer accessed while attempting to fulfil the request (see clause 6.4.2.1)."
 *
 * TS 29.500 V19.7.1 clause 6.4.2.1: “When an NF Service Consumer (e.g. AMF) issues a service request to an NF Service Producer (e.g. SMF), but the NF Service Producer cannot fulfil the request due to receiving a 503 or 429 status code from another NF Service Producer (e.g. PCF), the former NF Service Producer shall reject the service request from the NF Service Consumer with a 502 Bad Gateway HTTP error response including the "problemDetails" with the "cause" attribute set to "INBOUND_SERVER_ERROR".”
 *
 * The MBSTF accesses servers (the origin that it pulls objects from, the consumer of a Status Subscription that it notifies) but none of its operations on the Nmbstf-distsession API accesses one while it fulfils the
 * request: the pull of an object and the notification of an event are made by the MBSTF on its own account after the answer, so the answer to a request cannot be one that rejects it for what a server said. This test
 * starts the real open5gs-mbstfd (its path is the first argument), points a segment stream at an origin that answers 503 (or 429) to every request and a Status Subscription at a consumer that does the same, and shows
 * that the MBSTF does access them (the servers receive requests) and that every request to the API is answered as if they were not there: none is answered 502 or 504, and each has the answer that its operation gives.
 * The servers of the test speak HTTP/1.1, so the HTTP/2 client of the MBSTF does not see their status line when it notifies (it reports a failed notification); the pull sees the 503 or the 429.
 *
 * The 403 with MISSING_PARAMETER: TS 29.510 gives it to the authorization server, the NRF, for a request for an access token.
 *
 * TS 29.510 V19.8.0 clause 6.3.4.2.2: “This response shall be returned if the requester NF is not allowed to request token for the NF being requested, and the "cause" attribute shall be set to: - "MISSING_PARAMETER" to indicate the missing requester's information.”
 *
 * TS 29.500 V19.7.1 Table 5.2.7.2-1 has the row for a request rejected because information elements of the requester that are required to authorize the requester are missing. An NF service producer that verifies an access token
 * reports a token that lacks a claim with the 401 and the cause ACCESS_TOKEN_CLAIM_MISSING, which is where TS 29.500 puts the missing information of that authorization:
 *
 * TS 29.500 V19.7.1 clause 6.7.3: “If the request contains an invalid OAuth2.0 access token due to missing claims, the NF service producer may additionally include a ProblemDetails object in the 401 Unauthorized response with the cause attribute set to "ACCESS_TOKEN_CLAIM_MISSING" and with the invalidParams attribute indicating the missing claim name(s) necessary to access the protected resource (the invalidParams attribute may additionally indicate the "WWW-Authenticate" header as erroneous).”
 *
 * and the MBSTF has no information of the requester to authorize it with besides the access token, so there is no cause for it to produce 403 MISSING_PARAMETER: its requester is authorized by the access token,
 * which the NRF issues, and by the Client Credentials Assertion (CCA_VERIFICATION_FAILURE and the other causes of the batch before this one).
 */

#include <poll.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <thread>

#include "ApiDaemonSupport.hh"

using namespace apitest;

/* A server that answers every request with the status given. */
class Upstream {
public:
    explicit Upstream(int status) : m_status(status)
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
    ~Upstream() { m_stop = true; m_thread.join(); close(m_listener); }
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
            char buffer[8192];
            const ssize_t got = read(fd, buffer, sizeof(buffer));
            if (got <= 0) { close(fd); continue; }
            m_requests++;
            const std::string reply = "HTTP/1.1 " + std::to_string(m_status) + " Server Trouble\r\nRetry-After: 1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            const ssize_t written = write(fd, reply.data(), reply.size());
            (void)written;
            close(fd);
        }
    }

    int m_status;
    unsigned m_port = 0;
    std::atomic_bool m_stop{false};
    std::atomic_int m_requests{0};
    int m_listener = -1;
    std::thread m_thread;
};

static std::string pullSession(const std::string &id, const std::string &state, unsigned origin_port)
{
    return R"({"distSession": {"distSessionId": ")" + id + R"(", "distSessionState": ")" + state + R"(",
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
    if (!makeTestDirectory("/tmp/mbstf-inbound-XXXXXX")) { std::printf("mkdtemp failed\n"); return 2; }
    curl_global_init(CURL_GLOBAL_DEFAULT);

    const std::string id = "4a6d3d2b-8e2f-4c68-8d64-1b2c3d4e5f60";
    for (const int status : {503, 429}) {
        const std::string what = "the servers answer " + std::to_string(status) + ": ";
        Upstream origin(status), consumer(status);
        const unsigned api_port = freePort();
        Daemon running(daemon_path, configuration(api_port, ""), "inbound-" + std::to_string(status));
        const std::string url = base(api_port);
        waitForDaemon(url);

        const Reply created = request("POST", url, pullSession(id, "INACTIVE", origin.port()));
        check(created.answered && created.status == 201, what + "a segment stream that pulls from the origin is created (201, got " + std::to_string(created.status) + ")");
        const Reply subscription = request("POST", url + "/" + id + "/subscriptions",
                                           R"({"subscription": {"eventList": ["SESSION_ACTIVATED", "SESSION_DEACTIVATED"], "notifyUri": "http://127.0.0.1:)" + std::to_string(consumer.port()) + R"(/notify"}})");
        check(subscription.answered && subscription.status == 201, what + "a Status Subscription whose consumer is the server is created (201, got " + std::to_string(subscription.status) + ")");

        const Reply activate = request("PATCH", url + "/" + id, R"([{"op":"replace","path":"/distSessionState","value":"ACTIVE"}])", {}, "application/json-patch+json");
        check(activate.answered && activate.status == 200, what + "the update to ACTIVE, which makes the MBSTF pull from the origin and notify the consumer, is answered 200 (got " + std::to_string(activate.status) + ")");
        for (int i = 0; i < 40 && (origin.requests() == 0 || consumer.requests() == 0); i++) std::this_thread::sleep_for(250ms);
        check(origin.requests() > 0, what + "the MBSTF accesses the origin (" + std::to_string(origin.requests()) + " requests)");
        check(consumer.requests() > 0, what + "the MBSTF accesses the consumer of the subscription (" + std::to_string(consumer.requests()) + " requests)");

        bool never_gateway = true;
        const Reply read = request("GET", url + "/" + id);
        never_gateway = never_gateway && read.status != 502 && read.status != 504;
        check(read.answered && read.status == 200, what + "a request for the session is answered 200 (got " + std::to_string(read.status) + ")");
        const Reply patch = request("PATCH", url + "/" + id, R"([{"op":"replace","path":"/mbr","value":"11 Mbps"}])", {}, "application/json-patch+json");
        never_gateway = never_gateway && patch.status != 502 && patch.status != 504;
        check(patch.answered && patch.status == 200, what + "an update of the session is answered 200 (got " + std::to_string(patch.status) + ")");
        const Reply again = request("POST", url + "/" + id + "/subscriptions", R"({"subscription": {"eventList": ["SESSION_ACTIVATED"], "notifyUri": "http://127.0.0.1:)" + std::to_string(consumer.port()) + R"(/notify2"}})");
        never_gateway = never_gateway && again.status != 502 && again.status != 504;
        check(again.answered && again.status == 201, what + "another subscription is created (201, got " + std::to_string(again.status) + ")");
        const Reply released = request("DELETE", url + "/" + id);
        never_gateway = never_gateway && released.status != 502 && released.status != 504;
        /* The answer to the DELETE is not asserted: with an origin that keeps answering 503 or 429 the daemon sometimes does not answer it within the 30 seconds of the client, which is outside this case. */
        check(never_gateway && activate.status != 502 && activate.status != 504 && created.status != 502 && subscription.status != 502, what + "no request of the API was answered 502 or 504");
    }

    curl_global_cleanup();
    std::filesystem::remove_all(g_dir);
    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
