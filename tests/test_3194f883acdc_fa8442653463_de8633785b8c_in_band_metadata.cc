/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: metadata units sent in-band in the FLUTE session, test of the daemon
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Cases 3194f883acdc, fa8442653463 and de8633785b8c (ProjectTrackers #300, broadcast/multicast repair): starts the real open5gs-mbstfd (its path is the first argument), gives it an
 * ACTIVE Distribution Session of the Object Distribution Method whose MB-UPF tunnel ends at a socket of the test, and shows that a metadata unit that is handed to the MBSTF at
 * POST .../dist-sessions/{distSessionRef}/in-band-metadata is sent as a file in the FLUTE session: the FDT Instance names it (Content-Location, Content-Type) and its octets
 * follow. A newer version of the Session Description with an extended end time, and an updated Associated Delivery Procedure Description, are sent in that way.
 *
 * TS 26.346 V19.3.0 clause 9.3.7.3: “If this conflicts with the session end time limit of the Session Description then a new version of the Session Description shall be sent with an updated (extended) session end time.”
 *
 * TS 26.346 V19.3.0 clause 9.3.7.3: “This shall be sent in-band of that download session.”
 *
 * TS 26.346 V19.3.0 clause 9.3.7.3: “The delivery method's Associated Delivery Procedures Description (see clause 9.5) may be updated and the new version transmitted in-band with the download session so that currently active client back-off timers are reset, thus minimizing additional client requests until after the broadcast/multicast repair session.”
 *
 * How a metadata unit travels in-band, TS 26.346 V19.3.0 clause 5.2.2.1: “Metadata fragments may be updated in-band with an MBMS User Service session while an MBMS User Service session is active.”
 *
 * TS 26.346 V19.3.0 clause 5.2.2.3: “An associated delivery procedure description may be delivered on a dedicated announcement channel and updated on a dedicated announcement channel as well as in-band with an MBMS download session.”
 *
 * The MIKEY message that carries an MTK (case 07e4c5643a83, the part that is the MBSTF's: it sends the message the key function gives it) goes the same way:
 *
 * TS 33.246 V19.0.0 clause 6.3.3.2.1: “In the download case the MIKEY message carrying the MTK shall be delivered over the same FLUTE stream as the object to be downloaded to the UE (see TS 26.346 [13]).”
 *
 * TS 33.246 V19.0.0 clause 6.3.3.2.1: “The mime-type of the object carrying the MIKEY message shall be the IANA-registered type for MIKEY.”
 *
 * The resource has POST (the MBSTF is given a unit) and GET (the MBSF reads the MIKEY message of the MTK that the MBSTF made, case 07e4c5643a83, test_07e4c5643a83_mtk_generation.cc), so the
 * method that this test uses for a method that the resource does not have is DELETE, and the Allow header lists both:
 *
 * TS 29.500 V19.7.1 clause 5.2.7.2: “If the NF supports the HTTP method for several resources in the API, but not for the target resource of a given HTTP request, the NF shall reject the request with the HTTP status code "405 Method Not Allowed" and shall include in the response an Allow header field containing the supported method(s) for that resource.”
 *
 * The specifications do not say how the MBSTF gets the new version. The sentences of clause 9.3.7.3 do not name the entity that produces the new Session Description or the
 * interface that hands it to the sender, and TS 29.581 V19.3.0 has no attribute for it: DistSession (clause 6.1.6.2.4) and ObjDistributionData (clause 6.1.6.2.5) carry
 * neither a Session Description nor an Associated Delivery Procedure Description, and Table 6.1.3.1-1 lists no resource for one. The MBSTF takes the smallest carrier that
 * needs no new attribute: the POST of the metadata unit as a file, with its Content-Type (the media type of the file), its Content-Location (the URL that identifies the
 * file in the FLUTE session, the URL that the unit has in the announcement, as clause 5.2.2.1 of TS 26.346 has it) and its content. It is answered 204, and 409 when the
 * Distribution Session has no FLUTE session to send it in (it is not ACTIVE, it distributes packets, or it is a carousel, whose transmitter repeats what its manifest lists).
 */

#include <poll.h>

#include "ApiDaemonSupport.hh"

using namespace apitest;

/* A UDP socket on the address given, which gives its port. */
static int udpSocket(const char *address, unsigned &port)
{
    const int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a{};
    a.sin_family = AF_INET;
    inet_pton(AF_INET, address, &a.sin_addr);
    bind(fd, reinterpret_cast<struct sockaddr *>(&a), sizeof(a));
    socklen_t len = sizeof(a);
    getsockname(fd, reinterpret_cast<struct sockaddr *>(&a), &len);
    port = ntohs(a.sin_port);
    return fd;
}

/* Everything that arrives at the socket until nothing has come for the time given, as one string. */
static std::string drain(int fd, std::chrono::milliseconds quiet)
{
    std::string all;
    for (;;) {
        struct pollfd p = {fd, POLLIN, 0};
        if (poll(&p, 1, static_cast<int>(quiet.count())) <= 0) break;
        char buffer[65536];
        const ssize_t got = recv(fd, buffer, sizeof(buffer), 0);
        if (got <= 0) break;
        all.append(buffer, static_cast<size_t>(got));
    }
    return all;
}

static bool has(const std::string &haystack, const std::string &needle) { return haystack.find(needle) != std::string::npos; }

static std::string objectSession(const std::string &id, const std::string &state, unsigned tunnel_port)
{
    return R"({"distSession": {"distSessionId": ")" + id + R"(", "distSessionState": ")" + state + R"(",
        "mbUpfTunAddr": {"ipv4Addr": "127.0.0.7", "portNumber": )" + std::to_string(tunnel_port) + R"(}, "mbr": "10 Mbps",
        "upTrafficFlowInfo": {"transportSessionId": 1001, "srcIpAddr": {"ipv4Addr": "127.0.0.7"},
                              "destIpAddr": {"ipv4Addr": "232.0.0.1"}, "portNumber": 5000},
        "objDistributionData": {"objDistributionOperatingMode": "SINGLE", "objAcquisitionMethod": "PUSH",
                                "objDistributionBaseUrl": "http://127.0.0.2/"}}})";
}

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
        std::this_thread::sleep_for(300ms);
    }
    return false;
}

static const std::string SDP_URL = "http://mbs.example/sessions/42/session.sdp";
static const std::string ADPD_URL = "http://mbs.example/sessions/42/adpd.xml";
static const std::string ADPD_TYPE = "application/mbms-associated-procedure-description+xml";
static const std::string MIKEY_URL = "http://mbs.example/sessions/42/mtk.mikey";

static std::string sdp(const std::string &end_time)
{
    return "v=0\r\no=- 1 1 IN IP4 127.0.0.7\r\ns=MBS Distribution Session\r\nt=3900000000 " + end_time + "\r\nm=application 5000 FLUTE/UDP 0\r\n";
}

int main(int argc, char **argv)
{
    if (argc < 2) { std::printf("usage: %s <path of open5gs-mbstfd>\n", argv[0]); return 2; }
    const std::string daemon_path(argv[1]);
    if (!makeTestDirectory("/tmp/mbstf-in-band-XXXXXX")) { std::printf("mkdtemp failed\n"); return 2; }
    curl_global_init(CURL_GLOBAL_DEFAULT);

    unsigned tunnel_port = 0;
    const int tunnel = udpSocket("127.0.0.7", tunnel_port);
    const unsigned api_port = freePort();
    Daemon running(daemon_path, configuration(api_port, ""), "in-band");
    const std::string url = base(api_port);
    waitForDaemon(url);

    const std::string inactive = "11111111-1111-4111-8111-111111111111", active = "22222222-2222-4222-8222-222222222222";
    {
        const Reply made = request("POST", url, objectSession(inactive, "INACTIVE", tunnel_port));
        check(made.status == 201, "a Distribution Session that is not active is created (got " + std::to_string(made.status) + (made.status == 201 ? "" : ": " + made.body) + ")");
    }
    const std::string in_band = url + "/" + inactive + "/in-band-metadata";

    /* what is refused */
    {
        const Reply not_active = request("POST", in_band, sdp("3900003600"), {"Content-Location: " + SDP_URL}, "application/sdp");
        check(not_active.answered && not_active.status == 409, "a metadata unit for a session that is not ACTIVE has no FLUTE session to go in: 409 (got " + std::to_string(not_active.status) + ")");
        const Reply no_session = request("POST", url + "/33333333-3333-4333-8333-333333333333/in-band-metadata", sdp("3900003600"), {"Content-Location: " + SDP_URL}, "application/sdp");
        check(no_session.answered && no_session.status == 404, "for a session that does not exist: 404 (got " + std::to_string(no_session.status) + ")");
        const Reply wrong_method = request("DELETE", in_band);
        check(wrong_method.answered && wrong_method.status == 405 && wrong_method.header("allow") == "GET, POST", "a method that the resource does not have: 405 with Allow: GET, POST (got " + std::to_string(wrong_method.status) + ", \"" + wrong_method.header("allow") + "\")");
    }
    {
        const Reply made = request("POST", url, objectSession(active, "ACTIVE", tunnel_port));
        check(made.status == 201, "a Distribution Session in the state ACTIVE is created (got " + std::to_string(made.status) + (made.status == 201 ? "" : ": " + made.body) + ")");
    }
    const bool up = waitForState(url, active, "ACTIVE", 30s);
    check(up, "and is ACTIVE");
    const std::string active_in_band = url + "/" + active + "/in-band-metadata";
    if (up) {
        const Reply no_location = request("POST", active_in_band, sdp("3900003600"), {}, "application/sdp");
        check(no_location.answered && no_location.status == 400, "a metadata unit without a Content-Location: 400 (got " + std::to_string(no_location.status) + ")");
        const Reply no_type = request("POST", active_in_band, sdp("3900003600"), {"Content-Location: " + SDP_URL}, "");
        check(no_type.answered && no_type.status == 400, "a metadata unit without a Content-Type: 400 (got " + std::to_string(no_type.status) + ")");
        const Reply no_content = request("POST", active_in_band, "", {"Content-Location: " + SDP_URL, "Content-Type: application/sdp"}, "application/sdp");
        check(no_content.answered && no_content.status == 400, "a metadata unit without content: 400 (got " + std::to_string(no_content.status) + ")");

        drain(tunnel, 500ms);
        const Reply first = request("POST", active_in_band, sdp("3900003600"), {"Content-Location: " + SDP_URL}, "application/sdp");
        check(first.answered && first.status == 204, "a Session Description is sent in-band: 204 (got " + std::to_string(first.status) + ")");
        std::string seen = drain(tunnel, 2s);
        check(has(seen, "Content-Location=\"" + SDP_URL + "\"") && has(seen, "Content-Type=\"application/sdp\""), "the FDT Instance of the FLUTE session names the file with its URL and its media type");
        check(has(seen, "t=3900000000 3900003600"), "and the file follows, with the end time of the session");

        /* the new version, with the session end time extended */
        drain(tunnel, 500ms);
        const Reply second = request("POST", active_in_band, sdp("3900007200"), {"Content-Location: " + SDP_URL}, "application/sdp");
        check(second.answered && second.status == 204, "a new version with an extended end time is sent in-band: 204 (got " + std::to_string(second.status) + ")");
        seen = drain(tunnel, 2s);
        check(has(seen, "Content-Location=\"" + SDP_URL + "\"") && has(seen, "t=3900000000 3900007200"), "the new version is sent in the FLUTE session, under the same URL, with the extended end time");

        /* the updated Associated Delivery Procedure Description */
        drain(tunnel, 500ms);
        const std::string adpd = "<?xml version=\"1.0\"?><associatedProcedureDescription><postFileRepair offsetTime=\"20\" randomTimePeriod=\"300\"/><bmFileRepair sessionDescriptionURI=\"" + SDP_URL + "\"/></associatedProcedureDescription>";
        const Reply third = request("POST", active_in_band, adpd, {"Content-Location: " + ADPD_URL}, ADPD_TYPE);
        check(third.answered && third.status == 204, "an updated Associated Delivery Procedure Description is sent in-band: 204 (got " + std::to_string(third.status) + ")");
        seen = drain(tunnel, 2s);
        check(has(seen, "Content-Location=\"" + ADPD_URL + "\"") && has(seen, "Content-Type=\"" + ADPD_TYPE + "\""), "the FDT Instance names it with its media type");
        check(has(seen, "bmFileRepair"), "and its content follows");

        /* the MIKEY message that carries an MTK: a separate object of the FDT, of the media type that IANA registered for MIKEY */
        drain(tunnel, 500ms);
        const std::string mikey = std::string("\x01\x00\x00\x00", 4) + "MTK-MESSAGE-0001" + std::string("\x00\xff\x7f", 3);
        const Reply fourth = request("POST", active_in_band, mikey, {"Content-Location: " + MIKEY_URL}, "application/mikey");
        check(fourth.answered && fourth.status == 204, "a MIKEY message with an MTK is sent in-band: 204 (got " + std::to_string(fourth.status) + ")");
        seen = drain(tunnel, 2s);
        check(has(seen, "Content-Location=\"" + MIKEY_URL + "\"") && has(seen, "Content-Type=\"application/mikey\""), "the FDT Instance names it with the media type of MIKEY");
        check(has(seen, "MTK-MESSAGE-0001"), "and its octets follow");
    }

    close(tunnel);
    curl_global_cleanup();
    std::filesystem::remove_all(g_dir);
    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
