/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: the streaming data of a Packet Distribution Session protected with SRTP, test of the daemon
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Case 07e4c5643a83 (the MBSTF protects the data of a Distribution Session with the MTK), the streaming half in the daemon: starts the real open5gs-mbstfd (its path is the first argument) with
 * mbstf.objectProtection, gives it a Packet Distribution Session in proxy mode, sends RTP and RTCP packets to its ingest and reads the IP packets that it sends into the tunnel to the MB-UPF. The
 * UDP payloads that come out are SRTP and SRTCP packets that the receiver of SrtpTestSupport.hh (made from the specifications, sharing nothing with the MBSTF) verifies and decrypts to the packets
 * that were sent; a datagram that is not RTP is sent as it was. With a master salt that the operator gives, and with the MTK that the MBSTF makes (whose MIKEY message the MBSF reads from the
 * carrier, where the key and the salt of SRTP are), and without a master salt, where the streaming data is not protected.
 *
 * TS 33.246 V19.0.0 clause 6.6.2.1: "When it is required to protect MBMS streaming data SRTP (Secure Real-time Transport Protocol) as defined in RFC 3711 [11] shall be used."
 *
 * TS 33.246 V19.0.0 clause 6.6.2.1: "MTK shall be used as the master key in SRTP key derivation to derive the SRTP session keys as defined in section 4.3 of RFC 3711 [11]."
 *
 * TS 33.246 V19.0.0 clause 6.6.2.1: "The form of MKI shall be a concatenation of MSK ID and MTK ID, i.e. MKI = (MSK ID || MTK ID)."
 *
 * TS 33.246 V19.0.0 clause 6.4.5.3: "A 112 bit salt shall be added to the KEMAC payload in addition to the MTK."
 *
 * The master salt of SRTP is the operator's (mbstf.objectProtection.salt): TS 33.246 has it come with the MTK in the MIKEY message and the MBSTF is given the MTK by its configuration. The
 * R of the RCC transform is mbstf.objectProtection.srtpRocRate, 1 by default, the value that RFC 4771 gives when none is signalled.
 */

#include <poll.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <regex>
#include <thread>

#include "ApiDaemonSupport.hh"
#include "MikeyTestSupport.hh"
#include "SrtpTestSupport.hh"

using namespace apitest;
using srtptest::Bytes;

static const std::string ID = "5c0c3b52-1a8e-4a63-8e44-0b7f0f2f6c12";
static const unsigned FLOW_PORT = 5000;

static const char *const KEYS = "  objectProtection:\n"
                                "    keyDomainId: 130062\n"
                                "    mskId: 00010002\n"
                                "    mtkId: 7\n"
                                "    mikeyRand: 909192939495969798999a9b9c9d9e9f\n";
static const char *const STATIC_MTK = "    mtk: 000102030405060708090a0b0c0d0e0f\n    csbId: 16909060\n";
static const char *const SALT = "    salt: 808182838485868788898a8b8c8d\n";
static const char *const GENERATED = "    msk: 202122232425262728292a2b2c2d2e2f\n";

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

static std::string packetSession(unsigned source_port, unsigned tunnel_port)
{
    return R"({"distSession": {"distSessionId": ")" + ID + R"(", "distSessionState": "ACTIVE",
        "mbUpfTunAddr": {"ipv4Addr": "127.0.0.7", "portNumber": )" + std::to_string(tunnel_port) + R"(}, "mbr": "10 Mbps",
        "upTrafficFlowInfo": {"transportSessionId": 1001, "srcIpAddr": {"ipv4Addr": "127.0.0.7"},
                              "destIpAddr": {"ipv4Addr": "232.0.0.1"}, "portNumber": )" + std::to_string(FLOW_PORT) + R"(},
        "pktDistributionData": {"pktDistributionOperatingMode": "PACKET_PROXY", "pktIngestMethod": "UNICAST",
                                "mbStfIngestAddr": {"afEgressTunAddr": {"ipv4Addr": "127.0.0.1", "portNumber": )" + std::to_string(source_port) + R"(}}}}})";
}

static bool listenAddress(const std::string &body, struct sockaddr_in &to)
{
    std::smatch listen;
    const bool found = std::regex_search(body, listen, std::regex("\"mbStfListenAddr\"\\s*:\\s*\\{[^}]*\"ipv4Addr\"\\s*:\\s*\"([0-9.]+)\"[^}]*\"portNumber\"\\s*:\\s*([0-9]+)")) ||
                       std::regex_search(body, listen, std::regex("\"mbStfListenAddr\"\\s*:\\s*\\{[^}]*\"portNumber\"\\s*:\\s*([0-9]+)[^}]*\"ipv4Addr\"\\s*:\\s*\"([0-9.]+)\""));
    if (!found) return false;
    const bool address_first = std::string(listen[1]).find('.') != std::string::npos;
    const std::string address = address_first ? std::string(listen[1]) : std::string(listen[2]);
    const unsigned port = static_cast<unsigned>(std::stoul(address_first ? std::string(listen[2]) : std::string(listen[1])));
    to = {};
    to.sin_family = AF_INET;
    to.sin_port = htons(port);
    inet_pton(AF_INET, address.c_str(), &to.sin_addr);
    return true;
}

static std::vector<Bytes> drain(int tunnel, std::chrono::milliseconds quiet)
{
    std::vector<Bytes> packets;
    for (;;) {
        struct pollfd p = {tunnel, POLLIN, 0};
        if (poll(&p, 1, static_cast<int>(quiet.count())) <= 0) break;
        Bytes buffer(65536);
        const ssize_t got = recv(tunnel, buffer.data(), buffer.size(), 0);
        if (got <= 0) break;
        buffer.resize(static_cast<size_t>(got));
        packets.push_back(std::move(buffer));
    }
    return packets;
}

/* The UDP payload of an IPv4 packet that carries UDP to the port of the flow. */
static std::optional<Bytes> udpPayload(const Bytes &packet)
{
    if (packet.size() < 28 || (packet[0] >> 4) != 4 || packet[9] != 17) return std::nullopt;
    const size_t header = static_cast<size_t>(packet[0] & 0x0f) * 4;
    if (header + 8 > packet.size()) return std::nullopt;
    const unsigned port = (static_cast<unsigned>(packet[header + 2]) << 8) | packet[header + 3];
    if (port != FLOW_PORT) return std::nullopt;
    return Bytes(packet.begin() + static_cast<long>(header) + 8, packet.end());
}

struct Run {
    bool created = false;
    std::string mikey;                 // what the carrier gave, when asked
    long mikeyStatus = 0;
    std::vector<Bytes> sent;           // the datagrams that were sent to the ingest
    std::vector<Bytes> out;            // the UDP payloads that came out at the flow's port
};

static std::vector<Bytes> datagramsToSend()
{
    std::vector<Bytes> sent;
    for (uint16_t seq = 65532; seq != 6; seq++) sent.push_back(srtptest::rtpPacket(seq, 0x11223344, 40 + seq % 7));
    sent.push_back(srtptest::rtcpPacket(0x11223344));
    sent.push_back(srtptest::rtpPacket(100, 0x55667788, 20));
    sent.push_back(srtptest::rtcpPacket(0x11223344));
    sent.push_back({0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12});   // not RTP: a STUN message
    return sent;
}

static Run run(const std::string &daemon_path, const std::string &settings, const std::string &name, bool ask_for_mikey)
{
    Run result;
    unsigned source_port = 0, tunnel_port = 0;
    const int source = udpSocket("127.0.0.1", source_port);
    const int tunnel = udpSocket("127.0.0.7", tunnel_port);
    const unsigned api_port = freePort();
    Daemon running(daemon_path, configuration(api_port, settings), name);
    const std::string url = base(api_port);
    waitForDaemon(url);
    const Reply created = request("POST", url, packetSession(source_port, tunnel_port));
    struct sockaddr_in to{};
    result.created = created.status == 201 && listenAddress(created.body, to);
    if (result.created) {
        if (ask_for_mikey) {
            const Reply mikey = request("GET", url + "/" + ID + "/in-band-metadata");
            result.mikeyStatus = mikey.status;
            result.mikey = mikey.body;
        }
        for (int i = 0; i < 60; i++) {
            const Reply state = request("GET", url + "/" + ID);
            if (state.status == 200 && state.body.find("\"ACTIVE\"") != std::string::npos) break;
            std::this_thread::sleep_for(250ms);
        }
        std::this_thread::sleep_for(700ms);
        result.sent = datagramsToSend();
        for (const Bytes &datagram : result.sent) {
            const ssize_t n = sendto(source, datagram.data(), datagram.size(), 0, reinterpret_cast<struct sockaddr *>(&to), sizeof(to));
            (void)n;
            std::this_thread::sleep_for(5ms);
        }
        for (const Bytes &packet : drain(tunnel, 1500ms)) {
            if (const auto payload = udpPayload(packet)) result.out.push_back(*payload);
        }
    }
    close(source);
    close(tunnel);
    return result;
}

/* The datagrams that came out are those that went in, in order, each protected or as it was, which the receiver of the test says. */
static void checkProtected(const Run &r, const Bytes &key, const Bytes &salt, uint16_t rate, const std::string &what)
{
    const Bytes mki = {0x00, 0x01, 0x00, 0x02, 0x00, 0x07};
    srtptest::Receiver receiver(key, salt, mki, rate);
    check(r.out.size() == r.sent.size(), what + ": every datagram that was sent comes out (" + std::to_string(r.out.size()) + " of " + std::to_string(r.sent.size()) + ")");
    bool rtp_ok = true, rtcp_ok = true, not_clear = true, stun_ok = true;
    size_t rtp = 0, rtcp = 0;
    uint32_t last_index = 0;
    for (size_t i = 0; i < std::min(r.out.size(), r.sent.size()); i++) {
        const Bytes &plain = r.sent[i], &wire = r.out[i];
        if (plain.size() >= 12 && plain[1] >= 200 && plain[1] <= 207) {
            rtcp++;
            const auto opened = receiver.rtcp(wire);
            rtcp_ok = rtcp_ok && opened.ok && opened.plain == plain;
            not_clear = not_clear && wire.size() > 8 && !std::equal(plain.begin() + 8, plain.end(), wire.begin() + 8);
            if (opened.ok && rtcp > 1 && opened.roc <= last_index) rtcp_ok = false;   // the SRTCP index grows
            if (opened.ok) last_index = opened.roc;
        } else if (plain.size() >= 12 && (plain[0] >> 6) == 2) {
            rtp++;
            const auto opened = receiver.rtp(wire);
            rtp_ok = rtp_ok && opened.ok && opened.plain == plain;
            if (!opened.ok) std::printf("      datagram %zu: %s\n", i, opened.why.c_str());
            not_clear = not_clear && wire.size() > plain.size() && !std::equal(plain.begin() + 12, plain.end(), wire.begin() + 12);
        } else {
            stun_ok = stun_ok && wire == plain;
        }
    }
    check(rtp > 0 && rtp_ok, what + ": the RTP packets are SRTP packets that verify (MKI, MAC, ROC across the wrap of the sequence number) and decrypt to the packets that were sent");
    check(rtcp > 0 && rtcp_ok, what + ": the RTCP packets are SRTCP packets that verify and decrypt, with an index that grows");
    check(not_clear, what + ": no payload is in the clear");
    check(stun_ok, what + ": a datagram that is not RTP is sent as it was");
}

int main(int argc, char **argv)
{
    if (argc < 2) { std::printf("usage: %s <path of open5gs-mbstfd>\n", argv[0]); return 2; }
    const std::string daemon_path(argv[1]);
    if (!makeTestDirectory("/tmp/mbstf-srtp-XXXXXX")) { std::printf("mkdtemp failed\n"); return 2; }
    curl_global_init(CURL_GLOBAL_DEFAULT);

    const Bytes key = srtptest::sequence(16, 0), salt = srtptest::fromHex("808182838485868788898a8b8c8d");

    /* the MTK and the salt of the operator */
    {
        const Run r = run(daemon_path, std::string(KEYS) + STATIC_MTK + SALT, "static", false);
        check(r.created, "a Packet Distribution Session in the state ACTIVE is created");
        checkProtected(r, key, salt, 1, "with an MTK and a salt");
    }

    /* the R of the RCC transform */
    {
        const Run r = run(daemon_path, std::string(KEYS) + STATIC_MTK + SALT + "    srtpRocRate: 4\n", "rate", false);
        checkProtected(r, key, salt, 4, "with srtpRocRate of 4");
    }

    /* the MTK that the MBSTF made: the MBSF reads the MTK and the salt from the message of the carrier, and that is the key of the SRTP packets */
    {
        const Run r = run(daemon_path, std::string(KEYS) + GENERATED, "generated", true);
        check(r.mikeyStatus == 200, "the MIKEY message of the MTK that the MBSTF made is given for the Packet Distribution Session (200, got " + std::to_string(r.mikeyStatus) + ")");
        const Bytes msk = srtptest::fromHex("202122232425262728292a2b2c2d2e2f"), rand = srtptest::fromHex("909192939495969798999a9b9c9d9e9f");
        const auto d = miketest::decode(Bytes(r.mikey.begin(), r.mikey.end()), msk, rand);
        check(d.ok, "it opens with the MSK and the MIKEY-RAND of the settings (" + d.why + ")");
        check(d.ok && d.keyType == 3 && d.salt && d.salt->size() == 14 && d.key.size() == 16, "the key is a TEK with its salt, the MTK of 16 octets and the 112 bit salt, as clause 6.4.5.3 has it for a streaming service");
        check(d.ok && d.keyDomainId == srtptest::fromHex("130062") && d.mskId == 0x00010002 && d.mtkId == 7, "and names the Key Domain ID, the MSK ID and the MTK ID of the settings");
        if (d.ok && d.salt) checkProtected(r, d.key, *d.salt, 1, "with the MTK that the MBSTF made");
    }

    /* an MTK with no salt: SRTP has no master salt, so the streaming data is sent as it is */
    {
        const Run r = run(daemon_path, std::string(KEYS) + STATIC_MTK, "nosalt", true);
        bool as_sent = r.out.size() == r.sent.size();
        for (size_t i = 0; as_sent && i < r.out.size(); i++) as_sent = r.out[i] == r.sent[i];
        check(as_sent, "without a salt the datagrams are sent as they were");
        check(r.mikeyStatus == 404, "and the MBSTF has no MIKEY message to give for an MTK that it did not make (404, got " + std::to_string(r.mikeyStatus) + ")");
    }

    /* no protection set */
    {
        const Run r = run(daemon_path, "", "none", true);
        bool as_sent = r.out.size() == r.sent.size();
        for (size_t i = 0; as_sent && i < r.out.size(); i++) as_sent = r.out[i] == r.sent[i];
        check(as_sent, "without mbstf.objectProtection the datagrams are sent as they were");
        check(r.mikeyStatus == 404, "and there is no MIKEY message to give (404, got " + std::to_string(r.mikeyStatus) + ")");
    }

    curl_global_cleanup();
    std::filesystem::remove_all(g_dir);
    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
