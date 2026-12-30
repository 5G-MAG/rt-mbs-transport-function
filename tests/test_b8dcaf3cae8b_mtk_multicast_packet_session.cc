/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: the MBSTF multicasts the MIKEY message of the MTK it made in a Packet Distribution Session, test of the daemon
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Case b8dcaf3cae8b (the MBSTF multicasts the MTK it generated), the streaming half: starts the real open5gs-mbstfd (its path is the first argument) with mbstf.objectProtection that gives the
 * MSK and not the MTK, so that the MBSTF makes the MTK, gives it a Packet Distribution Session (proxy mode and forward-only mode) and reads the IP packets that it sends into the tunnel to the
 * MB-UPF. Nothing is asked of the in-band carrier of the MBSF. The MIKEY message is read with the reader of MikeyTestSupport.hh and the SRTP packets with the receiver of SrtpTestSupport.hh,
 * both made from the specifications and sharing nothing with the MBSTF.
 *
 * TS 33.501 V19.7.0 clause W.4.1.2: "When the MBSTF generates a new MTK, the MBSTF shall multicast the MTK and its key ID after protecting it using the MSK as specified in TS 33.246 [102]."
 *
 * TS 33.501 V19.7.0 clause W.4.1.2: "To improve the efficiency of MTK update, the updated MTK is delivered from MBSTF to the UE using MIKEY over UDP as specified in clause 6.3.3.2 in TS 33.246 [102]."
 *
 * TS 33.501 V19.7.0 clause W.4.1.2: "For an inactive MBS session, MBSTF defers the MTK distribution until the session in re-activated."
 *
 * TS 33.246 V19.0.0 clause 6.3.3.2: "The MTK is delivered to the UE using MIKEY over UDP, but the V-bit in the common header shall not be set."
 *
 * TS 33.246 V19.0.0 clause 6.3.3.2.2: "MIKEY messages transporting MTKs shall be sent using the same IP destination address as the RTP traffic. MIKEY messages shall be transported to UDP port number 2269 specified for MIKEY. Reliability of MTK delivery is reached by re-sending MTK messages periodically."
 *
 * TS 33.246 V19.0.0 clause 6.6.2.1: "The form of MKI shall be a concatenation of MSK ID and MTK ID, i.e. MKI = (MSK ID || MTK ID)."
 *
 * TS 26.346 V19.3.0 clause 8.2.2.4: "If MIKEY is FEC protected and encapsulated in source packets, then it is indicated in the security description using the fecProtection element and the destination IP address."
 *
 * In proxy mode the destination address is that of the flow of the session (upTrafficFlowInfo); in forward-only mode the session names none, so it is the destination address of the IP packets that
 * the MBSTF protects with SRTP, learnt from them, and the message is sent to each such address as soon as the first protected packet to it has come in. The MIKEY message is a UDP datagram of its own
 * at port 2269 with the headers of the flow (the source address, and in forward-only mode the source port, TTL and TOS of the packets), not an ADU of the FEC of the flow: the MBSTF has no security
 * description that says it is FEC protected. The messages are sent when the session is activated, again every mtkRepeat seconds, and with the new MTK when mtkLifetime has run out, in which case
 * the SRTP packets that follow carry the MKI of the new MTK.
 */

#include <poll.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <regex>
#include <set>
#include <thread>

#include "ApiDaemonSupport.hh"
#include "MikeyTestSupport.hh"
#include "SrtpTestSupport.hh"

using namespace apitest;
using srtptest::Bytes;

static const std::string ID = "5c0c3b52-1a8e-4a63-8e44-0b7f0f2f6c12";
static const unsigned FLOW_PORT = 5000, MIKEY_PORT = 2269;

static const char *const KEYS = "  objectProtection:\n"
                                "    keyDomainId: 130062\n"
                                "    mskId: 00010002\n"
                                "    mtkId: 7\n"
                                "    mikeyRand: 909192939495969798999a9b9c9d9e9f\n"
                                "    msk: 202122232425262728292a2b2c2d2e2f\n";
static const char *const OPERATORS = "  objectProtection:\n"
                                     "    keyDomainId: 130062\n"
                                     "    mskId: 00010002\n"
                                     "    mtkId: 7\n"
                                     "    mikeyRand: 909192939495969798999a9b9c9d9e9f\n"
                                     "    mtk: 000102030405060708090a0b0c0d0e0f\n"
                                     "    csbId: 16909060\n"
                                     "    salt: 808182838485868788898a8b8c8d\n";
static const Bytes MSK = srtptest::fromHex("202122232425262728292a2b2c2d2e2f");
static const Bytes RAND = srtptest::fromHex("909192939495969798999a9b9c9d9e9f");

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

static std::string packetSession(const char *state, unsigned source_port, unsigned tunnel_port, bool forward)
{
    return R"({"distSession": {"distSessionId": ")" + ID + R"(", "distSessionState": ")" + state + R"(",
        "mbUpfTunAddr": {"ipv4Addr": "127.0.0.7", "portNumber": )" + std::to_string(tunnel_port) + R"(}, "mbr": "10 Mbps",
        )" + (forward ? "" : R"("upTrafficFlowInfo": {"transportSessionId": 1001, "srcIpAddr": {"ipv4Addr": "127.0.0.7"},
                              "destIpAddr": {"ipv4Addr": "232.0.0.1"}, "portNumber": )" + std::to_string(FLOW_PORT) + R"(},)") + R"(
        "pktDistributionData": {"pktDistributionOperatingMode": ")" + (forward ? "PACKET_FORWARD_ONLY" : "PACKET_PROXY") + R"(", "pktIngestMethod": "UNICAST",
                                "mbStfIngestAddr": {"afEgressTunAddr": {"ipv4Addr": "127.0.0.1", "portNumber": )" + std::to_string(source_port) + R"(}}}}})";
}

static bool listenAddress(const std::string &body, struct sockaddr_in &to)
{
    std::smatch listen;
    const bool found = std::regex_search(body, listen, std::regex("\"mbStf(?:ListenAddr|IngressTunAddr)\"\\s*:\\s*\\{[^}]*\"ipv4Addr\"\\s*:\\s*\"([0-9.]+)\"[^}]*\"portNumber\"\\s*:\\s*([0-9]+)")) ||
                       std::regex_search(body, listen, std::regex("\"mbStf(?:ListenAddr|IngressTunAddr)\"\\s*:\\s*\\{[^}]*\"portNumber\"\\s*:\\s*([0-9]+)[^}]*\"ipv4Addr\"\\s*:\\s*\"([0-9.]+)\""));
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

static std::string stateOf(const std::string &url)
{
    const Reply reply = request("GET", url + "/" + ID);
    std::smatch m;
    if (reply.status == 200 && std::regex_search(reply.body, m, std::regex("\"distSessionState\"\\s*:\\s*\"([A-Z_]+)\""))) return m[1];
    return std::string();
}

static bool waitForState(const std::string &url, const std::string &state, std::chrono::milliseconds time)
{
    const auto until = std::chrono::steady_clock::now() + time;
    while (std::chrono::steady_clock::now() < until) {
        if (stateOf(url) == state) return true;
        std::this_thread::sleep_for(300ms);
    }
    return false;
}

/* The datagrams that arrive at the tunnel in the time given. */
static void collect(int tunnel, std::chrono::milliseconds time, std::vector<Bytes> &into)
{
    const auto until = std::chrono::steady_clock::now() + time;
    for (;;) {
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(until - std::chrono::steady_clock::now());
        if (left.count() <= 0) break;
        struct pollfd p = {tunnel, POLLIN, 0};
        if (poll(&p, 1, static_cast<int>(left.count())) <= 0) break;
        Bytes buffer(65536);
        const ssize_t got = recv(tunnel, buffer.data(), buffer.size(), 0);
        if (got <= 0) break;
        buffer.resize(static_cast<size_t>(got));
        into.push_back(std::move(buffer));
    }
}

/* An IPv4 packet of one UDP datagram as the tunnel gets it. */
struct Seen {
    Bytes whole;
    std::string src, dst;
    unsigned srcPort = 0, dstPort = 0;
    Bytes payload;
};

static std::string dotted(const Bytes &p, size_t at) { return std::to_string(p[at]) + "." + std::to_string(p[at + 1]) + "." + std::to_string(p[at + 2]) + "." + std::to_string(p[at + 3]); }

static std::optional<Seen> parse(const Bytes &p)
{
    if (p.size() < 28 || (p[0] >> 4) != 4 || p[9] != 17) return std::nullopt;
    const size_t header = static_cast<size_t>(p[0] & 0x0f) * 4;
    if (header + 8 > p.size()) return std::nullopt;
    Seen s;
    s.whole = p;
    s.src = dotted(p, 12);
    s.dst = dotted(p, 16);
    s.srcPort = (static_cast<unsigned>(p[header]) << 8) | p[header + 1];
    s.dstPort = (static_cast<unsigned>(p[header + 2]) << 8) | p[header + 3];
    s.payload.assign(p.begin() + static_cast<long>(header) + 8, p.end());
    return s;
}

static uint16_t onesComplementSum(const Bytes &data, uint32_t sum = 0)
{
    for (size_t i = 0; i < data.size(); i += 2) sum += (static_cast<uint32_t>(data[i]) << 8) | (i + 1 < data.size() ? data[i + 1] : 0);
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return static_cast<uint16_t>(~sum);
}

static uint32_t pseudoSum(const Bytes &packet, size_t udp_length)
{
    uint32_t sum = 17 + static_cast<uint32_t>(udp_length);
    for (size_t i = 12; i < 20; i += 2) sum += (static_cast<uint32_t>(packet[i]) << 8) | packet[i + 1];
    return sum;
}

/* Whether an IPv4 packet without options is well formed: its length, the checksum of its header, the length of its UDP datagram and its UDP checksum (zero is none, which IPv4 allows). */
static bool wellFormed(const Bytes &p)
{
    if (p.size() < 28 || p[0] != 0x45) return false;
    if (((static_cast<size_t>(p[2]) << 8) | p[3]) != p.size()) return false;
    if (onesComplementSum(Bytes(p.begin(), p.begin() + 20)) != 0) return false;
    const size_t udp_length = (static_cast<size_t>(p[24]) << 8) | p[25];
    if (udp_length != p.size() - 20) return false;
    if (p[26] == 0 && p[27] == 0) return true;
    return onesComplementSum(Bytes(p.begin() + 20, p.end()), pseudoSum(p, udp_length)) == 0;
}

/* An IPv4 packet of one UDP datagram from 127.0.0.7:4000 to the address given, with the checksums of the IPv4 header and of UDP, made here with its own sum of 16 bit words. */
static Bytes ipPacketTo(const Bytes &destination, unsigned port, const Bytes &payload)
{
    const size_t udp_length = 8 + payload.size(), total = 20 + udp_length;
    Bytes p = {0x45, 0xb8, static_cast<uint8_t>(total >> 8), static_cast<uint8_t>(total), 0x00, 0x01, 0x40, 0x00, 61, 17, 0, 0, 127, 0, 0, 7, destination[0], destination[1], destination[2], destination[3]};
    const uint16_t header = onesComplementSum(Bytes(p.begin(), p.end()));
    p[10] = static_cast<uint8_t>(header >> 8);
    p[11] = static_cast<uint8_t>(header);
    const Bytes udp_header = {0x0f, 0xa0, static_cast<uint8_t>(port >> 8), static_cast<uint8_t>(port), static_cast<uint8_t>(udp_length >> 8), static_cast<uint8_t>(udp_length), 0, 0};
    p.insert(p.end(), udp_header.begin(), udp_header.end());
    p.insert(p.end(), payload.begin(), payload.end());
    uint16_t sum = onesComplementSum(Bytes(p.begin() + 20, p.end()), pseudoSum(p, udp_length));
    if (sum == 0) sum = 0xffff;
    p[26] = static_cast<uint8_t>(sum >> 8);
    p[27] = static_cast<uint8_t>(sum);
    return p;
}

/* A MIKEY message that arrived at the port of MIKEY, read with the MSK and the MIKEY-RAND of the settings. */
struct Mikey {
    Seen packet;
    miketest::Decoded message;
    size_t position = 0;     // among the datagrams that arrived
};

static std::vector<Mikey> mikeyMessages(const std::vector<Bytes> &datagrams)
{
    std::vector<Mikey> found;
    for (size_t i = 0; i < datagrams.size(); i++) {
        const auto seen = parse(datagrams[i]);
        if (!seen || seen->dstPort != MIKEY_PORT) continue;
        Mikey m;
        m.packet = *seen;
        m.message = miketest::decode(seen->payload, MSK, RAND);
        m.position = i;
        found.push_back(std::move(m));
    }
    return found;
}

static std::vector<Mikey> messagesFor(const std::vector<Mikey> &all, const std::string &destination, int mtk_id = -1)
{
    std::vector<Mikey> out;
    for (const auto &m : all) {
        if (m.packet.dst == destination && (mtk_id < 0 || (m.message.ok && m.message.mtkId == mtk_id))) out.push_back(m);
    }
    return out;
}

static Bytes mkiOf(const miketest::Decoded &d)
{
    return {uint8_t(d.mskId >> 24), uint8_t(d.mskId >> 16), uint8_t(d.mskId >> 8), uint8_t(d.mskId), uint8_t(d.mtkId >> 8), uint8_t(d.mtkId)};
}

/* What a message that came out of the daemon has to be to be an MTK message of a streaming service: a well formed IP packet from the source of the flow to port 2269 of the address that the RTP
   traffic goes to, a message that opens with the MSK and the MIKEY-RAND, whose V-bit is not set, with the MTK and its salt for SRTP, under the Key Domain ID and the MSK ID of the settings. */
static void checkMessage(const Mikey &m, const std::string &destination, const std::string &what)
{
    check(wellFormed(m.packet.whole), what + ": the IP packet has the lengths and checksums of its datagram");
    check(m.packet.dst == destination && m.packet.dstPort == MIKEY_PORT, what + ": it goes to port 2269 of the IP destination address of the RTP traffic (" + m.packet.dst + ":" + std::to_string(m.packet.dstPort) + ")");
    check(m.message.ok, what + ": the datagram is a MIKEY message that opens with the MSK and the MIKEY-RAND of the settings, as it is, not a FEC source packet (" + m.message.why + ")");
    if (!m.message.ok) return;
    check(!m.message.vBit, what + ": the V-bit of the common header is not set");
    check(m.message.keyType == 3 && m.message.salt && m.message.salt->size() == 14 && m.message.key.size() == 16, what + ": it carries the MTK of 16 octets with the 112 bit salt of SRTP");
    check(m.message.keyDomainId == srtptest::fromHex("130062") && m.message.mskId == 0x00010002, what + ": and names the Key Domain ID and the MSK ID of the settings");
}

/* The SRTP packets of the datagrams that the tunnel got, in order, as the packets of the flow that the daemon was given, each with the MTK that its MKI names: the ID of that MTK, or zero when no
   receiver of the test could open it. */
static std::vector<uint16_t> srtpMtkOf(const std::vector<Bytes> &datagrams, const std::string &destination, const std::map<uint16_t, miketest::Decoded> &known)
{
    std::map<uint16_t, srtptest::Receiver> receivers;
    for (const auto &k : known) receivers.emplace(k.first, srtptest::Receiver(k.second.key, *k.second.salt, mkiOf(k.second), 1));
    std::vector<uint16_t> out;
    for (const Bytes &datagram : datagrams) {
        const auto seen = parse(datagram);
        if (!seen || seen->dst != destination || seen->dstPort != FLOW_PORT || seen->payload.size() < 12 || (seen->payload[0] >> 6) != 2) continue;
        uint16_t opened_with = 0;
        for (auto &r : receivers) {
            if (r.second.rtp(seen->payload).ok) { opened_with = r.first; break; }
        }
        out.push_back(opened_with);
    }
    return out;
}

static std::map<uint16_t, miketest::Decoded> knownKeys(const std::vector<Mikey> &all)
{
    std::map<uint16_t, miketest::Decoded> known;
    for (const auto &m : all) if (m.message.ok && m.message.salt) known.emplace(m.message.mtkId, m.message);
    return known;
}

int main(int argc, char **argv)
{
    if (argc < 2) { std::printf("usage: %s <path of open5gs-mbstfd>\n", argv[0]); return 2; }
    const std::string daemon_path(argv[1]);
    const char *tmp = std::getenv("TMPDIR");
    const std::string pattern = std::string(tmp && *tmp ? tmp : "/tmp") + "/mbstf-mikeypkt-XXXXXX";
    if (!makeTestDirectory(pattern.c_str())) { std::printf("mkdtemp failed\n"); return 2; }
    curl_global_init(CURL_GLOBAL_DEFAULT);

    /* PACKET_PROXY with an MTK that has a lifetime and a message that goes out again every second: the message at the activation, with no traffic, the repeats, and the new MTK */
    {
        unsigned source_port = 0, tunnel_port = 0;
        const int source = udpSocket("127.0.0.1", source_port);
        const int tunnel = udpSocket("127.0.0.7", tunnel_port);
        const unsigned api_port = freePort();
        Daemon running(daemon_path, configuration(api_port, std::string(KEYS) + "    mtkLifetime: 12\n    mtkRepeat: 1\n"), "proxy-renewal");
        const std::string url = base(api_port);
        waitForDaemon(url);
        const Reply created = request("POST", url, packetSession("ACTIVE", source_port, tunnel_port, false));
        struct sockaddr_in to{};
        check(created.status == 201 && listenAddress(created.body, to), "an ACTIVE Distribution Session of the Packet Distribution Method in proxy mode is created");
        check(waitForState(url, "ACTIVE", 30s), "and is ACTIVE");

        std::vector<Bytes> datagrams;
        collect(tunnel, 2800ms, datagrams);    /* no packet has been sent to the ingest: nobody asked the carrier either */
        const auto first = mikeyMessages(datagrams);
        const auto first_for_flow = messagesFor(first, "232.0.0.1", 7);
        check(!first_for_flow.empty(), "the MIKEY message of the MTK (MTK ID 7) goes out when the session is ACTIVE, before any RTP packet, and nobody asked the carrier for it");
        if (!first_for_flow.empty()) {
            checkMessage(first_for_flow.front(), "232.0.0.1", "proxy mode");
            check(first_for_flow.front().packet.src == "127.0.0.7" && first_for_flow.front().packet.srcPort == FLOW_PORT, "proxy mode: from the source address and port of the flow (" + first_for_flow.front().packet.src + ":" + std::to_string(first_for_flow.front().packet.srcPort) + ")");
            check(first_for_flow.front().message.mtkId == 7 && first_for_flow.front().message.counter == 1, "proxy mode: with the MTK ID of the settings and the counter 1");
        }
        check(first_for_flow.size() >= 2, "proxy mode: it is sent again at the interval of mtkRepeat (" + std::to_string(first_for_flow.size()) + " copies in 2.8 seconds)");

        /* RTP packets while MTK 7 is in use, then until the lifetime runs out and the next MTK is multicast */
        uint16_t seq = 100;
        auto pump = [&](std::chrono::milliseconds time) {
            const auto until = std::chrono::steady_clock::now() + time;
            while (std::chrono::steady_clock::now() < until) {
                const Bytes rtp = srtptest::rtpPacket(seq++, 0x11223344, 40);
                const ssize_t n = sendto(source, rtp.data(), rtp.size(), 0, reinterpret_cast<struct sockaddr *>(&to), sizeof(to));
                (void)n;
                collect(tunnel, 250ms, datagrams);
            }
        };
        pump(1500ms);
        for (int i = 0; i < 80 && messagesFor(mikeyMessages(datagrams), "232.0.0.1", 8).empty(); i++) pump(500ms);
        pump(1500ms);
        const auto all = mikeyMessages(datagrams);
        const auto second = messagesFor(all, "232.0.0.1", 8);
        check(!second.empty(), "after the lifetime a new MTK is multicast to the same address and port: its MIKEY message has the next MTK ID, 8");
        if (!second.empty()) {
            checkMessage(second.front(), "232.0.0.1", "the new MTK");
            check(second.front().message.counter == 2, "the new MTK: the counter of the timestamp payload is one higher, 2");
            const auto old_messages = messagesFor(all, "232.0.0.1", 7);
            check(!old_messages.empty() && old_messages.front().message.salt && second.front().message.salt && old_messages.front().message.key != second.front().message.key && *old_messages.front().message.salt != *second.front().message.salt, "the new MTK: it has a key and a salt of its own");
        }
        const auto known = knownKeys(all);
        const auto with = srtpMtkOf(datagrams, "232.0.0.1", known);
        size_t zero = 0, with7 = 0, with8 = 0;
        bool ordered = true;
        uint16_t last = 0;
        for (const uint16_t id : with) {
            if (id == 0) zero++;
            if (id == 7) with7++;
            if (id == 8) with8++;
            if (id != 0) { if (last && id < last) ordered = false; last = id; }
        }
        check(with7 > 0 && with8 > 0, "the SRTP packets are protected with MTK 7 first and with MTK 8 after it, each with the MKI (MSK ID || MTK ID) that the MIKEY message of its MTK names (" + std::to_string(with7) + " and " + std::to_string(with8) + " packets)");
        check(zero == 0 && ordered, "and every SRTP packet opens with the key and the salt of a MIKEY message that came out, none with an MTK that was not multicast");
        close(source);
        close(tunnel);
    }

    /* no repeat: the message goes out when the session is activated and not again */
    {
        unsigned source_port = 0, tunnel_port = 0;
        const int source = udpSocket("127.0.0.1", source_port);
        const int tunnel = udpSocket("127.0.0.7", tunnel_port);
        const unsigned api_port = freePort();
        Daemon running(daemon_path, configuration(api_port, std::string(KEYS) + "    mtkRepeat: 0\n"), "proxy-norepeat");
        const std::string url = base(api_port);
        waitForDaemon(url);
        request("POST", url, packetSession("ACTIVE", source_port, tunnel_port, false));
        waitForState(url, "ACTIVE", 30s);
        std::vector<Bytes> datagrams;
        collect(tunnel, 4000ms, datagrams);
        const auto found = messagesFor(mikeyMessages(datagrams), "232.0.0.1", 7);
        check(found.size() == 1, "with mtkRepeat 0 the message is sent once, when the session is activated (" + std::to_string(found.size()) + " copies in 4 seconds)");
        close(source);
        close(tunnel);
    }

    /* a session that is not ACTIVE: no distribution of the MTK until it is, and none after it is made INACTIVE again */
    {
        unsigned source_port = 0, tunnel_port = 0;
        const int source = udpSocket("127.0.0.1", source_port);
        const int tunnel = udpSocket("127.0.0.7", tunnel_port);
        const unsigned api_port = freePort();
        Daemon running(daemon_path, configuration(api_port, std::string(KEYS) + "    mtkRepeat: 1\n"), "proxy-inactive");
        const std::string url = base(api_port);
        waitForDaemon(url);
        request("POST", url, packetSession("INACTIVE", source_port, tunnel_port, false));
        std::vector<Bytes> idle;
        collect(tunnel, 3000ms, idle);
        check(idle.empty(), "an INACTIVE Distribution Session sends nothing, the MTK message neither (" + std::to_string(idle.size()) + " packets in 3 seconds)");
        const Reply activate = request("PATCH", url + "/" + ID, R"([{"op":"replace","path":"/distSessionState","value":"ACTIVE"}])", {}, "application/json-patch+json");
        check(activate.answered && (activate.status == 200 || activate.status == 204), "the session is activated (got " + std::to_string(activate.status) + ")");
        waitForState(url, "ACTIVE", 30s);
        std::vector<Bytes> active;
        collect(tunnel, 2500ms, active);
        check(!messagesFor(mikeyMessages(active), "232.0.0.1", 7).empty(), "and once it is ACTIVE the message of the MTK is sent");
        const Reply deactivate = request("PATCH", url + "/" + ID, R"([{"op":"replace","path":"/distSessionState","value":"INACTIVE"}])", {}, "application/json-patch+json");
        check(deactivate.answered && (deactivate.status == 200 || deactivate.status == 204), "the session is made INACTIVE again (got " + std::to_string(deactivate.status) + ")");
        waitForState(url, "INACTIVE", 30s);
        std::vector<Bytes> drained, stopped;
        collect(tunnel, 1500ms, drained);
        collect(tunnel, 3000ms, stopped);
        check(stopped.empty(), "and sends no message while it is INACTIVE (" + std::to_string(stopped.size()) + " packets in 3 seconds)");
        /* what was due while it was INACTIVE is not held back to be sent when it is ACTIVE again: the message that is sent then is the one of the MTK in use at that time */
        const Reply again = request("PATCH", url + "/" + ID, R"([{"op":"replace","path":"/distSessionState","value":"ACTIVE"}])", {}, "application/json-patch+json");
        check(again.answered && (again.status == 200 || again.status == 204), "the session is activated again (got " + std::to_string(again.status) + ")");
        waitForState(url, "ACTIVE", 30s);
        std::vector<Bytes> reactivated;
        collect(tunnel, 2500ms, reactivated);
        const size_t copies = messagesFor(mikeyMessages(reactivated), "232.0.0.1", 7).size();
        check(copies >= 1 && copies <= 4, "and after it is ACTIVE again the message is sent as before, with none held back from the time it was INACTIVE (" + std::to_string(copies) + " copies in 2.5 seconds)");
        close(source);
        close(tunnel);
    }

    /* an MTK that the operator gives is the operator's to deliver: nothing is multicast, though the packets are protected */
    {
        unsigned source_port = 0, tunnel_port = 0;
        const int source = udpSocket("127.0.0.1", source_port);
        const int tunnel = udpSocket("127.0.0.7", tunnel_port);
        const unsigned api_port = freePort();
        Daemon running(daemon_path, configuration(api_port, OPERATORS), "proxy-operator");
        const std::string url = base(api_port);
        waitForDaemon(url);
        const Reply created = request("POST", url, packetSession("ACTIVE", source_port, tunnel_port, false));
        struct sockaddr_in to{};
        listenAddress(created.body, to);
        waitForState(url, "ACTIVE", 30s);
        std::vector<Bytes> datagrams;
        for (int i = 0; i < 4; i++) {
            const Bytes rtp = srtptest::rtpPacket(static_cast<uint16_t>(300 + i), 0x11223344, 40);
            const ssize_t n = sendto(source, rtp.data(), rtp.size(), 0, reinterpret_cast<struct sockaddr *>(&to), sizeof(to));
            (void)n;
            collect(tunnel, 700ms, datagrams);
        }
        collect(tunnel, 1500ms, datagrams);
        size_t flow = 0;
        for (const Bytes &d : datagrams) if (const auto s = parse(d)) if (s->dstPort == FLOW_PORT) flow++;
        check(flow == 4, "with the MTK of the operator the RTP packets are sent (" + std::to_string(flow) + " of 4)");
        check(mikeyMessages(datagrams).empty(), "with the MTK of the operator the MBSTF multicasts no MIKEY message");
        close(source);
        close(tunnel);
    }

    /* PACKET_FORWARD_ONLY: the session names no flow, so the address is learnt from the packets that SRTP protects; one message to each such address, and none for a datagram that is not RTP */
    for (const unsigned repeat : {0u, 1u}) {
        unsigned source_port = 0, tunnel_port = 0;
        const int source = udpSocket("127.0.0.1", source_port);
        const int tunnel = udpSocket("127.0.0.7", tunnel_port);
        const unsigned api_port = freePort();
        const std::string what = std::string("forward only, mtkRepeat ") + std::to_string(repeat);
        Daemon running(daemon_path, configuration(api_port, std::string(KEYS) + "    mtkRepeat: " + std::to_string(repeat) + "\n"), "forward-" + std::to_string(repeat));
        const std::string url = base(api_port);
        waitForDaemon(url);
        const Reply created = request("POST", url, packetSession("ACTIVE", source_port, tunnel_port, true));
        struct sockaddr_in to{};
        check(created.status == 201 && listenAddress(created.body, to), what + ": an ACTIVE Distribution Session of the operating mode PACKET_FORWARD_ONLY is created");
        waitForState(url, "ACTIVE", 30s);
        std::this_thread::sleep_for(500ms);
        std::vector<Bytes> datagrams;
        const Bytes one = {232, 0, 0, 1}, two = {232, 0, 0, 2}, three = {232, 0, 0, 3};
        for (int i = 0; i < 6; i++) {
            const Bytes packets[] = {ipPacketTo(one, FLOW_PORT, srtptest::rtpPacket(static_cast<uint16_t>(500 + i), 0x11223344, 40)),
                                     ipPacketTo(two, FLOW_PORT, srtptest::rtpPacket(static_cast<uint16_t>(900 + i), 0x55667788, 30)),
                                     ipPacketTo(three, FLOW_PORT, Bytes{0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12})};   // a STUN message: not RTP
            for (const Bytes &packet : packets) {
                const ssize_t n = sendto(source, packet.data(), packet.size(), 0, reinterpret_cast<struct sockaddr *>(&to), sizeof(to));
                (void)n;
            }
            collect(tunnel, repeat ? 600ms : 300ms, datagrams);
        }
        collect(tunnel, repeat ? 1500ms : 2500ms, datagrams);
        const auto all = mikeyMessages(datagrams);
        const auto to_one = messagesFor(all, "232.0.0.1", 7), to_two = messagesFor(all, "232.0.0.2", 7), to_three = messagesFor(all, "232.0.0.3");
        check(!to_one.empty() && !to_two.empty(), what + ": the MIKEY message goes to port 2269 of each IP destination address of the RTP traffic that the MBSTF protects (" + std::to_string(to_one.size()) + " and " + std::to_string(to_two.size()) + " copies)");
        check(to_three.empty(), what + ": and to none of a datagram that is not RTP");
        if (!to_one.empty()) {
            checkMessage(to_one.front(), "232.0.0.1", what);
            const Bytes &w = to_one.front().packet.whole;
            check(to_one.front().packet.src == "127.0.0.7" && to_one.front().packet.srcPort == 4000 && w[1] == 0xb8 && w[8] == 61, what + ": with the source address and port, the TOS and the TTL of the packets of the flow");
            const auto &protected_first = srtpMtkOf(datagrams, "232.0.0.1", knownKeys(all));
            check(!protected_first.empty() && protected_first.front() == 7, what + ": and the packets of the flow are SRTP packets of the MTK that it names");
        }
        if (repeat == 0) check(to_one.size() == 1 && to_two.size() == 1, what + ": one copy for each address, not one for each packet (" + std::to_string(to_one.size()) + " and " + std::to_string(to_two.size()) + ")");
        else check(to_one.size() >= 2 && to_two.size() >= 2, what + ": and it is sent again at the interval of mtkRepeat (" + std::to_string(to_one.size()) + " and " + std::to_string(to_two.size()) + " copies)");
        close(source);
        close(tunnel);
    }

    curl_global_cleanup();
    std::filesystem::remove_all(g_dir);
    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
