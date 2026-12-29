/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: the operating modes of the Packet Distribution Method, unit test
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Rows 6646b9782c6c (card 283), eef2d1cd0dc5 (card 283), adfeffe2c14e (card 284), fd780f7b3732 (card 284) and b1cfc4932273 (card 534).
 *
 * TS 26.517 V19.3.0 clause 7.2.1: "- Proxy mode: The MBSTF handles UDP packet payloads and forwards UDP packet payloads from ingest into the MBS Distribution Session."
 * TS 26.517 V19.3.0 clause 7.2.1: "- Forward-only mode: The MBSTF receives complete IP packets and forwards the ingested packets as MBS PDUs."
 * TS 26.502 V19.6.0 clause 6.2: "- In Proxy mode, the UDP packet payload of the UDP streams is opaque to the MBS Session, as described in clause B.3.2."
 * TS 26.502 V19.6.0 clause B.3.2: "- When no FEC configuration is provided, the MBSTF pushes unmodified the decapsulated packets it has ingested into the Packet scheduling subfunction (see clause 4.3.3.3)."
 * TS 26.346 V19.3.0 clause 8B.2.1: "If transport framing is used, the BM-SC shall encapsulate exactly one ADU in an IP/UDP multicast packet where the ADU carried as a UDP payload is appended or prepended by the transport framing trailer/header as shown in figure 8B-3."
 *
 * TS 26.502 V19.6.0 clause 4.3.3.3: "The Packetisation subfunction places the ingested packets (and, optionally, the FEC data) into Nmb9 transmission packets. Depending on the transmission mode, ingested packets may be reformatted suitable for MBS transmission."
 *
 * The packetisation of each mode is fed what the ingest hands it, through its entry point processPacket(), and a sink that stands for the packet scheduler
 * collects what it sends on.
 */

#include <arpa/inet.h>
#include <netinet/in.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

#include "ogs-core.h"
#include "ogs-sbi.h"

#include "common.hh"
#include "Packet.hh"
#include "PacketForwardPacketisation.hh"
#include "PacketProxyPacketisation.hh"
#include "PacketProcessing.hh"
#include "SsmPort.hh"

using namespace com::fiveg_mag::ref_tools::mbstf;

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

/* What the packetisation sends on: a copy of every packet that reaches its sink. */
class Capture : public PacketSink {
public:
    virtual bool processPacket(Packet &packet) override
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_packets.push_back(packet);
        return true;
    }
    std::vector<Packet> packets() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_packets;
    }

private:
    mutable std::mutex m_mutex;
    std::vector<Packet> m_packets;
};

static std::vector<uint8_t> bytesOf(const Packet &packet)
{
    const auto payload = packet.payload();
    return std::vector<uint8_t>(payload.begin(), payload.end());
}

/* The Internet checksum (RFC 1071) over the octets given, which is 0xffff when the octets include a correct checksum. */
static uint16_t onesComplementSum(const std::vector<uint8_t> &octets)
{
    uint32_t sum = 0;
    for (size_t i = 0; i + 1 < octets.size(); i += 2) sum += (octets[i] << 8) | octets[i + 1];
    if (octets.size() % 2) sum += octets.back() << 8;
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return static_cast<uint16_t>(sum);
}

static std::vector<uint8_t> udpPseudoHeaderAndSegment(const std::vector<uint8_t> &ip_packet, bool ipv6)
{
    std::vector<uint8_t> octets;
    const size_t header = ipv6 ? 40 : 20;
    const std::vector<uint8_t> segment(ip_packet.begin() + header, ip_packet.end());
    if (ipv6) {
        octets.insert(octets.end(), ip_packet.begin() + 8, ip_packet.begin() + 40);
        octets.insert(octets.end(), {0, 0, static_cast<uint8_t>(segment.size() >> 8), static_cast<uint8_t>(segment.size()), 0, 0, 0, 17});
    } else {
        octets.insert(octets.end(), ip_packet.begin() + 12, ip_packet.begin() + 20);
        octets.insert(octets.end(), {0, 17, static_cast<uint8_t>(segment.size() >> 8), static_cast<uint8_t>(segment.size())});
    }
    octets.insert(octets.end(), segment.begin(), segment.end());
    return octets;
}

/* An ADU of the given length that has no pattern in common with another of a different seed. */
static std::vector<uint8_t> adu(unsigned seed, size_t length)
{
    std::vector<uint8_t> payload(length);
    for (size_t i = 0; i < length; i++) payload[i] = static_cast<uint8_t>(seed * 31 + i * 7);
    return payload;
}

/* The checks on one packet that the proxy sent for an ADU, IPv4 or IPv6. */
static void checkProxyPacket(const std::vector<uint8_t> &sent, const std::vector<uint8_t> &adu_octets, bool ipv6, const std::string &what)
{
    const size_t header = ipv6 ? 40 : 20;
    const bool is_ip = sent.size() >= header + 8 && (sent[0] >> 4) == (ipv6 ? 6 : 4);
    check(is_ip && sent.size() == header + 8 + adu_octets.size(),
          "eef2d1cd0dc5 fd780f7b3732 b1cfc4932273: " + what + " is reformatted for MBS transmission in the Proxy mode, sent as one new IP packet that holds an IP header, a UDP header and the ADU and nothing else (" + std::to_string(sent.size()) + " octets)");
    if (!is_ip || sent.size() < header + 8) return;
    const size_t udp_length = (sent[header + 4] << 8) | sent[header + 5];
    const uint8_t protocol = ipv6 ? sent[6] : sent[9];
    check(protocol == 17 && udp_length == 8 + adu_octets.size(), "eef2d1cd0dc5: " + what + " has the UDP header of a new datagram whose length is the ADU and the 8 octets of the header");
    const std::vector<uint8_t> carried(sent.begin() + header + 8, sent.end());
    check(carried == adu_octets, "eef2d1cd0dc5 adfeffe2c14e: " + what + " carries the UDP payload that was ingested, octet for octet");
    check(onesComplementSum(udpPseudoHeaderAndSegment(sent, ipv6)) == 0xffff, "fd780f7b3732: " + what + " has a UDP checksum that is right for the new datagram");
    if (!ipv6) check(onesComplementSum(std::vector<uint8_t>(sent.begin(), sent.begin() + 20)) == 0xffff, "eef2d1cd0dc5: " + what + " has a valid IPv4 header checksum");
}

static void testProxyForwardsEachUdpPayloadAsOnePacket()
{
    SsmPort ssm(5000, "232.0.0.1", std::optional<std::string>("10.1.1.1"));
    PacketProxyPacketisation proxy(1500, ssm);
    Capture sink;
    proxy.attachSink(&sink);

    const size_t lengths[] = {1, 100, 1400};
    unsigned seed = 1;
    for (size_t length : lengths) {
        const auto before = sink.packets().size();
        const auto payload = adu(seed++, length);
        Packet ingested(payload.data(), payload.size(), false);
        check(proxy.processPacket(ingested), "eef2d1cd0dc5: the proxy takes the UDP payload of " + std::to_string(length) + " octets");
        const auto sent = sink.packets();
        check(sent.size() == before + 1, "fd780f7b3732: one ADU of " + std::to_string(length) + " octets makes exactly one packet (made " + std::to_string(sent.size() - before) + ")");
        if (sent.size() == before + 1) checkProxyPacket(bytesOf(sent.back()), payload, false, "the ADU of " + std::to_string(length) + " octets");
    }

    const auto sent = sink.packets();
    if (!sent.empty()) {
        const auto one = bytesOf(sent.front());
        char src[INET_ADDRSTRLEN], dst[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &one[12], src, sizeof(src));
        inet_ntop(AF_INET, &one[16], dst, sizeof(dst));
        const unsigned port = (one[22] << 8) | one[23];
        check(std::string(src) == "10.1.1.1" && std::string(dst) == "232.0.0.1" && port == 5000,
              "eef2d1cd0dc5: the packets go into the MBS Distribution Session, to the multicast destination and port of its user plane traffic flow (sent from " + std::string(src) + " to " + dst + " port " + std::to_string(port) + ")");
    }
}

static void testProxyDoesNotInterpretThePayload()
{
    SsmPort ssm(5000, "232.0.0.1", std::optional<std::string>("10.1.1.1"));
    PacketProxyPacketisation proxy(1500, ssm);
    Capture sink;
    proxy.attachSink(&sink);

    /* An ADU that is framed (a header and a trailer of constant length) and one that happens to look like an IPv4 packet and like an RTP packet. */
    std::vector<uint8_t> framed = {'F', 'R', 'M', 1};
    const auto body = adu(9, 60);
    framed.insert(framed.end(), body.begin(), body.end());
    framed.insert(framed.end(), {'E', 'N', 'D', 0});
    std::vector<uint8_t> lookalike = {0x45, 0x00, 0x00, 0x1c, 0x12, 0x34, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00, 10, 0, 0, 1, 10, 0, 0, 2, 0x80, 0x60, 0, 1, 0, 0, 0, 0};
    std::vector<uint8_t> empty;

    size_t expected = 0;
    for (const auto &payload : {framed, lookalike}) {
        Packet ingested(payload.data(), payload.size(), false);
        proxy.processPacket(ingested);
        expected++;
        const auto sent = sink.packets();
        check(sent.size() == expected, "adfeffe2c14e fd780f7b3732: an ADU that carries a transport framing header and trailer, or that looks like another protocol, is sent as one packet");
        if (sent.size() == expected) checkProxyPacket(bytesOf(sent.back()), payload, false, payload == framed ? "the framed ADU" : "the ADU that looks like an IP packet");
    }
}

static void testProxyIpv6()
{
    SsmPort ssm(5000, "ff3e::1", std::optional<std::string>("2001:db8::1"));
    PacketProxyPacketisation proxy(1500, ssm);
    Capture sink;
    proxy.attachSink(&sink);
    const auto payload = adu(5, 300);
    Packet ingested(payload.data(), payload.size(), false);
    proxy.processPacket(ingested);
    const auto sent = sink.packets();
    check(sent.size() == 1, "fd780f7b3732: one ADU makes exactly one packet towards an IPv6 multicast destination too");
    if (sent.size() == 1) checkProxyPacket(bytesOf(sent.front()), payload, true, "the ADU sent over IPv6");
}

/* A complete IPv4 packet as the ingest hands it to the forward-only mode: a UDP datagram that is already addressed to the multicast group. */
static std::vector<uint8_t> multicastPacket(size_t payload_length)
{
    std::vector<uint8_t> packet = {0x45, 0x00, 0, 0, 0x12, 0x34, 0x40, 0x00, 32, 17, 0, 0, 192, 0, 2, 7, 232, 1, 2, 3, 0x30, 0x39, 0x1f, 0x90, 0, 0, 0, 0};
    const auto body = adu(3, payload_length);
    packet.insert(packet.end(), body.begin(), body.end());
    const uint16_t total = packet.size();
    packet[2] = total >> 8;
    packet[3] = total & 0xff;
    const uint16_t udp_length = total - 20;
    packet[24] = udp_length >> 8;
    packet[25] = udp_length & 0xff;
    const uint16_t header_sum = ~onesComplementSum(std::vector<uint8_t>(packet.begin(), packet.begin() + 20));
    packet[10] = header_sum >> 8;
    packet[11] = header_sum & 0xff;
    const uint16_t udp_sum = ~onesComplementSum(udpPseudoHeaderAndSegment(packet, false));
    packet[26] = udp_sum >> 8;
    packet[27] = udp_sum & 0xff;
    return packet;
}

static void testForwardOnlySendsTheIngestedPacketsOnUnmodified()
{
    PacketForwardPacketisation forward(1500);
    Capture sink;
    forward.attachSink(&sink);

    const size_t lengths[] = {1, 200, 1000};
    size_t expected = 0;
    for (size_t length : lengths) {
        const auto original = multicastPacket(length);
        Packet ingested(original.data(), original.size(), false);
        check(forward.processPacket(ingested), "6646b9782c6c: the forward-only mode takes the complete IP packet of " + std::to_string(original.size()) + " octets");
        expected++;
        const auto sent = sink.packets();
        check(sent.size() == expected, "6646b9782c6c b1cfc4932273: the ingested packet is forwarded as one MBS PDU (made " + std::to_string(sent.size()) + " in all)");
        if (sent.size() == expected) {
            check(bytesOf(sent.back()) == original, "6646b9782c6c: and it is forwarded as it was received, with its own IP and UDP headers, addresses and ports, and its payload, octet for octet");
        }
    }
}

int main()
{
    ogs_core_initialize();
    initialise_logging();
    ogs_log_install_domain(&__ogs_sbi_domain, "sbi", ogs_core()->log.level);

    testProxyForwardsEachUdpPayloadAsOnePacket();
    testProxyDoesNotInterpretThePayload();
    testProxyIpv6();
    testForwardOnlySendsTheIngestedPacketsOnUnmodified();

    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    ogs_core_terminate();
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
