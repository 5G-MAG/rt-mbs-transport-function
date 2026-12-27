/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: FEC stage of the packet pipeline, unit test
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Case cd1e27bf947d (ProjectTrackers #283), the FEC half, in the MBSTF: the stage of the packet pipeline that adds the MBMS FEC scheme (PacketMbmsFec).
 * It is driven here without a daemon: UDP payloads (proxy mode) and IP packets (forward-only mode) go in, and what comes out is read at its sink and decoded
 * with LibFlute::PacketFec::Decoder, the receiving side of the module that the stage sends with. test_cd1e27bf947d_packet_fec_daemon.cc has the stage in the
 * daemon, from the Nmb2 request to the tunnel.
 *
 * TS 26.502 V19.6.0 clause B.3.2: “Source block marking is appended to source packets, and the packet length fields are adjusted in UDP and IP headers.”
 *
 * TS 26.502 V19.6.0 clause B.3.2: “AL-FEC redundancy is inserted into the stream according to the FEC configuration.”
 *
 * TS 26.346 V19.3.0 clause 8B.5.1: “The FEC protection covers UDP payload and can be applied in both the forward only and the proxy modes of the Transparent delivery method.”
 *
 * TS 26.346 V19.3.0 clause 8.2.2.4: “The packet format for FEC source packets as defined in RFC 6363 [107], section 5.3, shall be used to encapsulate an original UDP packet.”
 *
 * TS 26.346 V19.3.0 clause 8.2.2.4: “The remaining fields in the IP and UDP headers shall be set according to their specifications.”
 *
 * TS 26.346 V19.3.0 clause 8.2.2.1: “These repair packets are sent using normal UDP procedures to a unique destination port to separate it from any of the source packet flows.”
 *
 * TS 26.346 V19.3.0 clause 8.2.2.1: “In particular cases it may be advantageous not to use FEC for some source blocks and to signal this to the receiver.”
 *
 * TS 26.346 V19.3.0 clause 8.2.2.1: “In this case the sender may send one or more empty repair packets consisting exclusively of the Repair FEC Payload ID.”
 *
 * TS 26.346 V19.3.0 clause 8.2.2.1: “In the source block the identity of the packet’s flow is marked using the Flow ID.”
 */

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/udp.h>

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include "ogs-core.h"
#include "ogs-sbi.h"

#include "common.hh"
#include "Packet.hh"
#include "PacketMbmsFec.hh"
#include "PacketProcessing.hh"

#include "fec/PacketFec.h" // LibFlute

using namespace com::fiveg_mag::ref_tools::mbstf;
using namespace std::literals;
using LibFlute::PacketFec::Decoder;
using LibFlute::PacketFec::Oti;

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

/* What the stage sends: a copy of every packet that reaches its sink. */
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
    size_t count() const
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_packets.size();
    }
    void clear()
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_packets.clear();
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

static std::vector<uint8_t> adu(unsigned n, size_t length)
{
    std::vector<uint8_t> payload(length);
    for (size_t i = 0; i < length; i++) payload[i] = static_cast<uint8_t>(n * 13 + i);
    return payload;
}

static PacketMbmsFec::Settings proxySettings()
{
    PacketMbmsFec::Settings settings;
    settings.oti = Oti{128, 200};
    settings.overheadPercent = 25;
    settings.blockDuration = 20s; // long, so that a block ends because it is flushed or full unless the test is about the time
    settings.maxRepairPayload = 1200;
    settings.repairPort = static_cast<in_port_t>(6000);
    settings.flowPort = 5000;
    settings.forwardOnly = false;
    return settings;
}

static void feed(PacketMbmsFec &stage, unsigned from, unsigned to, size_t length)
{
    for (unsigned n = from; n < to; n++) {
        const auto payload = adu(n, length);
        Packet packet(payload.data(), payload.size(), false);
        stage.processPacket(packet);
    }
}

/* The Repair FEC Payload ID of a repair packet: Source Block Number, Encoding Symbol ID and Source Block Length. */
struct RepairId {
    unsigned sbn, esi, sbl;
};
static RepairId repairId(const std::vector<uint8_t> &p)
{
    return {(static_cast<unsigned>(p[0]) << 8) | p[1], (static_cast<unsigned>(p[2]) << 8) | p[3], (static_cast<unsigned>(p[4]) << 8) | p[5]};
}

static void testProxyModeRoundTrip()
{
    PacketMbmsFec stage(proxySettings());
    Capture sink;
    stage.attachSink(&sink);
    stage.start();
    feed(stage, 0, 40, 300); // 3 symbols of 128 octets each: 120 symbols, a block holds 200
    stage.flush();

    std::vector<std::vector<uint8_t>> sources, repairs;
    unsigned repair_ports_right = 0, source_ports_unset = 0;
    for (const Packet &p : sink.packets()) {
        if (p.destinationPort()) {
            repairs.push_back(bytesOf(p));
            if (*p.destinationPort() == 6000) repair_ports_right++;
        } else {
            sources.push_back(bytesOf(p));
            source_ports_unset++;
        }
    }
    check(sources.size() == 40, "proxy: the 40 payloads go on as 40 source packets (" + std::to_string(sources.size()) + ")");
    bool shape = true;
    for (size_t n = 0; n < sources.size(); n++) {
        shape = shape && sources[n].size() == 304 && std::equal(sources[n].begin(), sources[n].begin() + 300, adu(static_cast<unsigned>(n), 300).begin());
    }
    check(shape, "proxy: a source packet is the payload followed by the 4 octets of the Source FEC Payload ID");
    check(source_ports_unset == sources.size(), "proxy: a source packet keeps the port of the flow (no destination port of its own)");
    check(!repairs.empty() && repair_ports_right == repairs.size(), "proxy: every repair packet is given the repair port 6000");

    unsigned repair_symbols = 0;
    bool ids = true;
    for (const auto &p : repairs) {
        const RepairId id = repairId(p);
        ids = ids && id.sbl == 120 && id.sbn == 0 && id.esi >= 120;
        repair_symbols += static_cast<unsigned>((p.size() - 6) / 128);
    }
    check(ids, "proxy: the Repair FEC Payload ID names source block 0 of 120 source symbols, and a repair symbol after the source symbols");
    check(repair_symbols == 30, "proxy: the repair symbols are 25 per cent of the 120 source symbols (" + std::to_string(repair_symbols) + ")");

    Decoder decoder(Oti{128, 200});
    const std::set<size_t> lost = {0, 7, 8, 21, 39};
    std::vector<Decoder::Recovered> recovered;
    for (size_t n = 0; n < sources.size(); n++) {
        if (lost.count(n)) continue;
        for (auto &back : decoder.add_source_packet(0, sources[n].data(), sources[n].size())) recovered.push_back(std::move(back));
    }
    for (const auto &p : repairs) {
        for (auto &back : decoder.add_repair_packet(p.data(), p.size())) recovered.push_back(std::move(back));
    }
    unsigned matched = 0;
    for (size_t n : lost) {
        for (const auto &back : recovered) {
            if (back.payload == adu(static_cast<unsigned>(n), 300) && back.flow_id == 0) { matched++; break; }
        }
    }
    check(matched == lost.size(), "proxy: the decoder recovers the 5 lost payloads from the repair packets (" + std::to_string(matched) + ")");
}

static void testRepairPort()
{
    check(PacketMbmsFec::repairPortOf(5000) == 5001, "the repair port is next to the port of the flow when none is configured");
    check(PacketMbmsFec::repairPortOf(65535) == 65534, "and the one before it for port 65535");

    auto settings = proxySettings();
    settings.repairPort.reset();
    PacketMbmsFec stage(settings);
    Capture sink;
    stage.attachSink(&sink);
    stage.start();
    feed(stage, 0, 10, 100);
    stage.flush();
    bool unconfigured = false;
    for (const Packet &p : sink.packets()) unconfigured = unconfigured || (p.destinationPort() && *p.destinationPort() == 5001);
    check(unconfigured, "proxy: without a configured repair port the repair packets go to 5001");
}

static void testBlocksAndTime()
{
    // a block holds 8 symbols of 128 octets: an ADU of 300 octets takes 3 (300 + 3 octets of block information)
    auto settings = proxySettings();
    settings.oti = Oti{128, 8};
    PacketMbmsFec stage(settings);
    Capture sink;
    stage.attachSink(&sink);
    stage.start();
    feed(stage, 0, 2, 300);
    check(sink.count() == 2, "blocks: two ADUs of 3 symbols fit in a block of 8, no repair packet yet");
    feed(stage, 2, 3, 300);
    {
        const auto packets = sink.packets();
        // the third ADU does not fit: the block of the first two is complete (repair first) and the ADU is the first of the next
        bool repair_before = packets.size() >= 4 && packets[2].destinationPort() && !packets.back().destinationPort();
        check(repair_before, "blocks: an ADU that does not fit completes the block, whose repair packets go before the ADU that starts the next block (" + std::to_string(packets.size()) + " packets)");
        if (packets.size() >= 4) {
            const auto id = repairId(bytesOf(packets[2]));
            check(id.sbn == 0 && id.sbl == 6, "blocks: the first block is number 0 and has 6 source symbols");
            const auto next = bytesOf(packets.back());
            check(next.size() == 304 && next[300] == 0 && next[301] == 1, "blocks: the ADU that follows is in source block 1");
        }
    }

    // a block that is not full is completed when its time is up, with no packet to come
    settings = proxySettings();
    settings.blockDuration = 150ms;
    PacketMbmsFec timed(settings);
    Capture timed_sink;
    timed.attachSink(&timed_sink);
    timed.start();
    feed(timed, 0, 8, 100);
    check(timed_sink.count() == 8, "time: eight packets, no repair yet");
    std::this_thread::sleep_for(600ms);
    unsigned repair = 0;
    for (const Packet &p : timed_sink.packets()) if (p.destinationPort()) repair++;
    check(repair > 0, "time: the repair packets of an open block are sent when its time is up, without another packet (" + std::to_string(repair) + ")");

    // stopping completes the block
    PacketMbmsFec stopped(proxySettings());
    Capture stopped_sink;
    stopped.attachSink(&stopped_sink);
    stopped.start();
    feed(stopped, 0, 6, 100);
    stopped.stop();
    unsigned after_stop = 0;
    for (const Packet &p : stopped_sink.packets()) if (p.destinationPort()) after_stop++;
    check(after_stop > 0, "stop: the block that is open is completed, so the packets that went out are not left without repair");
    Packet late(adu(9, 100).data(), 100, false);
    check(!stopped.processPacket(late), "stop: a packet that comes in after the stage was stopped is not taken");
}

static void testShortBlockAndTooBigAdu()
{
    auto settings = proxySettings();
    PacketMbmsFec stage(settings);
    Capture sink;
    stage.attachSink(&sink);
    stage.start();
    feed(stage, 0, 2, 100); // 2 source symbols: fewer than the Raptor code has a code for
    stage.flush();
    std::vector<std::vector<uint8_t>> repairs;
    for (const Packet &p : sink.packets()) if (p.destinationPort()) repairs.push_back(bytesOf(p));
    check(repairs.size() == 1 && repairs[0].size() == 6, "short block: a source block that is too short to protect is announced by one empty repair packet");
    if (repairs.size() == 1) check(repairId(repairs[0]).sbl == 2, "short block: and the empty repair packet gives the length of the block");

    sink.clear();
    std::vector<uint8_t> big(128 * 200); // no source block can hold it
    Packet packet(big.data(), big.size(), false);
    check(!stage.processPacket(packet) && sink.count() == 0, "too big: a payload that no source block can hold is dropped, not sent without a Source FEC Payload ID");
}

/* One's complement sum, to check the headers independently of the code that makes them. */
static uint16_t sum16(const uint8_t *data, size_t length, uint32_t sum = 0)
{
    for (size_t i = 0; i + 1 < length; i += 2) sum += (static_cast<uint32_t>(data[i]) << 8) | data[i + 1];
    if (length & 1) sum += static_cast<uint32_t>(data[length - 1]) << 8;
    while (sum > 0xffff) sum = (sum & 0xffff) + (sum >> 16);
    return static_cast<uint16_t>(sum);
}

static bool headersValid(const std::vector<uint8_t> &p)
{
    if (p.size() < 28) return false;
    if ((p[0] >> 4) == 4) {
        const size_t header = static_cast<size_t>(p[0] & 0x0f) * 4;
        if (sum16(p.data(), header) != 0xffff) return false;
        if (((static_cast<size_t>(p[2]) << 8) | p[3]) != p.size()) return false;
        const size_t udp_length = p.size() - header;
        if (((static_cast<size_t>(p[header + 4]) << 8) | p[header + 5]) != udp_length) return false;
        uint32_t pseudo = sum16(p.data() + 12, 8) + 17u + static_cast<uint32_t>(udp_length);
        return sum16(p.data() + header, udp_length, pseudo) == 0xffff;
    }
    if ((p[0] >> 4) == 6) {
        const size_t udp_length = p.size() - 40;
        if (((static_cast<size_t>(p[4]) << 8) | p[5]) != udp_length) return false;
        if (((static_cast<size_t>(p[44]) << 8) | p[45]) != udp_length) return false;
        uint32_t pseudo = sum16(p.data() + 8, 32) + 17u + static_cast<uint32_t>(udp_length);
        return sum16(p.data() + 40, udp_length, pseudo) == 0xffff;
    }
    return false;
}

static unsigned udpDestinationPort(const std::vector<uint8_t> &p)
{
    const size_t header = ((p[0] >> 4) == 4) ? static_cast<size_t>(p[0] & 0x0f) * 4 : 40;
    return (static_cast<unsigned>(p[header + 2]) << 8) | p[header + 3];
}

static std::vector<uint8_t> udpPayload(const std::vector<uint8_t> &p)
{
    const size_t header = ((p[0] >> 4) == 4) ? static_cast<size_t>(p[0] & 0x0f) * 4 : 40;
    return std::vector<uint8_t>(p.begin() + static_cast<long>(header) + 8, p.end());
}

static Packet ipv4Packet(const char *dest, unsigned dest_port, const std::vector<uint8_t> &payload)
{
    struct in_addr src, dst;
    inet_pton(AF_INET, "10.1.1.1", &src);
    inet_pton(AF_INET, dest, &dst);
    Packet packet(payload.data(), payload.size(), false);
    packet.setEncapsulatedUdpHeader(&src, 4000, &dst, static_cast<in_port_t>(dest_port));
    return packet;
}

static Packet ipv6Packet(const char *dest, unsigned dest_port, const std::vector<uint8_t> &payload)
{
    struct in6_addr src, dst;
    inet_pton(AF_INET6, "2001:db8::1", &src);
    inet_pton(AF_INET6, dest, &dst);
    Packet packet(payload.data(), payload.size(), false);
    packet.setEncapsulatedUdpHeader(&src, 4000, &dst, static_cast<in_port_t>(dest_port));
    return packet;
}

static void testForwardOnlyMode()
{
    auto settings = proxySettings();
    settings.forwardOnly = true;
    settings.repairPort.reset();
    PacketMbmsFec stage(settings);
    Capture sink;
    stage.attachSink(&sink);
    stage.start();

    // two UDP flows (two destination ports of the same group) and one packet that carries no UDP
    std::vector<std::vector<uint8_t>> originals;
    for (unsigned n = 0; n < 30; n++) {
        const unsigned port = (n % 3 == 1) ? 5002 : 5000;
        originals.push_back(adu(n, 200));
        Packet packet = ipv4Packet("232.1.1.1", port, originals.back());
        stage.processPacket(packet);
    }
    {
        std::vector<uint8_t> icmp(28, 0);
        icmp[0] = 0x45;
        icmp[2] = 0;
        icmp[3] = 28;
        icmp[9] = 1; // ICMP
        Packet packet(icmp.data(), icmp.size(), true);
        stage.processPacket(packet);
    }
    stage.flush();

    std::vector<std::vector<uint8_t>> sources, repairs, passed;
    for (const Packet &p : sink.packets()) {
        const auto ip = bytesOf(p);
        if (ip[9] == 1) { passed.push_back(ip); continue; }
        const unsigned port = udpDestinationPort(ip);
        if (port == 5001) repairs.push_back(ip); else sources.push_back(ip);
    }
    check(passed.size() == 1, "forward-only: an IP packet that carries no UDP goes on as it is");
    check(sources.size() == 30, "forward-only: the 30 UDP packets go on as source packets (" + std::to_string(sources.size()) + ")");
    check(!repairs.empty(), "forward-only: repair packets go to the port next to that of the first packet of the block, 5001 (" + std::to_string(repairs.size()) + ")");
    bool valid = true, shape = true, ports = true;
    for (size_t n = 0; n < sources.size(); n++) {
        valid = valid && headersValid(sources[n]);
        shape = shape && udpPayload(sources[n]).size() == 204 && std::equal(sources[n].begin() + 28, sources[n].begin() + 28 + 200, originals[n].begin());
        ports = ports && udpDestinationPort(sources[n]) == ((n % 3 == 1) ? 5002u : 5000u);
    }
    for (const auto &p : repairs) valid = valid && headersValid(p);
    check(valid, "forward-only: the IP header checksum, the lengths and the UDP checksum of every packet that is sent are right");
    check(shape, "forward-only: a source packet is the payload followed by the Source FEC Payload ID");
    check(ports, "forward-only: a source packet keeps the destination port of the packet it was made from");

    bool same_addresses = true;
    for (const auto &p : repairs) same_addresses = same_addresses && std::equal(sources[0].begin() + 12, sources[0].begin() + 20, p.begin() + 12);
    check(same_addresses, "forward-only: the repair packets have the addresses of the first packet of the block");

    // the two flows have flow identifiers 0 and 1 in the order they were first seen, and the loss of any of the packets can be repaired
    Decoder decoder(Oti{128, 200});
    const std::set<size_t> lost = {1, 3, 4, 20};
    std::vector<Decoder::Recovered> recovered;
    for (size_t n = 0; n < sources.size(); n++) {
        if (lost.count(n)) continue;
        const unsigned flow = (n % 3 == 1) ? 1 : 0; // the first packet is to 5000 (flow 0); the second is to 5002 (flow 1)
        const auto payload = udpPayload(sources[n]);
        for (auto &back : decoder.add_source_packet(static_cast<uint8_t>(flow), payload.data(), payload.size())) recovered.push_back(std::move(back));
    }
    for (const auto &p : repairs) {
        const auto payload = udpPayload(p);
        for (auto &back : decoder.add_repair_packet(payload.data(), payload.size())) recovered.push_back(std::move(back));
    }
    unsigned matched = 0, flows_right = 0;
    for (size_t n : lost) {
        for (const auto &back : recovered) {
            if (back.payload == originals[n]) { matched++; if (back.flow_id == ((n % 3 == 1) ? 1 : 0)) flows_right++; break; }
        }
    }
    check(matched == lost.size(), "forward-only: the decoder recovers the lost payloads (" + std::to_string(matched) + " of " + std::to_string(lost.size()) + ")");
    check(flows_right == lost.size(), "forward-only: and the recovered payloads have the flow identifier of their flow");
}

static void testForwardOnlyIpv6()
{
    auto settings = proxySettings();
    settings.forwardOnly = true;
    settings.repairPort = static_cast<in_port_t>(6000);
    PacketMbmsFec stage(settings);
    Capture sink;
    stage.attachSink(&sink);
    stage.start();
    for (unsigned n = 0; n < 12; n++) {
        Packet packet = ipv6Packet("ff3e::8000:1", 5000, adu(n, 150));
        stage.processPacket(packet);
    }
    stage.flush();
    unsigned sources = 0, repairs = 0;
    bool valid = true;
    for (const Packet &p : sink.packets()) {
        const auto ip = bytesOf(p);
        valid = valid && headersValid(ip);
        if (udpDestinationPort(ip) == 6000) repairs++; else sources++;
    }
    check(sources == 12 && repairs > 0, "forward-only IPv6: source packets and repair packets (" + std::to_string(sources) + ", " + std::to_string(repairs) + ")");
    check(valid, "forward-only IPv6: the payload length and the UDP checksum of every packet that is sent are right");
}

int main()
{
    testProxyModeRoundTrip();
    testRepairPort();
    testBlocksAndTime();
    testShortBlockAndTooBigAdu();
    testForwardOnlyMode();
    testForwardOnlyIpv6();
    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
