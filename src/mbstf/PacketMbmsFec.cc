/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: Packet FEC, the MBMS FEC scheme
 ******************************************************************************
 * Copyright: (C)2026 British Broadcasting Corporation
 * License: 5G-MAG Public License v1
 *
 * For full license terms please see the LICENSE file distributed with this
 * program. If this file is missing then the license can be retrieved from
 * https://drive.google.com/file/d/1cinCiA778IErENZ3JN52VFW-1ffHpx7Z/view
 */

#include <arpa/inet.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/udp.h>

#include <algorithm>
#include <cstring>
#include <stdexcept>

#include "ogs-core.h"
#include "ogs-sbi.h"

#include "common.hh"
#include "App.hh"
#include "Context.hh"
#include "DistributionSession.hh"
#include "SsmPort.hh"
#include "openapi/model/CreateReqData.h"
#include "openapi/model/DistSession.h"
#include "openapi/model/FECConfig.h"
#include "openapi/model/PktDistributionData.h"
#include "openapi/model/UpTrafficFlowInfo.h"

#include "PacketMbmsFec.hh"

using LibFlute::PacketFec::Encoder;

MBSTF_NAMESPACE_START

namespace {

/* The MBMS FEC scheme is the Raptor code, which the IANA registry of FEC Encoding IDs gives the ID 1. */
const char * const kFecSchemeMbms = "urn:ietf:rmt:fec:encoding:1";

/* Where the headers and the payload of an IP packet that carries a UDP datagram are. */
struct UdpPacket {
    bool ipv6 = false;
    size_t udpOffset = 0;       // the octets before it are the IP header
    size_t payloadOffset = 0;
    size_t payloadLength = 0;
    in_port_t destinationPort = 0;
    std::vector<uint8_t> flowKey;   // destination address and port, which tell one UDP flow from another
};

/* The layout of headers that were cut from an IP packet that carries UDP, up to the UDP payload. */
UdpPacket layoutOfHeaders(const std::vector<uint8_t> &headers)
{
    UdpPacket layout;
    layout.ipv6 = (headers[0] >> 4) == 6;
    layout.udpOffset = layout.ipv6 ? sizeof(ip6_hdr) : static_cast<size_t>(reinterpret_cast<const iphdr*>(headers.data())->ihl) * 4;
    layout.payloadOffset = headers.size();
    return layout;
}

/* An IP packet that is not fragmented and carries UDP straight after the IP header (IPv6 without extension headers). Anything else is no ADU. */
std::optional<UdpPacket> parseUdpPacket(const uint8_t *data, size_t length)
{
    UdpPacket result;
    if (length < sizeof(iphdr)) return std::nullopt;
    const unsigned version = data[0] >> 4;
    if (version == 4) {
        const iphdr *ip = reinterpret_cast<const iphdr*>(data);
        const size_t header_length = static_cast<size_t>(ip->ihl) * 4;
        const size_t total = ntohs(ip->tot_len);
        if (header_length < sizeof(iphdr) || total > length || header_length + sizeof(udphdr) > total) return std::nullopt;
        if (ip->protocol != IPPROTO_UDP) return std::nullopt;
        if ((ntohs(ip->frag_off) & 0x3fff) != 0) return std::nullopt; // a fragment holds no whole datagram
        const udphdr *udp = reinterpret_cast<const udphdr*>(data + header_length);
        const size_t udp_length = ntohs(udp->uh_ulen);
        if (udp_length < sizeof(udphdr) || header_length + udp_length > total) return std::nullopt;
        result.udpOffset = header_length;
        result.payloadOffset = header_length + sizeof(udphdr);
        result.payloadLength = udp_length - sizeof(udphdr);
        result.destinationPort = ntohs(udp->uh_dport);
        result.flowKey.assign(reinterpret_cast<const uint8_t*>(&ip->daddr), reinterpret_cast<const uint8_t*>(&ip->daddr) + sizeof(ip->daddr));
    } else if (version == 6) {
        if (length < sizeof(ip6_hdr) + sizeof(udphdr)) return std::nullopt;
        const ip6_hdr *ip = reinterpret_cast<const ip6_hdr*>(data);
        const size_t payload = ntohs(ip->ip6_plen);
        if (ip->ip6_nxt != IPPROTO_UDP || sizeof(ip6_hdr) + payload > length || payload < sizeof(udphdr)) return std::nullopt;
        const udphdr *udp = reinterpret_cast<const udphdr*>(data + sizeof(ip6_hdr));
        const size_t udp_length = ntohs(udp->uh_ulen);
        if (udp_length < sizeof(udphdr) || udp_length > payload) return std::nullopt;
        result.ipv6 = true;
        result.udpOffset = sizeof(ip6_hdr);
        result.payloadOffset = sizeof(ip6_hdr) + sizeof(udphdr);
        result.payloadLength = udp_length - sizeof(udphdr);
        result.destinationPort = ntohs(udp->uh_dport);
        result.flowKey.assign(reinterpret_cast<const uint8_t*>(&ip->ip6_dst), reinterpret_cast<const uint8_t*>(&ip->ip6_dst) + sizeof(ip->ip6_dst));
    } else {
        return std::nullopt;
    }
    result.flowKey.push_back(static_cast<uint8_t>(result.destinationPort >> 8));
    result.flowKey.push_back(static_cast<uint8_t>(result.destinationPort & 0xff));
    return result;
}

/* The IP packet made of the headers given (the IP header and the UDP header, up to the payload), the destination port, and the UDP payload: the
   lengths and the checksums of the headers are made again. */
std::vector<uint8_t> makeUdpPacket(const std::vector<uint8_t> &headers, in_port_t destination_port, const uint8_t *payload, size_t length)
{
    const UdpPacket layout = layoutOfHeaders(headers);
    std::vector<uint8_t> packet(headers);
    packet.insert(packet.end(), payload, payload + length);
    const size_t udp_length = sizeof(udphdr) + length;

    udphdr *udp = reinterpret_cast<udphdr*>(packet.data() + layout.udpOffset);
    udp->uh_dport = htons(destination_port);
    udp->uh_ulen = htons(static_cast<uint16_t>(udp_length));
    udp->uh_sum = 0;

    uint16_t sum = 0;
    if (!layout.ipv6) {
        iphdr *ip = reinterpret_cast<iphdr*>(packet.data());
        ip->tot_len = htons(static_cast<uint16_t>(packet.size()));
        ip->check = 0;
        ip->check = Packet::checksum(ip, layout.udpOffset);
        struct {
            struct in_addr saddr;
            struct in_addr daddr;
            uint8_t zero;
            uint8_t protocol;
            uint16_t udp_len;
        } pseudo = {{ip->saddr}, {ip->daddr}, 0, IPPROTO_UDP, udp->uh_ulen};
        sum = Packet::addChecksum(Packet::checksum(&pseudo, sizeof(pseudo)), udp, udp_length);
    } else {
        ip6_hdr *ip = reinterpret_cast<ip6_hdr*>(packet.data());
        ip->ip6_plen = htons(static_cast<uint16_t>(udp_length));
        struct {
            struct in6_addr saddr;
            struct in6_addr daddr;
            uint32_t udp_len;
            uint16_t zero1;
            uint8_t zero2;
            uint8_t protocol;
        } pseudo = {ip->ip6_src, ip->ip6_dst, htonl(static_cast<uint32_t>(udp_length)), 0, 0, IPPROTO_UDP};
        sum = Packet::addChecksum(Packet::checksum(&pseudo, sizeof(pseudo)), udp, udp_length);
    }
    udp->uh_sum = (sum == 0) ? 0xffff : sum; // all zeros means that there is no checksum
    return packet;
}

} // anonymous namespace

// public:

PacketMbmsFec::PacketMbmsFec(const Settings &settings)
    :PacketFEC()
    ,m_settings(settings)
    ,m_encoder()
    ,m_started(false)
    ,m_stopTimer(false)
{
    m_settings.oti.validate();
    m_encoder = std::make_unique<Encoder>(m_settings.oti);
}

PacketMbmsFec::~PacketMbmsFec()
{
    stop();
}

in_port_t PacketMbmsFec::repairPortOf(in_port_t flow_port)
{
    return (flow_port == 65535) ? static_cast<in_port_t>(65534) : static_cast<in_port_t>(flow_port + 1);
}

std::optional<PacketMbmsFec::Settings> PacketMbmsFec::settingsOf(const DistributionSession &session, bool forward_only, size_t mtu)
{
    const auto &create_req_data = session.distributionSessionReqData();
    if (!create_req_data || !create_req_data->getDistSession()) return std::nullopt;
    const auto &fec_information = create_req_data->getDistSession()->getFecInformation();
    if (!fec_information || !fec_information.value() || fec_information.value()->getFecScheme() != kFecSchemeMbms) return std::nullopt;
    if (fec_information.value()->getFecOverHead() < 0) throw std::out_of_range("fecOverHead must not be negative");

    const auto &options = App::self().context()->packetFec;
    Settings settings;
    settings.oti = LibFlute::PacketFec::Oti{options.symbolSize, options.maxSourceBlockLength};
    settings.oti.validate();
    settings.overheadPercent = static_cast<uint32_t>(fec_information.value()->getFecOverHead());
    settings.blockDuration = std::chrono::milliseconds(options.sourceBlockMilliseconds);
    /* A repair packet is a UDP datagram in an IP packet that the tunnel can carry: the largest IP header and the UDP header are taken off the MTU. */
    constexpr size_t headers = sizeof(ip6_hdr) + sizeof(udphdr);
    settings.maxRepairPayload = (mtu > headers) ? (mtu - headers) : 0;
    settings.repairPort = options.repairPort;
    settings.forwardOnly = forward_only;
    settings.flowPort = forward_only ? 0 : session.getSsmPort().port();
    return settings;
}

std::string PacketMbmsFec::problemWithFecInformation(const std::shared_ptr<reftools::mbstf::DistSession> &dist_session)
{
    if (!dist_session || !dist_session->getPktDistributionData() || !dist_session->getFecInformation() || !dist_session->getFecInformation().value()) {
        return std::string();
    }
    const auto &fec = dist_session->getFecInformation().value();
    /* The MBMS FEC scheme is the only one that the specification gives to the UDP flows of the Transparent delivery method. */
    if (fec->getFecScheme() != kFecSchemeMbms) {
        return "fecInformation.fecScheme " + fec->getFecScheme() + " is not supported with pktDistributionData: this MBSTF applies the MBMS FEC scheme, " +
               std::string(kFecSchemeMbms) + ", to a Packet Distribution Session";
    }
    if (fec->getFecOverHead() < 0) return "fecInformation.fecOverHead must not be negative";
    const auto &options = App::self().context()->packetFec;
    const auto &flow = dist_session->getUpTrafficFlowInfo();
    if (options.repairPort && flow && flow.value() && static_cast<uint16_t>(flow.value()->getPortNumber()) == *options.repairPort) {
        return "mbstf.packetFec.repairPort is the destination port of the flow of the session, and the FEC repair packets have a port of their own";
    }
    return std::string();
}

void PacketMbmsFec::reconfigure(const Settings &settings)
{
    settings.oti.validate();
    std::lock_guard<std::mutex> lock(m_mutex);
    completeBlock();
    const uint16_t next_block = m_encoder->source_block_number();
    m_settings = settings;
    m_encoder = std::make_unique<Encoder>(m_settings.oti, next_block);
    m_wake.notify_all();
}

bool PacketMbmsFec::start()
{
    std::lock_guard<std::mutex> lock(m_mutex);
    if (!m_started) {
        m_started = true;
        m_stopTimer = false;
        m_timer = std::thread([this]() { timer(); });
    }
    return true;
}

bool PacketMbmsFec::isStarted()
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_started;
}

bool PacketMbmsFec::stop()
{
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_started) completeBlock(); // the packets that went out are not left without their repair
        m_started = false;
        m_stopTimer = true;
        m_wake.notify_all();
    }
    if (m_timer.joinable()) m_timer.join();
    return true;
}

bool PacketMbmsFec::flush()
{
    std::lock_guard<std::mutex> lock(m_mutex);
    completeBlock();
    return true;
}

bool PacketMbmsFec::processPacket(Packet &buffer)
{
    bool forward_only;
    in_port_t flow_port;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (!m_started) return false;
        forward_only = m_settings.forwardOnly;
        flow_port = m_settings.flowPort;
    }

    Adu adu;
    if (!forward_only) {
        const auto payload = buffer.payload();
        adu.payload.assign(payload.begin(), payload.end());
        adu.destinationPort = flow_port;
        adu.flowId = 0;
        return fecProtect(buffer, std::move(adu));
    }

    const auto ip_packet = buffer.payload();
    const auto layout = parseUdpPacket(ip_packet.data(), ip_packet.size());
    if (!layout) {
        /* The FEC protects the UDP payload and nothing else, so an IP packet that carries something else goes on as it is. */
        std::lock_guard<std::mutex> lock(m_mutex);
        return sendPacket(buffer);
    }
    adu.headers.assign(ip_packet.data(), ip_packet.data() + layout->payloadOffset);
    adu.payload.assign(ip_packet.data() + layout->payloadOffset, ip_packet.data() + layout->payloadOffset + layout->payloadLength);
    adu.destinationPort = layout->destinationPort;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        auto flow = m_flows.find(layout->flowKey);
        if (flow == m_flows.end()) {
            if (m_flows.size() >= 256) {
                ogs_warn("Packet FEC: more than 256 UDP flows in the session, packet dropped (the flow identifier has 8 bits)");
                return false;
            }
            flow = m_flows.emplace(layout->flowKey, static_cast<uint8_t>(m_flows.size())).first;
        }
        adu.flowId = flow->second;
    }
    return fecProtect(buffer, std::move(adu));
}

// private:

bool PacketMbmsFec::fecProtect(const Packet &original, Adu &&adu)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    if (!m_started) return false;

    if (!m_encoder->fits(adu.payload.size())) completeBlock();
    if (!m_encoder->fits(adu.payload.size())) {
        /* No source block can hold it, and a source packet has to be one that the receiver can take the Source FEC Payload ID from. */
        ogs_warn("Packet FEC: a UDP payload of %zu octets does not fit in a source block of %u symbols of %u octets, packet dropped",
                 adu.payload.size(), static_cast<unsigned>(m_settings.oti.max_source_block_length), static_cast<unsigned>(m_settings.oti.symbol_size));
        return false;
    }
    if (m_encoder->empty()) {
        m_blockDeadline = std::chrono::steady_clock::now() + m_settings.blockDuration;
        m_blockHeaders = adu.headers;
        m_wake.notify_all();
    }

    // The original UDP packet goes on as a FEC source packet: the payload and the Source FEC Payload ID.
    // Basis: 3GPP TS 26.346 V19.3.0, clause 8.2.2.4.
    const std::vector<uint8_t> source_packet = m_encoder->add(adu.flowId, adu.payload.data(), adu.payload.size());
    const bool sent = sendSource(original, adu, source_packet);
    if (m_encoder->source_block_length() >= m_settings.oti.max_source_block_length) completeBlock();
    return sent;
}

bool PacketMbmsFec::sendSource(const Packet &original, const Adu &adu, const std::vector<uint8_t> &source_packet)
{
    if (!m_settings.forwardOnly) {
        Packet packet = original.withPayload(source_packet.data(), source_packet.size());
        return sendPacket(packet);
    }
    const std::vector<uint8_t> ip_packet = makeUdpPacket(adu.headers, adu.destinationPort, source_packet.data(), source_packet.size());
    Packet packet = original.withPayload(ip_packet.data(), ip_packet.size());
    return sendPacket(packet);
}

void PacketMbmsFec::completeBlock()
{
    m_blockDeadline.reset();
    if (m_encoder->empty()) return;
    const uint32_t source_symbols = m_encoder->source_block_length();
    uint64_t repair_symbols = (static_cast<uint64_t>(source_symbols) * m_settings.overheadPercent + 99) / 100;
    repair_symbols = std::min<uint64_t>(repair_symbols, 0xffffu - source_symbols); // the Encoding Symbol ID has 16 bits
    const size_t room = (m_settings.maxRepairPayload > LibFlute::PacketFec::REPAIR_FEC_PAYLOAD_ID_LENGTH) ?
                        (m_settings.maxRepairPayload - LibFlute::PacketFec::REPAIR_FEC_PAYLOAD_ID_LENGTH) : 0;
    const uint32_t symbols_per_packet = std::max<uint32_t>(1, static_cast<uint32_t>(room / m_settings.oti.symbol_size));
    // The repair symbols of the source block go in FEC repair packets, which are sent to a destination port of their own.
    // Basis: 3GPP TS 26.346 V19.3.0, clause 8.2.2.1.
    std::vector<std::vector<uint8_t>> repair_packets;
    try {
        repair_packets = m_encoder->finish(static_cast<uint32_t>(repair_symbols), symbols_per_packet);
    } catch (const std::exception &ex) {
        ogs_error("Packet FEC: no repair packets for the source block: %s", ex.what());
        return;
    }
    for (const auto &repair_packet : repair_packets) sendRepair(repair_packet);
}

bool PacketMbmsFec::sendRepair(const std::vector<uint8_t> &repair_packet)
{
    if (!m_settings.forwardOnly) {
        const in_port_t port = m_settings.repairPort.value_or(repairPortOf(m_settings.flowPort));
        Packet packet(repair_packet.data(), repair_packet.size(), false);
        packet.destinationPort(port);
        return sendPacket(packet);
    }
    if (m_blockHeaders.empty()) return false;
    /* The repair packets have the addresses of the first packet of the block, and go to the repair port: the one next to the port of that packet, when none is configured. */
    std::vector<uint8_t> headers = m_blockHeaders;
    const UdpPacket layout = layoutOfHeaders(headers);
    if (!layout.ipv6) reinterpret_cast<iphdr*>(headers.data())->frag_off = 0; // a repair packet may be fragmented, whatever the source packet asked
    const in_port_t first_port = ntohs(reinterpret_cast<const udphdr*>(headers.data() + layout.udpOffset)->uh_dport);
    const in_port_t port = m_settings.repairPort.value_or(repairPortOf(first_port));
    const std::vector<uint8_t> ip_packet = makeUdpPacket(headers, port, repair_packet.data(), repair_packet.size());
    Packet packet(ip_packet.data(), ip_packet.size(), true);
    return sendPacket(packet);
}

void PacketMbmsFec::timer()
{
    std::unique_lock<std::mutex> lock(m_mutex);
    while (!m_stopTimer) {
        if (!m_blockDeadline) {
            m_wake.wait(lock);
        } else if (m_wake.wait_until(lock, *m_blockDeadline) == std::cv_status::timeout && m_blockDeadline &&
                   std::chrono::steady_clock::now() >= *m_blockDeadline) {
            completeBlock(); // the time of the block is up
        }
    }
}

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
