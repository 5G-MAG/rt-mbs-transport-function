/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: the UDP datagram of an IP packet and its replacement
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

#ifndef _MBS_TF_ENCAPSULATED_UDP_HH_
#define _MBS_TF_ENCAPSULATED_UDP_HH_

#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

#include "common.hh"

MBSTF_NAMESPACE_START

/* The UDP datagram that an IPv4 or IPv6 packet carries, for a session that takes IP packets (PACKET_FORWARD_ONLY): where its payload is, and the packet that is the same with another
 * payload, with the lengths and the checksums that the other payload needs. A packet that is a fragment, that is not UDP, that has IPv6 headers that the checksum of UDP would have to
 * treat in a way of their own (a Routing header), or whose lengths do not agree is none of this and is left as it is by the caller. */
namespace encapudp {

using Bytes = std::vector<uint8_t>;

struct Location {
    size_t ipHeaderLength;   ///< the IPv4 header with its options, or the IPv6 header with its extension headers
    size_t payloadOffset;    ///< of the UDP payload, in the packet
    size_t payloadLength;    ///< what the UDP length says, less the UDP header
    bool ipv6;
};

namespace detail {

inline uint32_t sum16(const uint8_t *data, size_t length, uint32_t sum = 0)
{
    for (size_t i = 0; i + 1 < length; i += 2) sum += (static_cast<uint32_t>(data[i]) << 8) | data[i + 1];
    if (length % 2) sum += static_cast<uint32_t>(data[length - 1]) << 8;
    return sum;
}

inline uint16_t fold(uint32_t sum)
{
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return static_cast<uint16_t>(~sum);
}

}   // namespace detail

/** Where the UDP payload of the packet is, if the packet is an IPv4 or IPv6 packet of one datagram of UDP that is not in fragments. */
inline std::optional<Location> locate(const uint8_t *packet, size_t size)
{
    if (size < 20) return std::nullopt;
    Location where{};
    size_t udp = 0;
    if ((packet[0] >> 4) == 4) {
        const size_t header = static_cast<size_t>(packet[0] & 0x0f) * 4;
        const size_t total = (static_cast<size_t>(packet[2]) << 8) | packet[3];
        if (header < 20 || packet[9] != 17 || total < header + 8 || total > size) return std::nullopt;
        if ((((static_cast<unsigned>(packet[6]) << 8) | packet[7]) & 0x3fff) != 0) return std::nullopt;   // more fragments, or not the first
        udp = header;
        where.ipv6 = false;
        size = total;
    } else if ((packet[0] >> 4) == 6) {
        if (size < 40) return std::nullopt;
        const size_t length = (static_cast<size_t>(packet[4]) << 8) | packet[5];
        if (length == 0 || 40 + length > size) return std::nullopt;
        size = 40 + length;
        uint8_t next = packet[6];
        size_t offset = 40;
        while (next == 0 || next == 60) {   // Hop-by-Hop Options, Destination Options; any other header is not one that the checksum is computed over in the usual way
            if (offset + 8 > size) return std::nullopt;
            const size_t header = (static_cast<size_t>(packet[offset + 1]) + 1) * 8;
            next = packet[offset];
            offset += header;
        }
        if (next != 17 || offset + 8 > size) return std::nullopt;
        udp = offset;
        where.ipv6 = true;
    } else {
        return std::nullopt;
    }
    const size_t udp_length = (static_cast<size_t>(packet[udp + 4]) << 8) | packet[udp + 5];
    if (udp_length < 8 || udp + udp_length > size) return std::nullopt;
    where.ipHeaderLength = udp;
    where.payloadOffset = udp + 8;
    where.payloadLength = udp_length - 8;
    return where;
}

/** The packet with the payload of its UDP datagram replaced: the lengths of the IP header and of UDP are those of the new payload, the checksum of the IPv4 header is made again, and so is
 *  that of UDP (an IPv4 datagram that had none has none). Octets after the datagram, that the IP length does not count, are dropped. */
inline std::optional<Bytes> withPayload(const uint8_t *packet, size_t size, const Location &where, const uint8_t *payload, size_t payload_length)
{
    const size_t total = where.payloadOffset + payload_length;
    if (payload_length > 65535 - 8 || total > 65535 || (where.ipv6 && total - 40 > 65535)) return std::nullopt;
    if (total < where.payloadOffset || where.payloadOffset > size) return std::nullopt;
    Bytes out(packet, packet + where.payloadOffset);
    out.insert(out.end(), payload, payload + payload_length);
    const size_t udp = where.ipHeaderLength;
    const size_t udp_length = 8 + payload_length;
    out[udp + 4] = static_cast<uint8_t>(udp_length >> 8);
    out[udp + 5] = static_cast<uint8_t>(udp_length);
    const bool had_checksum = where.ipv6 || out[udp + 6] != 0 || out[udp + 7] != 0;
    out[udp + 6] = out[udp + 7] = 0;
    uint32_t pseudo = 0;
    if (where.ipv6) {
        const size_t ip_payload = total - 40;
        out[4] = static_cast<uint8_t>(ip_payload >> 8);
        out[5] = static_cast<uint8_t>(ip_payload);
        pseudo = detail::sum16(out.data() + 8, 32) + static_cast<uint32_t>(udp_length) + 17;   // the addresses, the upper-layer length and the next header of the pseudo-header
    } else {
        out[2] = static_cast<uint8_t>(total >> 8);
        out[3] = static_cast<uint8_t>(total);
        out[10] = out[11] = 0;
        const uint16_t header_checksum = detail::fold(detail::sum16(out.data(), udp));
        out[10] = static_cast<uint8_t>(header_checksum >> 8);
        out[11] = static_cast<uint8_t>(header_checksum);
        pseudo = detail::sum16(out.data() + 12, 8) + 17 + static_cast<uint32_t>(udp_length);
    }
    if (had_checksum) {
        uint16_t checksum = detail::fold(detail::sum16(out.data() + udp, udp_length, pseudo));
        if (checksum == 0) checksum = 0xffff;
        out[udp + 6] = static_cast<uint8_t>(checksum >> 8);
        out[udp + 7] = static_cast<uint8_t>(checksum);
    }
    return out;
}

}   // namespace encapudp

MBSTF_NAMESPACE_STOP

#endif /* _MBS_TF_ENCAPSULATED_UDP_HH_ */
/* vim:ts=8:sts=4:sw=4:expandtab:
 */
