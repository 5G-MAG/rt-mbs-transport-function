#ifndef MBSTF_MBS_AS_INGEST_HH
#define MBSTF_MBS_AS_INGEST_HH
/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: who may publish objects to the MBS AS server
 ******************************************************************************
 * License: 5G-MAG Public License v1
 *
 * Licensed under the License terms and conditions for use, reproduction, and
 * distribution of 5G-MAG software (the "License").  You may not use this file
 * except in compliance with the License.  You may obtain a copy of the License at
 * https://www.5g-mag.com/reference-tools.  Unless required by applicable law or
 * agreed to in writing, software distributed under the License is distributed on
 * an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express
 * or implied.
 *
 * See the License for the specific language governing permissions and limitations
 * under the License.
 */

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <array>
#include <cstring>
#include <optional>
#include <string>
#include <vector>

#include "common.hh"

MBSTF_NAMESPACE_START

/** The push-based ingest endpoint of the MBS AS server (mbstf.mbsAsIngest): off unless it is configured, and then open to the client addresses of
 * its allowFrom list only.
 *
 * The MBS AS may be configured to ingest content from the MBSTF by push, and it is then the MBS AS that takes the objects that the MBSTF publishes.
 * What the endpoint takes is stored where the server serves objects from, so that anybody who can publish to it can change what the clients of the
 * repair are given. The clause does not say who may publish, so the clients are the operator's to name, and an endpoint that names none is not
 * started.
 * Basis: 3GPP TS 26.502 V19.6.0, clause 4.3.4.
 */
class MbsAsIngest {
public:
    /** A range of client addresses: an address on its own, or an address with the length of a prefix ("10.0.0.0/8"). */
    class Prefix {
    public:
        /** The range that \p text names, or none when it is not an IPv4 or IPv6 address, or has a prefix length that is not a number within the length
         * of an address. */
        static std::optional<Prefix> parse(const std::string &text)
        {
            const auto slash = text.find('/');
            const std::string address = text.substr(0, slash);
            Prefix prefix;
            unsigned length = 0;
            bool v4 = false;
            struct in_addr a4;
            struct in6_addr a6;
            if (inet_pton(AF_INET, address.c_str(), &a4) == 1) {
                v4 = true;
                // an IPv4 address is held as the IPv4-mapped IPv6 address that a dual-stack socket reports it as
                prefix.m_octets.fill(0);
                prefix.m_octets[10] = 0xff;
                prefix.m_octets[11] = 0xff;
                std::memcpy(prefix.m_octets.data() + 12, &a4, 4);
                length = 32;
            } else if (inet_pton(AF_INET6, address.c_str(), &a6) == 1) {
                std::memcpy(prefix.m_octets.data(), &a6, 16);
                length = 128;
            } else {
                return std::nullopt;
            }
            if (slash != std::string::npos) {
                const std::string digits = text.substr(slash + 1);
                if (digits.empty() || digits.size() > 3 || digits.find_first_not_of("0123456789") != std::string::npos) return std::nullopt;
                const unsigned given = static_cast<unsigned>(std::stoul(digits));
                if (given > length) return std::nullopt;
                length = given;
            }
            prefix.m_bits = v4 ? length + 96 : length;
            return prefix;
        }

        /** Whether the client at \p client (IPv4 or IPv6) is in the range. */
        bool contains(const struct sockaddr *client) const
        {
            std::array<unsigned char, 16> octets{};
            if (!client) return false;
            if (client->sa_family == AF_INET) {
                octets[10] = 0xff;
                octets[11] = 0xff;
                std::memcpy(octets.data() + 12, &reinterpret_cast<const struct sockaddr_in *>(client)->sin_addr, 4);
            } else if (client->sa_family == AF_INET6) {
                std::memcpy(octets.data(), &reinterpret_cast<const struct sockaddr_in6 *>(client)->sin6_addr, 16);
            } else {
                return false;
            }
            for (unsigned bit = 0; bit < m_bits; bit += 8) {
                const unsigned left = m_bits - bit;
                const unsigned char mask = left >= 8 ? 0xff : static_cast<unsigned char>(0xff << (8 - left));
                if ((octets[bit / 8] & mask) != (m_octets[bit / 8] & mask)) return false;
            }
            return true;
        }

    private:
        std::array<unsigned char, 16> m_octets{};
        unsigned m_bits = 0;
    };

    struct Settings {
        bool enabled = false;
        std::vector<Prefix> allowFrom;

        /** Whether the client at \p client may publish. */
        bool allows(const struct sockaddr *client) const
        {
            if (!enabled) return false;
            for (const auto &prefix : allowFrom) {
                if (prefix.contains(client)) return true;
            }
            return false;
        }
    };
};

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
#endif /* MBSTF_MBS_AS_INGEST_HH */
