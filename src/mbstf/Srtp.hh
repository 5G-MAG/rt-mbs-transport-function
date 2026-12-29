#ifndef _MBS_TF_SRTP_HH_
#define _MBS_TF_SRTP_HH_
/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: SRTP and SRTCP for the streaming data of a Packet Distribution Session
 ******************************************************************************
 * Copyright: (C)2026 British Broadcasting Corporation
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

#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <array>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <vector>

#include "common.hh"

MBSTF_NAMESPACE_START

/** The protection of MBMS streaming data, TS 33.246 clause 6.6.2: SRTP of RFC 3711 with the MTK as the master key and the salt that comes with it as the master salt, the key
 * derivation rate zero (the policy that the MBSF puts in the MSK message), AES in counter mode and HMAC-SHA1 authentication with the tag of RFC 4771 (the Roll-over Counter Carrying
 * transform in its mode 2, RCCm2: the ROC in the tag of the packets whose sequence number is a multiple of R, a plain tag in the others), the MKI (MSK ID || MTK ID) in each packet.
 * SRTCP shares the master key and the master salt and carries the same MKI (clause 6.6.2.1A). The sender side only: this is what the MBSTF does; the receiver is the UE.
 *
 * Pure functions on octets and a context that holds the state of the streams (the roll-over counter and the highest sequence number of each SSRC, the SRTCP index of each SSRC).
 */
namespace srtp {

using Bytes = std::vector<uint8_t>;

/** The octets of the AES-128 counter mode keystream that start at the 16 octet counter block \p iv (RFC 3711 clause 4.1.1: the 128 bit counter is increased by one per block). */
inline Bytes keystream(const Bytes &key, const std::array<uint8_t, 16> &iv, size_t length)
{
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    Bytes zeros(length, 0), out(length + 16);
    int written = 0;
    if (!ctx || EVP_EncryptInit_ex(ctx.get(), EVP_aes_128_ctr(), nullptr, key.data(), iv.data()) != 1 ||
        EVP_EncryptUpdate(ctx.get(), out.data(), &written, zeros.data(), static_cast<int>(length)) != 1) {
        throw std::runtime_error("AES-128 counter mode failed");
    }
    out.resize(static_cast<size_t>(written));
    return out;
}

/** The session key of \p length octets that RFC 3711 clause 4.3.1 derives from the master key and salt for the label (0x00 encryption key, 0x01 authentication key, 0x02 salt of SRTP,
 * 0x03, 0x04 and 0x05 the same for SRTCP) with a key derivation rate of zero, so that (index DIV key_derivation_rate) is zero: the master salt with the label XORed into its
 * eighth octet is the input block of AES-CM, shifted left by 16 bits. */
inline Bytes deriveKey(const Bytes &master_key, const Bytes &master_salt, uint8_t label, size_t length)
{
    std::array<uint8_t, 16> iv{};
    for (size_t i = 0; i < 14; i++) iv[i] = master_salt[i];
    iv[7] ^= label;
    return keystream(master_key, iv, length);
}

/** The HMAC-SHA1 of the data under the key. */
inline Bytes hmacSha1(const Bytes &key, const Bytes &data)
{
    Bytes out(20);
    unsigned int length = 0;
    HMAC(EVP_sha1(), key.data(), static_cast<int>(key.size()), data.data(), data.size(), out.data(), &length);
    return out;
}

/** The counter block of RFC 3711 clause 4.1.1: (salt * 2^16) XOR (SSRC * 2^64) XOR (index * 2^16), \p index being the 48 bit packet index (ROC || SEQ) of SRTP or the 31 bit
 * index of SRTCP. */
inline std::array<uint8_t, 16> counterBlock(const Bytes &session_salt, uint32_t ssrc, uint64_t index)
{
    std::array<uint8_t, 16> iv{};
    for (size_t i = 0; i < 14; i++) iv[i] = session_salt[i];
    for (int i = 0; i < 4; i++) iv[4 + i] ^= static_cast<uint8_t>(ssrc >> (24 - 8 * i));
    for (int i = 0; i < 6; i++) iv[8 + i] ^= static_cast<uint8_t>(index >> (40 - 8 * i));
    return iv;
}

/** The parameters of the policy of the MSK message that the MBSTF applies. */
struct Policy {
    uint16_t rocRate = 1;      ///< R of RFC 4771: the ROC is in the tag of the packets whose sequence number is a multiple of R
    size_t macOctets = 10;     ///< the length of the MAC of the tag: 80 bits, the length that RFC 3711 gives and that TS 33.246 clause 6.6.2.1 NOTE 3 has with the ROC of 4 octets
    bool encryptRtcp = true;   ///< SRTCP is encrypted (optional in TS 33.246 clause 6.6.2.1A; the SRTCP policy of the MSK message says it is)
};

/** Whether the octets are an RTCP packet and not an RTP packet, by the rule of RFC 5761 clause 4: the second octet is the packet type of a sender report, a receiver report, a source
 * description, a goodbye, an application packet, a feedback message or an extended report (200 to 207), which an RTP payload type with the marker bit does not reach. */
inline bool looksLikeRtcp(const uint8_t *data, size_t length)
{
    return length >= 8 && (data[0] >> 6) == 2 && data[1] >= 200 && data[1] <= 207;
}

/** Whether the octets are an RTP packet: version 2 and the whole of the fixed header, the CSRC list and the extension. */
inline bool looksLikeRtp(const uint8_t *data, size_t length)
{
    return length >= 12 && (data[0] >> 6) == 2 && !looksLikeRtcp(data, length);
}

/** The sender of the SRTP and SRTCP packets of the streams of one Distribution Session. Safe to call from several threads. */
class Sender {
public:
    /**
     * @param master_key The MTK, 16 octets
     * @param master_salt The master salt that comes with it, 14 octets
     * @param mki The Master Key Identifier, MSK ID || MTK ID (6 octets), written in each packet
     * @param policy The policy
     */
    Sender(const Bytes &master_key, const Bytes &master_salt, const Bytes &mki, const Policy &policy = Policy())
        : m_mki(mki)
        , m_policy(policy)
    {
        if (master_key.size() != 16 || master_salt.size() != 14) throw std::invalid_argument("SRTP takes a master key of 16 octets and a master salt of 14");
        if (policy.rocRate == 0) throw std::invalid_argument("the ROC transmission rate is not zero");
        if (policy.macOctets < 4 || policy.macOctets > 20) throw std::invalid_argument("the MAC of the tag is 4 to 20 octets");
        m_rtp = {deriveKey(master_key, master_salt, 0x00, 16), deriveKey(master_key, master_salt, 0x01, 20), deriveKey(master_key, master_salt, 0x02, 14)};
        m_rtcp = {deriveKey(master_key, master_salt, 0x03, 16), deriveKey(master_key, master_salt, 0x04, 20), deriveKey(master_key, master_salt, 0x05, 14)};
    }

    /** The SRTP packet of an RTP packet, nothing when the octets are not one. The packet index of the SSRC is that of RFC 3711 clause 3.3.1: the roll-over counter is
     * increased when the sequence number wraps. */
    std::optional<Bytes> protectRtp(const uint8_t *data, size_t length)
    {
        if (!looksLikeRtp(data, length)) return std::nullopt;
        const size_t csrc = data[0] & 0x0f;
        size_t header = 12 + 4 * csrc;
        if (length < header) return std::nullopt;
        if (data[0] & 0x10) {
            if (length < header + 4) return std::nullopt;
            header += 4 + 4 * static_cast<size_t>((data[header + 2] << 8) | data[header + 3]);
            if (length < header) return std::nullopt;
        }
        const uint16_t seq = static_cast<uint16_t>((data[2] << 8) | data[3]);
        const uint32_t ssrc = (uint32_t(data[8]) << 24) | (uint32_t(data[9]) << 16) | (uint32_t(data[10]) << 8) | uint32_t(data[11]);

        uint32_t roc;
        {
            std::lock_guard<std::mutex> guard(m_mutex);
            roc = nextRoc(m_streams[ssrc], seq);
        }
        const uint64_t index = (uint64_t(roc) << 16) | seq;

        Bytes out(data, data + length);
        const Bytes stream = keystream(m_rtp.encryption, counterBlock(m_rtp.salt, ssrc, index), length - header);
        for (size_t i = header; i < length; i++) out[i] ^= stream[i - header];

        // The authenticated portion is the header and the encrypted payload; the ROC is added to what the HMAC is taken of, and the MKI is not part of it.
        Bytes signed_data(out);
        for (int i = 0; i < 4; i++) signed_data.push_back(static_cast<uint8_t>(roc >> (24 - 8 * i)));
        Bytes mac = hmacSha1(m_rtp.authentication, signed_data);
        mac.resize(m_policy.macOctets);

        out.insert(out.end(), m_mki.begin(), m_mki.end());
        // RCCm2: the packets whose sequence number is a multiple of R carry the ROC in front of the MAC, the others the MAC only.
        if (seq % m_policy.rocRate == 0) {
            for (int i = 0; i < 4; i++) out.push_back(static_cast<uint8_t>(roc >> (24 - 8 * i)));
        }
        out.insert(out.end(), mac.begin(), mac.end());
        return out;
    }

    /** The SRTCP packet of an RTCP packet, nothing when the octets are not one. The first eight octets stay in the clear. */
    std::optional<Bytes> protectRtcp(const uint8_t *data, size_t length)
    {
        if (!looksLikeRtcp(data, length)) return std::nullopt;
        const uint32_t ssrc = (uint32_t(data[4]) << 24) | (uint32_t(data[5]) << 16) | (uint32_t(data[6]) << 8) | uint32_t(data[7]);
        uint32_t index;
        {
            std::lock_guard<std::mutex> guard(m_mutex);
            uint32_t &next = m_rtcpIndex[ssrc];
            index = next;
            next = (next + 1) & 0x7fffffff;
        }
        Bytes out(data, data + length);
        if (m_policy.encryptRtcp && length > 8) {
            const Bytes stream = keystream(m_rtcp.encryption, counterBlock(m_rtcp.salt, ssrc, index), length - 8);
            for (size_t i = 8; i < length; i++) out[i] ^= stream[i - 8];
        }
        const uint32_t e_and_index = (m_policy.encryptRtcp ? 0x80000000u : 0u) | index;
        for (int i = 0; i < 4; i++) out.push_back(static_cast<uint8_t>(e_and_index >> (24 - 8 * i)));
        // The authenticated portion is the RTCP packet as it is sent, the E flag and the index; the MKI follows it and is not part of it.
        Bytes mac = hmacSha1(m_rtcp.authentication, out);
        mac.resize(m_policy.macOctets);
        out.insert(out.end(), m_mki.begin(), m_mki.end());
        out.insert(out.end(), mac.begin(), mac.end());
        return out;
    }

    /** The protection of an RTP or RTCP packet, nothing when the octets are neither. */
    std::optional<Bytes> protect(const uint8_t *data, size_t length)
    {
        if (looksLikeRtcp(data, length)) return protectRtcp(data, length);
        return protectRtp(data, length);
    }

    /** Carry on from where \p previous left off: the roll-over counters and the SRTCP indices of the streams it protected, so that a new MTK does not take a stream back to ROC zero. */
    void takeStateOf(Sender &previous)
    {
        std::scoped_lock guard(m_mutex, previous.m_mutex);
        m_streams = previous.m_streams;
        m_rtcpIndex = previous.m_rtcpIndex;
    }

private:
    struct SessionKeys {
        Bytes encryption, authentication, salt;
    };
    struct Stream {
        bool started = false;
        uint16_t highest = 0;
        uint32_t roc = 0;
    };

    /** The ROC of a packet of the stream that has the sequence number: increased when the number has wrapped (it is far below the highest and not far above it), the previous
     * ROC for a packet from before the wrap (it is far above the highest). The state moves with the packets that are in order. */
    static uint32_t nextRoc(Stream &stream, uint16_t seq)
    {
        if (!stream.started) {
            stream.started = true;
            stream.highest = seq;
            return stream.roc;
        }
        if (seq < stream.highest && stream.highest - seq > 0x8000) {
            stream.roc++;
            stream.highest = seq;
            return stream.roc;
        }
        if (seq > stream.highest && seq - stream.highest > 0x8000) return stream.roc - 1;
        if (seq > stream.highest) stream.highest = seq;
        return stream.roc;
    }

    Bytes m_mki;
    Policy m_policy;
    SessionKeys m_rtp, m_rtcp;
    std::mutex m_mutex;
    std::map<uint32_t, Stream> m_streams;
    std::map<uint32_t, uint32_t> m_rtcpIndex;
};

}

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
#endif /* _MBS_TF_SRTP_HH_ */
