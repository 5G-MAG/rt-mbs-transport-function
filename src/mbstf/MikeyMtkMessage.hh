#ifndef _MBS_TF_MIKEY_MTK_MESSAGE_HH_
#define _MBS_TF_MIKEY_MTK_MESSAGE_HH_
/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: the MIKEY message that carries an MTK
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
#include <memory>
#include <optional>
#include <vector>

#include "MbmsDownloadProtection.h"

#include "common.hh"

MBSTF_NAMESPACE_START

/** The MIKEY message that delivers an MTK to the UEs, in the pre-shared key mode of RFC 3830 with the MSK as the pre-shared key, as TS 33.246 clause 6.4.5.3 has it (the same message
 * as the MBSSF of the MBSF makes with mtkMessage()): the common header (CS ID map type Empty map, no crypto session), the general extension payload that holds the Key Domain ID, the
 * MSK ID that protects the message and the MTK ID (RFC 4563), the timestamp payload of type counter (TS 33.246 clause 6.4.3), and the KEMAC payload whose key data is the MTK, a TGK
 * of a download service or a TEK with its salt for streaming, with a key validity of NULL, encrypted with AES in counter mode and authenticated with HMAC-SHA-1 under keys that RFC 3830
 * clause 4.1.4 derives from the MSK. No MIKEY-RAND payload: the MIKEY-RAND that was sent with the MSK is used (clause 6.4.5.3 NOTE). Pure functions.
 */
namespace mikeymtk {

using Bytes = std::vector<uint8_t>;

/** What a MTK message says. */
struct Message {
    std::array<uint8_t, 3> keyDomainId{};
    uint32_t mskId = 0;
    uint16_t mtkId = 0;
    Bytes mtk;                      ///< 16 octets
    std::optional<Bytes> salt;      ///< 14 octets: the master salt of SRTP, for a streaming service (the key is then a TEK with its salt); none for a download service (the key is a TGK)
    uint32_t csbId = 0;
    uint32_t counter = 0;           ///< the timestamp payload, a counter that grows with each new MTK message
};

namespace detail {

inline void put16(Bytes &out, uint16_t v) { out.push_back(static_cast<uint8_t>(v >> 8)); out.push_back(static_cast<uint8_t>(v)); }
inline void put32(Bytes &out, uint32_t v) { put16(out, static_cast<uint16_t>(v >> 16)); put16(out, static_cast<uint16_t>(v)); }

/** The key of RFC 3830 clause 4.1.4 for the constant: PRF(MSK, constant || 0xFF || csb_id || RAND). */
inline Bytes messageKey(const Bytes &msk, uint32_t constant, uint32_t csb_id, const Bytes &rand, size_t bits)
{
    Bytes label;
    put32(label, constant);
    label.push_back(0xff);
    put32(label, csb_id);
    label.insert(label.end(), rand.begin(), rand.end());
    return LibFlute::MbmsDownloadProtection::prf(msk, label, bits);
}

}

/** The message, nothing when the octets given are not of the lengths that MBMS has (an MSK, MTK and MIKEY-RAND of 16 octets, a salt of 14). */
inline std::optional<Bytes> build(const Message &m, const Bytes &msk, const Bytes &rand)
{
    using namespace detail;
    if (m.mtk.size() != 16 || msk.size() != 16 || rand.size() != 16 || (m.salt && m.salt->size() != 14)) return std::nullopt;

    // The keys: encryption 0x150533E1, authentication 0x2D22AC75, salt 0x29B88916. Basis: IETF RFC 3830, clause 4.1.4.
    const Bytes encryption_key = messageKey(msk, 0x150533E1, m.csbId, rand, 128);
    const Bytes authentication_key = messageKey(msk, 0x2D22AC75, m.csbId, rand, 160);
    const Bytes salt_key = messageKey(msk, 0x29B88916, m.csbId, rand, 112);

    // The key data sub-payload: next payload 0, the type (TGK 0 for a download service, TEK+salt 3 for streaming) and the key validity NULL, the MTK, and the salt when there is one.
    // Basis: 3GPP TS 33.246 V19.0.0, clause 6.4.5.3.
    Bytes sub;
    sub.push_back(0x00);
    sub.push_back(static_cast<uint8_t>((m.salt ? 3 : 0) << 4));
    put16(sub, static_cast<uint16_t>(m.mtk.size()));
    sub.insert(sub.end(), m.mtk.begin(), m.mtk.end());
    if (m.salt) {
        put16(sub, static_cast<uint16_t>(m.salt->size()));
        sub.insert(sub.end(), m.salt->begin(), m.salt->end());
    }

    // The key data is encrypted in counter mode with the IV (S XOR (0x0000 || CSB ID || T)) || 0x0000 and the 64 bit timestamp T. Basis: IETF RFC 3830, clause 4.2.3.
    std::array<uint8_t, 16> iv{};
    for (size_t i = 0; i < 14; i++) iv[i] = salt_key[i];
    iv[2] ^= static_cast<uint8_t>(m.csbId >> 24);
    iv[3] ^= static_cast<uint8_t>(m.csbId >> 16);
    iv[4] ^= static_cast<uint8_t>(m.csbId >> 8);
    iv[5] ^= static_cast<uint8_t>(m.csbId);
    for (int i = 0; i < 4; i++) iv[10 + i] ^= static_cast<uint8_t>(m.counter >> (24 - 8 * i));
    Bytes encrypted(sub.size() + 16);
    {
        std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
        int written = 0;
        if (!ctx || EVP_EncryptInit_ex(ctx.get(), EVP_aes_128_ctr(), nullptr, encryption_key.data(), iv.data()) != 1 ||
            EVP_EncryptUpdate(ctx.get(), encrypted.data(), &written, sub.data(), static_cast<int>(sub.size())) != 1) {
            return std::nullopt;
        }
        encrypted.resize(static_cast<size_t>(written));
    }

    // The common header: version 1, data type 0 (pre-shared key initiator message), next payload 21 (general extension), no V bit and the PRF function MIKEY-1, the CSB ID, no crypto
    // session and the CS ID map type Empty map (1). Basis: IETF RFC 4563, clause 5.
    Bytes out = {0x01, 0x00, 21, 0x00};
    put32(out, m.csbId);
    out.push_back(0x00);
    out.push_back(0x01);

    // The general extension payload of type Key ID Information (3): the sub-payloads of the Key Domain ID (type 0), the MSK ID (1) and the MTK ID (2). Next payload: the timestamp (5).
    // Basis: IETF RFC 4563, clause 4.
    Bytes info = {0x00, 0x03};
    info.insert(info.end(), m.keyDomainId.begin(), m.keyDomainId.end());
    info.push_back(0x01);
    info.push_back(0x04);
    put32(info, m.mskId);
    info.push_back(0x02);
    info.push_back(0x02);
    put16(info, m.mtkId);
    out.push_back(5);
    out.push_back(3);
    put16(out, static_cast<uint16_t>(info.size()));
    out.insert(out.end(), info.begin(), info.end());

    // The timestamp payload of type counter (2). Next payload: the KEMAC payload (1). Basis: 3GPP TS 33.246 V19.0.0, clause 6.4.3.
    out.push_back(1);
    out.push_back(2);
    put32(out, m.counter);

    // The KEMAC payload: the last one, AES-CM-128 and the encrypted key data, HMAC-SHA-1-160, and the MAC over everything before it. Basis: IETF RFC 3830, clause 6.2.
    out.push_back(0);
    out.push_back(1);
    put16(out, static_cast<uint16_t>(encrypted.size()));
    out.insert(out.end(), encrypted.begin(), encrypted.end());
    out.push_back(1);
    unsigned int mac_length = 0;
    Bytes mac(20);
    HMAC(EVP_sha1(), authentication_key.data(), static_cast<int>(authentication_key.size()), out.data(), out.size(), mac.data(), &mac_length);
    out.insert(out.end(), mac.begin(), mac.end());
    return out;
}

}

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
#endif /* _MBS_TF_MIKEY_MTK_MESSAGE_HH_ */
