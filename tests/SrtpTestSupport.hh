#ifndef _MBS_TF_TESTS_SRTP_TEST_SUPPORT_HH_
#define _MBS_TF_TESTS_SRTP_TEST_SUPPORT_HH_
/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: a receiver of SRTP and SRTCP, for the tests
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* What the tests of SRTP share: a receiver that is made from the SRTP specification (clauses 3 and 4) and the RCC transform specification (clause 2) with OpenSSL's AES in ECB mode (the counter
 * blocks are made here, apart from Srtp.hh) and HMAC, and uses the estimation of the packet index of the SRTP specification, appendix A. It checks the MKI, the MAC (with the ROC that the tag
 * carries when there is one), decrypts, and keeps its own ROC across the wrap of the sequence number. The tag is that of RCCm2 with the ROC in every Rth packet and a MAC of 10 octets (80 bits). */

#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace srtptest {

using Bytes = std::vector<uint8_t>;

inline Bytes fromHex(const std::string &hex)
{
    Bytes out;
    for (size_t i = 0; i + 1 < hex.size(); i += 2) out.push_back(static_cast<uint8_t>(std::stoi(hex.substr(i, 2), nullptr, 16)));
    return out;
}

inline Bytes sequence(size_t n, uint8_t first)
{
    Bytes out(n);
    for (size_t i = 0; i < n; i++) out[i] = static_cast<uint8_t>(first + i);
    return out;
}

/* A block of AES in ECB mode: the receiver's own counter mode is made of it. */
inline Bytes aesBlock(const Bytes &key, const std::array<uint8_t, 16> &block)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    Bytes out(32);
    int n = 0, m = 0;
    EVP_EncryptInit_ex(ctx, EVP_aes_128_ecb(), nullptr, key.data(), nullptr);
    EVP_CIPHER_CTX_set_padding(ctx, 0);
    EVP_EncryptUpdate(ctx, out.data(), &n, block.data(), 16);
    EVP_EncryptFinal_ex(ctx, out.data() + n, &m);
    EVP_CIPHER_CTX_free(ctx);
    out.resize(16);
    return out;
}

/* The keystream of the SRTP specification, clause 4.1.1, from the counter block: block j is AES(key, IV + j). */
inline Bytes ctrKeystream(const Bytes &key, std::array<uint8_t, 16> iv, size_t length)
{
    Bytes out;
    while (out.size() < length) {
        const Bytes block = aesBlock(key, iv);
        out.insert(out.end(), block.begin(), block.end());
        for (int i = 15; i >= 0 && ++iv[i] == 0; i--) {}
    }
    out.resize(length);
    return out;
}

inline Bytes hmacSha1(const Bytes &key, const Bytes &data)
{
    Bytes out(20);
    unsigned int n = 0;
    HMAC(EVP_sha1(), key.data(), static_cast<int>(key.size()), data.data(), data.size(), out.data(), &n);
    return out;
}

/* the SRTP specification, clauses 4.3.1 and 4.3.3, with a key derivation rate of zero: x = key_id XOR master_salt, key_id = label || 000000000000, the input block x * 2^16, AES-CM. */
inline Bytes sessionKey(const Bytes &master_key, const Bytes &master_salt, uint8_t label, size_t length)
{
    std::array<uint8_t, 16> block{};
    for (size_t i = 0; i < 14; i++) block[i] = master_salt[i];
    block[7] ^= label;
    return ctrKeystream(master_key, block, length);
}

inline std::array<uint8_t, 16> counterBlock(const Bytes &salt, uint32_t ssrc, uint64_t index)
{
    std::array<uint8_t, 16> b{};
    for (size_t i = 0; i < 14; i++) b[i] = salt[i];
    for (int i = 0; i < 4; i++) b[4 + i] ^= static_cast<uint8_t>(ssrc >> (24 - 8 * i));
    for (int i = 0; i < 6; i++) b[8 + i] ^= static_cast<uint8_t>(index >> (40 - 8 * i));
    return b;
}

struct Received {
    bool ok = false;
    std::string why;
    Bytes plain;           // the RTP packet (or RTCP packet) as it was before protection
    uint32_t roc = 0;
    bool hadRoc = false;
    size_t tagOctets = 0;
};

/* The receiver of the test. */
class Receiver {
public:
    Receiver(const Bytes &key, const Bytes &salt, const Bytes &mki, uint16_t r) : m_mki(mki), m_r(r)
    {
        m_ke = sessionKey(key, salt, 0x00, 16);
        m_ka = sessionKey(key, salt, 0x01, 20);
        m_ks = sessionKey(key, salt, 0x02, 14);
        m_cke = sessionKey(key, salt, 0x03, 16);
        m_cka = sessionKey(key, salt, 0x04, 20);
        m_cks = sessionKey(key, salt, 0x05, 14);
    }

    Received rtp(const Bytes &p)
    {
        Received r;
        auto fail = [&](const char *why) { r.why = why; return r; };
        if (p.size() < 12) return fail("short");
        const uint16_t seq = static_cast<uint16_t>((p[2] << 8) | p[3]);
        const uint32_t ssrc = (uint32_t(p[8]) << 24) | (uint32_t(p[9]) << 16) | (uint32_t(p[10]) << 8) | p[11];
        const size_t csrc = p[0] & 15;
        size_t header = 12 + 4 * csrc;
        if (p[0] & 0x10) header += 4 + 4 * ((size_t(p[header + 2]) << 8) | p[header + 3]);
        const bool has_roc = (seq % m_r) == 0;
        r.tagOctets = (has_roc ? 4 : 0) + 10;
        if (p.size() < header + m_mki.size() + r.tagOctets) return fail("shorter than header, MKI and tag");
        const size_t tag_at = p.size() - r.tagOctets;
        const size_t mki_at = tag_at - m_mki.size();
        if (!std::equal(m_mki.begin(), m_mki.end(), p.begin() + static_cast<long>(mki_at))) return fail("the MKI is not the one of the key");
        // the index of the SRTP specification, appendix A, from the highest sequence number that was received
        uint32_t roc = m_roc;
        if (m_started) {
            if (m_highest < 32768) roc = (seq - m_highest > 32768) ? m_roc - 1 : m_roc;
            else roc = (m_highest - 32768 > seq) ? m_roc + 1 : m_roc;
        }
        if (has_roc) {
            r.hadRoc = true;
            roc = (uint32_t(p[tag_at]) << 24) | (uint32_t(p[tag_at + 1]) << 16) | (uint32_t(p[tag_at + 2]) << 8) | p[tag_at + 3];
        }
        Bytes authenticated(p.begin(), p.begin() + static_cast<long>(mki_at));
        for (int i = 0; i < 4; i++) authenticated.push_back(static_cast<uint8_t>(roc >> (24 - 8 * i)));
        const Bytes mac = hmacSha1(m_ka, authenticated);
        const size_t mac_at = tag_at + (has_roc ? 4 : 0);
        if (!std::equal(mac.begin(), mac.begin() + 10, p.begin() + static_cast<long>(mac_at))) return fail("the MAC does not verify");
        const uint64_t index = (uint64_t(roc) << 16) | seq;
        r.plain.assign(p.begin(), p.begin() + static_cast<long>(mki_at));
        const Bytes stream = ctrKeystream(m_ke, counterBlock(m_ks, ssrc, index), mki_at - header);
        for (size_t i = header; i < mki_at; i++) r.plain[i] ^= stream[i - header];
        if (!m_started || roc > m_roc || (roc == m_roc && seq > m_highest)) { m_roc = roc; m_highest = seq; }
        m_started = true;
        r.roc = roc;
        r.ok = true;
        return r;
    }

    Received rtcp(const Bytes &p)
    {
        Received r;
        auto fail = [&](const char *why) { r.why = why; return r; };
        const size_t tag = 10;
        if (p.size() < 8 + 4 + m_mki.size() + tag) return fail("short");
        const size_t tag_at = p.size() - tag, mki_at = tag_at - m_mki.size(), e_at = mki_at - 4;
        if (!std::equal(m_mki.begin(), m_mki.end(), p.begin() + static_cast<long>(mki_at))) return fail("the MKI is not the one of the key");
        const Bytes mac = hmacSha1(m_cka, Bytes(p.begin(), p.begin() + static_cast<long>(mki_at)));
        if (!std::equal(mac.begin(), mac.begin() + 10, p.begin() + static_cast<long>(tag_at))) return fail("the MAC does not verify");
        const uint32_t e_index = (uint32_t(p[e_at]) << 24) | (uint32_t(p[e_at + 1]) << 16) | (uint32_t(p[e_at + 2]) << 8) | p[e_at + 3];
        const uint32_t ssrc = (uint32_t(p[4]) << 24) | (uint32_t(p[5]) << 16) | (uint32_t(p[6]) << 8) | p[7];
        r.plain.assign(p.begin(), p.begin() + static_cast<long>(e_at));
        r.roc = e_index & 0x7fffffff;
        if (e_index & 0x80000000u) {
            const Bytes stream = ctrKeystream(m_cke, counterBlock(m_cks, ssrc, e_index & 0x7fffffff), e_at - 8);
            for (size_t i = 8; i < e_at; i++) r.plain[i] ^= stream[i - 8];
        }
        r.hadRoc = (e_index & 0x80000000u) != 0;   // here: the E flag
        r.ok = true;
        return r;
    }

private:
    Bytes m_mki, m_ke, m_ka, m_ks, m_cke, m_cka, m_cks;
    uint16_t m_r;
    bool m_started = false;
    uint16_t m_highest = 0;
    uint32_t m_roc = 0;
};

/* An RTP packet: 12 octets of header (V=2, payload type 96, the sequence number, a timestamp, the SSRC), the CSRCs and the extension asked for, and the payload. */
inline Bytes rtpPacket(uint16_t seq, uint32_t ssrc, size_t payload, unsigned csrcs = 0, bool extension = false)
{
    Bytes p = {static_cast<uint8_t>(0x80 | csrcs | (extension ? 0x10 : 0)), 96, static_cast<uint8_t>(seq >> 8), static_cast<uint8_t>(seq), 0, 0, 0x10, 0x00,
               static_cast<uint8_t>(ssrc >> 24), static_cast<uint8_t>(ssrc >> 16), static_cast<uint8_t>(ssrc >> 8), static_cast<uint8_t>(ssrc)};
    for (unsigned i = 0; i < csrcs; i++) p.insert(p.end(), {0xc0, 0x00, 0x00, static_cast<uint8_t>(i)});
    if (extension) p.insert(p.end(), {0xbe, 0xde, 0x00, 0x01, 0x11, 0x22, 0x33, 0x44});
    for (size_t i = 0; i < payload; i++) p.push_back(static_cast<uint8_t>(seq + i * 3));
    return p;
}

/* An RTCP sender report with an SDES packet after it: 28 octets of the report, then the SDES. */
inline Bytes rtcpPacket(uint32_t ssrc)
{
    Bytes p = {0x80, 200, 0x00, 0x06, static_cast<uint8_t>(ssrc >> 24), static_cast<uint8_t>(ssrc >> 16), static_cast<uint8_t>(ssrc >> 8), static_cast<uint8_t>(ssrc)};
    for (int i = 0; i < 20; i++) p.push_back(static_cast<uint8_t>(0x30 + i));
    const Bytes sdes = {0x81, 202, 0x00, 0x03, static_cast<uint8_t>(ssrc >> 24), static_cast<uint8_t>(ssrc >> 16), static_cast<uint8_t>(ssrc >> 8), static_cast<uint8_t>(ssrc), 0x01, 0x04, 'm', 'b', 's', 'f', 0, 0};
    p.insert(p.end(), sdes.begin(), sdes.end());
    return p;
}


}

#endif /* _MBS_TF_TESTS_SRTP_TEST_SUPPORT_HH_ */
