#ifndef _MBS_TF_TESTS_MIKEY_TEST_SUPPORT_HH_
#define _MBS_TF_TESTS_MIKEY_TEST_SUPPORT_HH_
/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: a reader of the MIKEY message that carries an MTK, for the tests
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* What the tests of the MIKEY message of an MTK share: a reader of the message that is made from the text of RFC 3830 and RFC 4563 and uses nothing of the MBSTF or of rt-libflute:
 * the PRF of RFC 3830 clause 4.1.2 (written here, with OpenSSL's HMAC), the keys of clause 4.1.4, the verification of the MAC of the KEMAC payload (clause 5.2) and the decryption of its key
 * data in counter mode (clause 4.2.3), and the payloads of the message as TS 33.246 clause 6.4.5.3 has them. */

#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace miketest {

using Bytes = std::vector<uint8_t>;

inline Bytes hmacSha1(const Bytes &key, const Bytes &data)
{
    Bytes out(20);
    unsigned int length = 0;
    HMAC(EVP_sha1(), key.data(), static_cast<int>(key.size()), data.data(), data.size(), out.data(), &length);
    return out;
}

/* PRF(inkey, label) of RFC 3830 clause 4.1.2 for an input key of at most 256 bits: the first outLen octets of P(inkey, label, m), P being the concatenation of HMAC(s, A_i || label)
   with A_0 = label and A_i = HMAC(s, A_(i-1)). */
inline Bytes prf(const Bytes &inkey, const Bytes &label, size_t outLen)
{
    Bytes out, a = label;
    while (out.size() < outLen) {
        a = hmacSha1(inkey, a);
        Bytes input = a;
        input.insert(input.end(), label.begin(), label.end());
        const Bytes block = hmacSha1(inkey, input);
        out.insert(out.end(), block.begin(), block.end());
    }
    out.resize(outLen);
    return out;
}

inline Bytes be32(uint32_t v) { return {uint8_t(v >> 24), uint8_t(v >> 16), uint8_t(v >> 8), uint8_t(v)}; }

/* The key of RFC 3830 clause 4.1.4 for the constant: PRF(MSK, constant || 0xFF || csb_id || RAND). */
inline Bytes messageKey(const Bytes &msk, uint32_t constant, uint32_t csbId, const Bytes &rand, size_t length)
{
    Bytes label = be32(constant);
    label.push_back(0xff);
    const Bytes csb = be32(csbId);
    label.insert(label.end(), csb.begin(), csb.end());
    label.insert(label.end(), rand.begin(), rand.end());
    return prf(msk, label, length);
}

struct Decoded {
    bool ok = false;
    std::string why;
    uint8_t version = 0, dataType = 0, numCs = 0, csMapType = 0;
    bool vBit = false;
    uint32_t csbId = 0;
    uint8_t extType = 0;
    Bytes keyDomainId;
    uint32_t mskId = 0;
    uint16_t mtkId = 0;
    uint8_t timestampType = 0;
    uint32_t counter = 0;
    uint8_t keyType = 0xff, keyValidity = 0xff;
    Bytes key;
    std::optional<Bytes> salt;
    std::vector<uint8_t> payloadOrder;   ///< the type of each payload in the order in which they come
};

/* The MTK message: the payloads are walked by their next payload octets, the MAC is verified under the key that the MSK and the RAND give, and the key data is decrypted. */
inline Decoded decode(const Bytes &m, const Bytes &msk, const Bytes &rand)
{
    Decoded d;
    auto fail = [&](const char *why) { d.why = why; return d; };
    if (m.size() < 10 + 20) return fail("too short");
    d.version = m[0];
    d.dataType = m[1];
    uint8_t next = m[2];
    d.vBit = (m[3] & 0x80) != 0;
    d.csbId = (uint32_t(m[4]) << 24) | (uint32_t(m[5]) << 16) | (uint32_t(m[6]) << 8) | m[7];
    d.numCs = m[8];
    d.csMapType = m[9];
    size_t at = 10;
    const size_t end = m.size() - 20;   // the MAC is the last 20 octets
    Bytes encrypted;
    while (next != 0) {
        d.payloadOrder.push_back(next);
        if (at >= end) return fail("a payload begins after the end");
        const uint8_t following = m[at++];
        if (next == 21) {   // general extension: type, length, data
            if (at + 3 > end) return fail("short extension");
            d.extType = m[at];
            const size_t length = (size_t(m[at + 1]) << 8) | m[at + 2];
            at += 3;
            if (at + length > end) return fail("extension too long");
            size_t p = at;
            while (p < at + length) {   // Key ID type sub-payloads of RFC 4563
                const uint8_t type = m[p], len = m[p + 1];
                if (p + 2 + len > at + length) return fail("sub-payload too long");
                const Bytes id(m.begin() + p + 2, m.begin() + p + 2 + len);
                if (type == 0) d.keyDomainId = id;
                if (type == 1 && len == 4) d.mskId = (uint32_t(id[0]) << 24) | (uint32_t(id[1]) << 16) | (uint32_t(id[2]) << 8) | id[3];
                if (type == 2 && len == 2) d.mtkId = static_cast<uint16_t>((id[0] << 8) | id[1]);
                p += 2 + len;
            }
            at += length;
        } else if (next == 5) {   // timestamp: type, value
            d.timestampType = m[at];
            if (d.timestampType != 2 || at + 5 > end) return fail("not a counter timestamp");
            d.counter = (uint32_t(m[at + 1]) << 24) | (uint32_t(m[at + 2]) << 16) | (uint32_t(m[at + 3]) << 8) | m[at + 4];
            at += 5;
        } else if (next == 1) {   // KEMAC: encryption algorithm, length, data, MAC algorithm
            if (m[at] != 1) return fail("the encryption algorithm is not AES-CM");
            const size_t length = (size_t(m[at + 1]) << 8) | m[at + 2];
            if (at + 3 + length + 1 != end) return fail("the KEMAC payload does not end at the MAC");
            encrypted.assign(m.begin() + at + 3, m.begin() + at + 3 + length);
            if (m[at + 3 + length] != 1) return fail("the MAC algorithm is not HMAC-SHA-1");
            at += 3 + length + 1;
        } else {
            return fail("an unexpected payload");
        }
        next = following;
    }
    if (at != end) return fail("octets between the last payload and the MAC");

    const Bytes mac_key = messageKey(msk, 0x2D22AC75, d.csbId, rand, 20);
    const Bytes expected = hmacSha1(mac_key, Bytes(m.begin(), m.begin() + static_cast<long>(end)));
    if (!std::equal(expected.begin(), expected.end(), m.begin() + static_cast<long>(end))) return fail("the MAC does not verify");

    const Bytes encryption_key = messageKey(msk, 0x150533E1, d.csbId, rand, 16);
    const Bytes salt_key = messageKey(msk, 0x29B88916, d.csbId, rand, 14);
    std::array<uint8_t, 16> iv{};
    for (size_t i = 0; i < 14; i++) iv[i] = salt_key[i];
    const Bytes csb = be32(d.csbId);
    for (size_t i = 0; i < 4; i++) iv[2 + i] ^= csb[i];
    const Bytes counter = be32(d.counter);
    for (size_t i = 0; i < 4; i++) iv[10 + i] ^= counter[i];   // the 64 bit timestamp is the 32 bit counter with 4 zero octets in front
    Bytes plain(encrypted.size() + 16);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int written = 0;
    const bool ok = EVP_EncryptInit_ex(ctx, EVP_aes_128_ctr(), nullptr, encryption_key.data(), iv.data()) == 1 &&
                    EVP_EncryptUpdate(ctx, plain.data(), &written, encrypted.data(), static_cast<int>(encrypted.size())) == 1;
    EVP_CIPHER_CTX_free(ctx);
    if (!ok) return fail("decryption failed");
    plain.resize(static_cast<size_t>(written));

    // key data sub-payload: next payload, type and key validity, key length, key, salt length and salt (for TEK+salt), nothing for a validity of NULL
    if (plain.size() < 4 || plain[0] != 0) return fail("the key data is not a single sub-payload");
    d.keyType = plain[1] >> 4;
    d.keyValidity = plain[1] & 0x0f;
    const size_t key_length = (size_t(plain[2]) << 8) | plain[3];
    if (4 + key_length > plain.size()) return fail("key longer than the key data");
    d.key.assign(plain.begin() + 4, plain.begin() + 4 + static_cast<long>(key_length));
    size_t p = 4 + key_length;
    if (d.keyType == 1 || d.keyType == 3) {
        if (p + 2 > plain.size()) return fail("no salt length");
        const size_t salt_length = (size_t(plain[p]) << 8) | plain[p + 1];
        if (p + 2 + salt_length > plain.size()) return fail("salt longer than the key data");
        d.salt = Bytes(plain.begin() + static_cast<long>(p) + 2, plain.begin() + static_cast<long>(p) + 2 + static_cast<long>(salt_length));
        p += 2 + salt_length;
    }
    if (p != plain.size()) return fail("octets after the key data");
    d.ok = true;
    return d;
}

}

#endif /* _MBS_TF_TESTS_MIKEY_TEST_SUPPORT_HH_ */
