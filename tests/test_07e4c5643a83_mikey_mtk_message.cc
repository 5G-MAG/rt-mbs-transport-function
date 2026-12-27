/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: the MIKEY message that carries an MTK that the MBSTF made, unit test
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Case 07e4c5643a83 (the MBSTF and the MTK), the part of TS 33.501 clause W.4.1.2 that is the MBSTF's: the MBSTF makes the MTK and the MIKEY message that carries it under the MSK, and the
 * MBSF that has the MSK reads the MTK and its key identifier from the message. Covers MikeyMtkMessage.hh without the daemon (test_07e4c5643a83_mtk_generation.cc starts one).
 *
 * TS 33.501 V19.7.0 clause W.4.1.2: "When the MBSTF generates a new MTK, the MBSTF shall multicast the MTK and its key ID after protecting it using the MSK as specified in TS 33.246 [102]."
 *
 * TS 33.246 V19.0.0 clause 6.4.5.3: "The actual MTK key that is delivered is kept in the KEMAC payload. Only one MTK key can be transported in the KEMAC payload."
 *
 * TS 33.246 V19.0.0 clause 6.4.5.3: "The #CS field shall be set to zero, and no CS ID map info shall be present in the MTK message."
 *
 * TS 33.246 V19.0.0 clause 6.4.5.3: "Neither shall the SP payload be included in MTK messages."
 *
 * TS 33.246 V19.0.0 clause 6.4.5.3: "The KV (Key validity period) subfield shall be set to NULL in the KEMAC payload when MTK is transported."
 *
 * TS 33.246 V19.0.0 clause 6.4.5.3: "The Type subfield shall be set to value 0 (=TGK) in the KEMAC payload in all MTK delivery messages for download services."
 *
 * TS 33.246 V19.0.0 clause 6.4.5.3: "No salt shall be added to the KEMAC payload."
 *
 * TS 33.246 V19.0.0 clause 6.4.5.3: "The Type subfield shall be set to value 3 (=TEK + salt) in the KEMAC payload in all MTK delivery messages for streaming services."
 *
 * TS 33.246 V19.0.0 clause 6.4.5.3: "A 112 bit salt shall be added to the KEMAC payload in addition to the MTK."
 *
 * The message is read with the reader of MikeyTestSupport.hh, which is made from RFC 3830 and RFC 4563 and shares nothing with the MBSTF, and is compared octet for octet with the messages that the MBSSF
 * of the MBSF (rt-mbs-function, src/mbssf/Mikey.cc, buildMtkMessage) makes for the same MTK, MSK, MIKEY-RAND, CSB ID and counter: the hexadecimal strings below are what it gave for them.
 */

#include <cstdio>
#include <string>
#include <vector>

#include "MikeyMtkMessage.hh"
#include "MikeyTestSupport.hh"

using namespace com::fiveg_mag::ref_tools::mbstf;
using miketest::Bytes;

static int g_pass = 0, g_fail = 0;

static void check(bool ok, const std::string &what)
{
    std::printf("%s: %s %s.\n", ok ? "INFO" : "ERROR", what.c_str(), ok ? "passed" : "failed");
    ok ? g_pass++ : g_fail++;
}

static Bytes sequence(size_t n, uint8_t first)
{
    Bytes out(n);
    for (size_t i = 0; i < n; i++) out[i] = static_cast<uint8_t>(first + i);
    return out;
}

static std::string hex(const Bytes &b)
{
    static const char digits[] = "0123456789abcdef";
    std::string out;
    for (uint8_t x : b) { out += digits[x >> 4]; out += digits[x & 15]; }
    return out;
}

static mikeymtk::Message message()
{
    mikeymtk::Message m;
    m.keyDomainId = {0x13, 0x00, 0x62};
    m.mskId = 0x00010002;
    m.mtkId = 7;
    m.mtk = sequence(16, 0);
    m.csbId = 0x0a0b0c0d;
    m.counter = 5;
    return m;
}

/* What the MBSSF makes for message() with the MSK 20..2f and the MIKEY-RAND 90..9f, and with the salt 70..7d. */
static const char *const MBSSF_DOWNLOAD = "010015000a0b0c0d00010503000f00031300620104000100020202000701020000000500010014f78677746932291be942929a593ad9d3bb2b7e3e01ab6eadd01029be42f50557d451f0b5c0863b6a90";
static const char *const MBSSF_STREAMING = "010015000a0b0c0d00010503000f00031300620104000100020202000701020000000500010024f7b677746932291be942929a593ad9d3bb2b7e3e90001e26047efbf00b084ef14c06650c01275cc362be8ccddf61a55617762959c61a92f216";

int main()
{
    const Bytes msk = sequence(16, 0x20), rand = sequence(16, 0x90), salt = sequence(14, 0x70);

    /* a download service: the MTK is a TGK, with no salt */
    {
        const auto built = mikeymtk::build(message(), msk, rand);
        check(built.has_value(), "the message of an MTK is made");
        if (built) {
            check(hex(*built) == MBSSF_DOWNLOAD, "it is the message that the MBSSF makes for the same keys, octet for octet");
            const auto d = miketest::decode(*built, msk, rand);
            check(d.ok, "the reader of the test verifies its MAC under the keys that the MIKEY key derivation gives for the MSK and opens it (" + d.why + ")");
            check(d.version == 1 && d.dataType == 0 && !d.vBit && d.csbId == 0x0a0b0c0d, "the common header is version 1, the pre-shared key initiator message, no V bit, with the CSB ID");
            check(d.numCs == 0 && d.csMapType == 1, "no crypto session and the CS ID map type Empty map");
            check(d.payloadOrder == std::vector<uint8_t>({21, 5, 1}), "the payloads are the general extension, the timestamp and the KEMAC, and no SP payload nor MIKEY-RAND");
            check(d.extType == 3 && d.keyDomainId == Bytes({0x13, 0x00, 0x62}) && d.mskId == 0x00010002 && d.mtkId == 7, "the extension is of the type Key ID Information and names the Key Domain ID, the MSK ID and the MTK ID");
            check(d.timestampType == 2 && d.counter == 5, "the timestamp is a counter, of the value given");
            check(d.keyType == 0 && d.keyValidity == 0 && d.key == message().mtk && !d.salt, "the key is a TGK with a key validity of NULL, the MTK, and no salt");
        }
    }

    /* a streaming service: the MTK is a TEK with its salt */
    {
        auto m = message();
        m.salt = salt;
        const auto built = mikeymtk::build(m, msk, rand);
        check(built.has_value(), "the message of an MTK for a streaming service is made");
        if (built) {
            check(hex(*built) == MBSSF_STREAMING, "it is the message that the MBSSF makes for the same keys, octet for octet");
            const auto d = miketest::decode(*built, msk, rand);
            check(d.ok && d.keyType == 3 && d.keyValidity == 0 && d.key == m.mtk && d.salt && *d.salt == salt, "the key is a TEK with its salt, the MTK and the 112 bit salt, with a key validity of NULL (" + d.why + ")");
        }
    }

    /* the message that is not the one of this MSK, or of this MIKEY-RAND, does not open */
    {
        const auto built = mikeymtk::build(message(), msk, rand);
        if (built) {
            Bytes other = msk;
            other[0] ^= 1;
            check(!miketest::decode(*built, other, rand).ok, "another MSK does not open it");
            Bytes other_rand = rand;
            other_rand[15] ^= 1;
            check(!miketest::decode(*built, msk, other_rand).ok, "another MIKEY-RAND does not open it");
            Bytes changed = *built;
            changed[changed.size() / 2] ^= 1;
            check(!miketest::decode(changed, msk, rand).ok, "a message that is changed does not open");
        }
    }

    /* each part of the identification and the timestamp is what it was given */
    {
        auto m = message();
        m.counter = 0x01020304;
        m.mtkId = 65534;
        m.mskId = 0xaabbccdd;
        m.csbId = 0xdeadbeef;
        const auto built = mikeymtk::build(m, msk, rand);
        const auto d = built ? miketest::decode(*built, msk, rand) : miketest::Decoded();
        check(d.ok && d.counter == 0x01020304 && d.mtkId == 65534 && d.mskId == 0xaabbccdd && d.csbId == 0xdeadbeef && d.key == m.mtk, "the counter, the MTK ID, the MSK ID and the CSB ID are what was given (" + d.why + ")");
        auto next = m;
        next.counter++;
        const auto other = mikeymtk::build(next, msk, rand);
        check(built && other && *built != *other, "a new counter gives another message (the key data is encrypted under an IV that has the timestamp)");
    }

    /* what is not of the lengths of MBMS is not made */
    {
        auto m = message();
        m.mtk = sequence(15, 0);
        check(!mikeymtk::build(m, msk, rand), "an MTK of 15 octets is refused");
        m = message();
        m.salt = sequence(13, 0);
        check(!mikeymtk::build(m, msk, rand), "a salt of 13 octets is refused");
        check(!mikeymtk::build(message(), sequence(15, 0), rand), "an MSK of 15 octets is refused");
        check(!mikeymtk::build(message(), msk, sequence(15, 0)), "a MIKEY-RAND of 15 octets is refused");
    }

    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
