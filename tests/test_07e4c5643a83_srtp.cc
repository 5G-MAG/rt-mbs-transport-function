/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: SRTP and SRTCP of the streaming data, unit test
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Case 07e4c5643a83 (the MBSTF protects the data of a Distribution Session with the MTK), the streaming half: the RTP and RTCP packets of a Packet Distribution Session are protected with SRTP
 * and SRTCP under the MTK. Covers Srtp.hh without the daemon (test_07e4c5643a83_srtp_daemon.cc starts one).
 *
 * TS 33.246 V19.0.0 clause 6.6.2.1: "When it is required to protect MBMS streaming data SRTP (Secure Real-time Transport Protocol) as defined in RFC 3711 [11] shall be used."
 *
 * TS 33.246 V19.0.0 clause 6.6.2.1: "MTK shall be used as the master key in SRTP key derivation to derive the SRTP session keys as defined in section 4.3 of RFC 3711 [11]."
 *
 * TS 33.246 V19.0.0 clause 6.6.2.1: "The form of MKI shall be a concatenation of MSK ID and MTK ID, i.e. MKI = (MSK ID || MTK ID)."
 *
 * TS 33.246 V19.0.0 clause 6.6.2.1: "The SRTP authentication tag shall be appended to the packets as defined in RFC 4771 [22]."
 *
 * TS 33.246 V19.0.0 clause 6.6.2.1A: "SRTCP shall share master key and master salt with the corresponding SRTP stream;"
 *
 * TS 33.246 V19.0.0 clause 6.6.2.1A: "SRTCP packets shall carry the same MKI field value as the corresponding SRTP stream;"
 *
 * TS 33.246 V19.0.0 clause 6.6.2.1A: "SRTCP packets shall be integrity protected as defined in RFC 3711 [11];"
 *
 * The primitives are checked against the test vectors of the SRTP specification, appendix B (the keystream of AES in counter mode, B.2, and the session keys of the key derivation with a key derivation rate of
 * zero, B.3). The packets are read by a receiver that the test makes from the SRTP specification (clauses 3 and 4) and the RCC transform specification (clause 2) with OpenSSL's AES in ECB mode (the counter blocks are made here, apart
 * from Srtp.hh) and HMAC, and uses the estimation of the packet index of the SRTP specification, appendix A: it checks the MKI, the MAC (with the ROC that the tag carries when there is one), decrypts, and
 * keeps its own ROC across the wrap of the sequence number. The tag is that of RCCm2 with the ROC in every Rth packet and a MAC of 10 octets (80 bits) in all.
 */

#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <array>
#include <cstdio>
#include <map>
#include <string>
#include <vector>

#include "Srtp.hh"
#include "SrtpTestSupport.hh"

using namespace com::fiveg_mag::ref_tools::mbstf;
using Bytes = std::vector<uint8_t>;
using namespace srtptest;

static int g_pass = 0, g_fail = 0;

static void check(bool ok, const std::string &what)
{
    std::printf("%s: %s %s.\n", ok ? "INFO" : "ERROR", what.c_str(), ok ? "passed" : "failed");
    ok ? g_pass++ : g_fail++;
}

int main()
{
    /* the keystream and the key derivation: the vectors of the SRTP specification, appendix B */
    {
        const Bytes key = fromHex("2B7E151628AED2A6ABF7158809CF4F3C");
        std::array<uint8_t, 16> iv{};
        const Bytes f0 = fromHex("F0F1F2F3F4F5F6F7F8F9FAFBFCFD0000");
        std::copy(f0.begin(), f0.end(), iv.begin());
        const Bytes stream = srtp::keystream(key, iv, 48);
        check(stream == fromHex("E03EAD0935C95E80E166B16DD92B4EB4D23513162B02D0F72A43A2FE4A5F97AB41E95B3BB0A2E8DD477901E4FCA894C0"), "the keystream is that of the test vector of the SRTP specification, test vector B.2 for its first three blocks");
        const auto block = srtp::counterBlock(fromHex("F0F1F2F3F4F5F6F7F8F9FAFBFCFD"), 0, 0);
        check(Bytes(block.begin(), block.end()) == f0, "the counter block of ROC 0, sequence number 0 and SSRC 0 is the salt followed by two zero octets");

        const Bytes master_key = fromHex("E1F97A0D3E018BE0D64FA32C06DE4139");
        const Bytes master_salt = fromHex("0EC675AD498AFEEBB6960B3AABE6");
        check(srtp::deriveKey(master_key, master_salt, 0x00, 16) == fromHex("C61E7A93744F39EE10734AFE3FF7A087"), "the cipher key derived from the master key is that of the SRTP specification, test vectors B.3");
        check(srtp::deriveKey(master_key, master_salt, 0x02, 14) == fromHex("30CBBC08863D8C85D49DB34A9AE1"), "the cipher salt is that of appendix B.3");
        check(srtp::deriveKey(master_key, master_salt, 0x01, 20) == fromHex("CEBE321F6FF7716B6FD4AB49AF256A156D38BAA4"), "the first 20 octets of the auth key are those of appendix B.3");
        check(sessionKey(master_key, master_salt, 0x01, 20) == fromHex("CEBE321F6FF7716B6FD4AB49AF256A156D38BAA4"), "and the receiver of the test derives the same");
    }

    const Bytes key = sequence(16, 0x40), salt = sequence(14, 0x80);
    const Bytes mki = {0x00, 0x01, 0x00, 0x02, 0x00, 0x07};   // MSK ID 00010002 || MTK ID 0007

    /* RTP, with R of 1: the ROC and a MAC of 10 octets in every packet, over the wrap of the sequence number */
    {
        srtp::Policy policy;
        policy.rocRate = 1;
        srtp::Sender sender(key, salt, mki, policy);
        Receiver receiver(key, salt, mki, 1);
        bool all_ok = true, lengths = true, clear_header = true, encrypted = true, rocs = true;
        unsigned sizes[] = {0, 1, 15, 16, 17, 160, 1200};
        uint16_t seq = 65530;
        for (unsigned round = 0; round < 12; round++, seq++) {
            const Bytes plain = rtpPacket(seq, 0x11223344, sizes[round % 7], round % 3, round % 2);
            const auto out = sender.protectRtp(plain.data(), plain.size());
            if (!out) { all_ok = false; continue; }
            lengths = lengths && out->size() == plain.size() + 6 + 4 + 10;
            const size_t header = plain.size() - sizes[round % 7];
            clear_header = clear_header && std::equal(plain.begin(), plain.begin() + static_cast<long>(header), out->begin());
            if (sizes[round % 7] >= 16) encrypted = encrypted && !std::equal(plain.begin() + static_cast<long>(header), plain.end(), out->begin() + static_cast<long>(header));
            const Received r = receiver.rtp(*out);
            all_ok = all_ok && r.ok && r.plain == plain;
            const uint32_t expected_roc = seq >= 65530 && round < 6 ? 0 : 1;   // 65530 to 65535 are the first six, then the sequence number wraps
            rocs = rocs && r.ok && r.roc == expected_roc;
            if (!r.ok) std::printf("      round %u: %s\n", round, r.why.c_str());
        }
        check(all_ok, "an RTP packet is protected so that the receiver of the test verifies its MAC and gets back the packet (payloads of 0 to 1200 octets, CSRCs, a header extension)");
        check(lengths, "the packet is the header, the encrypted payload, the 6 octets of the MKI, the ROC of 4 octets and the 10 octets of the MAC");
        check(clear_header, "the RTP header, with its CSRCs and its extension, is not encrypted");
        check(encrypted, "the payload is encrypted");
        check(rocs, "the ROC in the tags is 0 until the sequence number wraps and 1 after it");
    }

    /* the MKI is what comes before the tag, and the key of the MKI is the one of the MSK ID and the MTK ID */
    {
        srtp::Sender sender(key, salt, mki);
        const Bytes plain = rtpPacket(100, 7, 20);
        const auto out = sender.protectRtp(plain.data(), plain.size());
        check(out && Bytes(out->begin() + static_cast<long>(plain.size()), out->begin() + static_cast<long>(plain.size()) + 6) == mki, "the MKI that follows the encrypted payload is MSK ID || MTK ID");
        Receiver wrong(key, salt, sequence(6, 0x10), 1);
        check(out && !wrong.rtp(*out).ok, "a receiver that has another MKI for the key does not take the packet");
        Receiver other_key(sequence(16, 0x41), salt, mki, 1);
        check(out && !other_key.rtp(*out).ok, "nor one that has another key");
    }

    /* RTP, with R of 4: the ROC only in the packets whose sequence number is a multiple of 4 (RCCm2), the plain tag in the others */
    {
        srtp::Policy policy;
        policy.rocRate = 4;
        srtp::Sender sender(key, salt, mki, policy);
        Receiver receiver(key, salt, mki, 4);
        bool all_ok = true, lengths = true;
        for (uint16_t seq = 65533; seq != 6; seq++) {
            const Bytes plain = rtpPacket(seq, 0x55667788, 30);
            const auto out = sender.protectRtp(plain.data(), plain.size());
            if (!out) { all_ok = false; continue; }
            lengths = lengths && out->size() == plain.size() + 6 + (seq % 4 == 0 ? 4 : 0) + 10;
            const Received r = receiver.rtp(*out);
            all_ok = all_ok && r.ok && r.plain == plain;
            if (!r.ok) std::printf("      seq %u: %s\n", seq, r.why.c_str());
        }
        check(all_ok, "with R of 4 the packets verify and decrypt, those with the ROC and those without, over the wrap of the sequence number");
        check(lengths, "the packets whose sequence number is a multiple of 4 have 4 octets more: the ROC");
    }

    /* the streams of two SSRCs have a ROC of their own, and a packet that was late from before a wrap has the ROC from before it */
    {
        srtp::Sender sender(key, salt, mki);
        Receiver receiver(key, salt, mki, 1);
        auto send = [&](uint16_t seq, uint32_t ssrc) {
            const Bytes plain = rtpPacket(seq, ssrc, 24);
            const auto out = sender.protectRtp(plain.data(), plain.size());
            const Received r = out ? receiver.rtp(*out) : Received();
            return std::make_pair(r.ok && r.plain == plain, r.roc);
        };
        bool a = send(65534, 1).first, b = send(65535, 1).first, c = send(0, 1).first;
        check(a && b && c, "the packets of a stream across the wrap are taken");
        const auto late = send(65535, 1);   // after the wrap: from before it
        check(late.first && late.second == 0, "a packet from before the wrap that comes after it has the ROC from before it");
        const auto after = send(1, 1);
        check(after.first && after.second == 1, "and the next packet in order has the new ROC");
        const auto other = send(65535, 2);
        check(other.first && other.second == 0, "a stream of another SSRC begins at ROC 0 whatever the first stream has reached");
    }

    /* SRTCP: the sender report, encrypted from its ninth octet, with the E flag and the index, the MKI and the tag */
    {
        srtp::Sender sender(key, salt, mki);
        Receiver receiver(key, salt, mki, 1);
        const Bytes plain = rtcpPacket(0x01020304);
        const auto first = sender.protectRtcp(plain.data(), plain.size());
        check(first && first->size() == plain.size() + 4 + 6 + 10, "an SRTCP packet is the RTCP packet, the E flag and index of 4 octets, the MKI of 6 and the tag of 10");
        check(first && std::equal(plain.begin(), plain.begin() + 8, first->begin()) && !std::equal(plain.begin() + 8, plain.end(), first->begin() + 8), "the first eight octets are in the clear and the rest is encrypted");
        const Received r0 = first ? receiver.rtcp(*first) : Received();
        check(r0.ok && r0.plain == plain && r0.hadRoc && r0.roc == 0, "the receiver of the test verifies the MAC over the packet, the E flag and the index, and decrypts it; the E flag is set and the index is 0 (" + r0.why + ")");
        const auto second = sender.protectRtcp(plain.data(), plain.size());
        const Received r1 = second ? receiver.rtcp(*second) : Received();
        check(r1.ok && r1.plain == plain && r1.roc == 1, "the next packet of the SSRC has the index 1");
        check(first && second && *first != *second, "and is not the same octets");
        const Bytes other = rtcpPacket(0x0a0b0c0d);
        const auto o = sender.protectRtcp(other.data(), other.size());
        const Received ro = o ? receiver.rtcp(*o) : Received();
        check(ro.ok && ro.plain == other && ro.roc == 0, "another SSRC has an index of its own");
        Bytes tampered = *first;
        tampered[10] ^= 1;
        check(!receiver.rtcp(tampered).ok, "a changed octet makes the MAC fail");

        srtp::Policy clear;
        clear.encryptRtcp = false;
        srtp::Sender plain_sender(key, salt, mki, clear);
        const auto unencrypted = plain_sender.protectRtcp(plain.data(), plain.size());
        const Received ru = unencrypted ? receiver.rtcp(*unencrypted) : Received();
        check(unencrypted && !ru.hadRoc && ru.ok && ru.plain == plain && std::equal(plain.begin(), plain.end(), unencrypted->begin()), "with SRTCP encryption off the packet is in the clear, with the E flag clear, and still has its tag");
    }

    /* what is RTP, RTCP, or neither */
    {
        srtp::Sender sender(key, salt, mki);
        const Bytes rtp = rtpPacket(1, 1, 10), rtcp = rtcpPacket(1);
        check(srtp::looksLikeRtp(rtp.data(), rtp.size()) && !srtp::looksLikeRtcp(rtp.data(), rtp.size()), "an RTP packet is told from an RTCP packet by the packet type, RFC 5761");
        check(srtp::looksLikeRtcp(rtcp.data(), rtcp.size()) && !srtp::looksLikeRtp(rtcp.data(), rtcp.size()), "and the other way");
        const Bytes stun = {0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
        const Bytes tiny = {0x80, 96, 0, 1};
        check(!sender.protect(stun.data(), stun.size()) && !sender.protect(tiny.data(), tiny.size()) && !sender.protect(nullptr, 0), "a datagram that is neither (version not 2, shorter than a header) is not protected");
        Bytes truncated_ext = rtpPacket(3, 1, 0, 0, true);
        truncated_ext.resize(14);
        check(!sender.protect(truncated_ext.data(), truncated_ext.size()), "an RTP packet that ends inside its header extension is not protected");
        const auto via = sender.protect(rtp.data(), rtp.size());
        check(via && via->size() == rtp.size() + 6 + 4 + 10, "protect() takes an RTP packet as SRTP");
        const auto via_rtcp = sender.protect(rtcp.data(), rtcp.size());
        check(via_rtcp && via_rtcp->size() == rtcp.size() + 4 + 6 + 10, "and an RTCP packet as SRTCP");
    }

    /* the settings that cannot be */
    {
        bool threw = false;
        try { srtp::Sender(sequence(15, 0), salt, mki); } catch (const std::invalid_argument &) { threw = true; }
        check(threw, "a master key of 15 octets is refused");
        threw = false;
        try { srtp::Sender(key, sequence(16, 0), mki); } catch (const std::invalid_argument &) { threw = true; }
        check(threw, "a master salt of 16 octets is refused");
        threw = false;
        srtp::Policy zero;
        zero.rocRate = 0;
        try { srtp::Sender(key, salt, mki, zero); } catch (const std::invalid_argument &) { threw = true; }
        check(threw, "an R of zero is refused (RFC 4771: R is a non-zero integer)");
    }

    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
