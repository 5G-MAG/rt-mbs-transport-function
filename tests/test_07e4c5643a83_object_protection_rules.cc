/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: the MTK of mbstf.objectProtection, test of the rules that read it
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Case 07e4c5643a83 (the MBSTF protects the objects of a Distribution Session with the MTK), the settings of the MTK: what the operator gives is an MTK or it is refused, with
 * the reason. The pure rules of ObjectProtectionRules.hh, without the daemon (test_07e4c5643a83_object_protection.cc starts one).
 *
 * TS 33.246 V19.0.0 clause 6.3.2.1: "Key Domain ID = MCC || MNC and is 3 bytes long."
 *
 * TS 33.246 V19.0.0 clause 6.3.2.1: "MSK ID is 4 bytes long and with byte 0 and 1 containing the Key Group part, and byte 2 and 3 containing the Key Number part."
 *
 * TS 33.246 V19.0.0 clause 6.3.2.1: "The Key Group part value zero (0x0) is not allowed as it is reserved for future use."
 *
 * TS 33.246 V19.0.0 clause 6.3.2.1: "The Key Number part value zero (0x0) is reserved for special use to denote the current MSK."
 *
 * TS 33.246 V19.0.0 clause 6.3.3.1: "MTK ID is 2 bytes long sequence number and is used to distinguish MTKs that have the same Key Domain ID and MSK ID."
 *
 * TS 33.246 V19.0.0 clause 6.3.3.1: "The maximum value for MTK ID is disallowed (see clause 6.4.5.1)."
 *
 * The MTK is 16 octets, the length of the keys of MBMS (AES-128), and the MIKEY-RAND is at least 128 bits, as the RAND of RFC 3830 clause 4.1.1 is; the csb_id is the 32 bit CSB ID of the
 * common header of the MIKEY message. The Key Domain ID, the MSK ID and the MTK ID are the KeyID of TS 33.246 clause 6.6.3.2.
 */

#include <cstdio>
#include <map>
#include <string>
#include <vector>

#include "ObjectProtectionRules.hh"

using namespace com::fiveg_mag::ref_tools::mbstf;

static int g_pass = 0, g_fail = 0;

static void check(bool ok, const std::string &what)
{
    std::printf("%s: %s %s.\n", ok ? "INFO" : "ERROR", what.c_str(), ok ? "passed" : "failed");
    ok ? g_pass++ : g_fail++;
}

static std::map<std::string, std::string> good()
{
    return {{"keyDomainId", "130062"}, {"mskId", "00010002"}, {"mtkId", "7"}, {"mtk", "000102030405060708090a0b0c0d0e0f"},
            {"csbId", "16909060"}, {"mikeyRand", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}};
}

/* Whether the values are refused, and whether the reason names the setting. */
static bool refused(const std::map<std::string, std::string> &values, const std::string &setting)
{
    std::string problem;
    const auto mtk = objectprotection::parse(values, problem);
    return !mtk && problem.find("mbstf.objectProtection" + (setting.empty() ? std::string() : "." + setting)) != std::string::npos;
}

int main()
{
    /* the hexadecimal text */
    {
        using objectprotection::parseHex;
        check(parseHex("00ff7A") == std::vector<uint8_t>({0x00, 0xff, 0x7a}), "hexadecimal digits of either case are octets");
        check(parseHex("0x0102") == std::vector<uint8_t>({0x01, 0x02}), "a 0x prefix is allowed");
        check(!parseHex("") && !parseHex("0x") && !parseHex("abc") && !parseHex("zz") && !parseHex("00 11"), "nothing, an odd number of digits, and text that is not hexadecimal are not octets");
    }

    /* the URL of the key issuer */
    {
        using objectprotection::isUrl;
        check(isUrl("https://mbssf.example/keys") && isUrl("http://10.0.0.1:8080/k?a=b") && isUrl("custom+x-1.0://h"), "an absolute URL is a key issuer URL");
        check(!isUrl("") && !isUrl("mbssf.example/keys") && !isUrl("://x") && !isUrl("1http://x") && !isUrl("https://") && !isUrl("https://a b") && !isUrl("https://caf\xc3\xa9") && !isUrl("https://x\n"),
              "nothing, a URL with no scheme, one with no host, with a blank, with a character that is not ASCII, or a control character is not");
        check(!isUrl("https://" + std::string(65530, 'a')) && isUrl("https://" + std::string(65000, 'a')), "and its length is that of the 16 bit length of the box");
    }

    /* an MTK that is what the specification says it is */
    {
        std::string problem;
        const auto mtk = objectprotection::parse(good(), problem);
        check(mtk.has_value() && problem.empty(), "the settings of an MTK are taken");
        if (mtk) {
            check(mtk->mtk.key_domain_id[0] == 0x13 && mtk->mtk.key_domain_id[1] == 0x00 && mtk->mtk.key_domain_id[2] == 0x62, "the Key Domain ID is its 3 octets");
            check(mtk->mtk.msk_id == 0x00010002, "the MSK ID is its 4 octets");
            check(mtk->mtk.mtk_id == 7 && mtk->mtk.csb_id == 0x01020304 && mtk->mtk.key.size() == 16 && mtk->mtk.rand.size() == 16, "the MTK ID, the CSB ID, the MTK and the MIKEY-RAND are what was given");
            check(mtk->mtk.key_issuer_url.empty(), "there is no key issuer URL when none was given");
            check(LibFlute::MbmsDownloadProtection::key_id(mtk->mtk) == "EwBiAAEAAgAH", "and the KeyID is the base64 of Key Domain ID || MSK ID || MTK ID");
        }
    }

    /* the settings that are missing */
    for (const char *name : {"keyDomainId", "mskId", "mtkId", "mtk", "csbId", "mikeyRand"}) {
        auto values = good();
        values.erase(name);
        check(refused(values, ""), std::string("without ") + name + " the settings are refused and the reason says what is needed");
    }

    /* the settings that are no MTK */
    {
        auto v = good(); v["keyDomainId"] = "1300"; check(refused(v, "keyDomainId"), "a Key Domain ID of 2 octets is refused");
        v = good(); v["keyDomainId"] = "13006200"; check(refused(v, "keyDomainId"), "a Key Domain ID of 4 octets is refused");
        v = good(); v["mskId"] = "000100"; check(refused(v, "mskId"), "an MSK ID of 3 octets is refused");
        v = good(); v["mskId"] = "00000002"; check(refused(v, "mskId"), "an MSK ID whose Key Group part is zero is refused");
        v = good(); v["mskId"] = "00010000"; check(refused(v, "mskId"), "an MSK ID whose Key Number part is zero is refused, it names the current MSK and no MSK");
        v = good(); v["mskId"] = "0001000g"; check(refused(v, "mskId"), "an MSK ID that is not hexadecimal is refused");
        v = good(); v["mtkId"] = "0"; check(refused(v, "mtkId"), "an MTK ID of zero is refused, the first is above it");
        v = good(); v["mtkId"] = "65535"; check(refused(v, "mtkId"), "the maximum MTK ID is refused");
        v = good(); v["mtkId"] = "-1"; check(refused(v, "mtkId"), "a negative MTK ID is refused");
        v = good(); v["mtkId"] = "seven"; check(refused(v, "mtkId"), "an MTK ID that is no number is refused");
        v = good(); v["mtkId"] = "65534"; std::string problem;
        check(objectprotection::parse(v, problem).has_value(), "the MTK ID below the maximum is taken");
        v = good(); v["mtk"] = "000102030405060708090a0b0c0d0e"; check(refused(v, "mtk"), "an MTK of 15 octets is refused");
        v = good(); v["mtk"] = "000102030405060708090a0b0c0d0e0f10"; check(refused(v, "mtk"), "an MTK of 17 octets is refused");
        v = good(); v["csbId"] = "4294967296"; check(refused(v, "csbId"), "a CSB ID that is more than 32 bits is refused");
        v = good(); v["csbId"] = "0xffffffff";
        const auto csb = objectprotection::parse(v, problem);
        check(csb && csb->mtk.csb_id == 0xffffffffu, "a CSB ID in hexadecimal is taken");
        v = good(); v["csbId"] = "0x1"; const auto odd = objectprotection::parse(v, problem);
        check(odd && odd->mtk.csb_id == 1, "and one with an odd number of digits");
        v = good(); v["csbId"] = "12x"; check(refused(v, "csbId"), "a CSB ID that is no number is refused");
        v = good(); v["mikeyRand"] = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; check(refused(v, "mikeyRand"), "a MIKEY-RAND of 15 octets is refused");
        v = good(); v["mikeyRand"] = std::string(64, 'a'); check(objectprotection::parse(v, problem).has_value(), "a MIKEY-RAND of more than 16 octets is taken");
        /* the MTK is given, or made from the MSK */
        v = good(); v.erase("mtk"); v["msk"] = "202122232425262728292a2b2c2d2e2f"; v.erase("csbId");
        const auto made = objectprotection::parse(v, problem);
        check(made && !made->mtkGiven && made->msk.size() == 16 && !made->csbIdGiven && !made->saltGiven, "an msk, with no mtk and no csbId, is the MSK to make the MTK from, and the CSB ID is to be made too (" + problem + ")");
        v = good(); v["msk"] = "202122232425262728292a2b2c2d2e2f"; check(refused(v, ""), "an mtk and an msk together are refused, so that it is clear whose MTK it is");
        v = good(); v.erase("mtk"); check(refused(v, ""), "neither an mtk nor an msk is refused");
        v = good(); v.erase("mtk"); v["msk"] = "2021"; check(refused(v, "msk"), "an MSK of 2 octets is refused");
        v = good(); v["salt"] = "808182838485868788898a8b8c8d";
        const auto with_salt = objectprotection::parse(v, problem);
        check(with_salt && with_salt->saltGiven && with_salt->salt.size() == 14, "a salt of 14 octets is taken (the master salt of SRTP)");
        v = good(); v["salt"] = "8081828384858687"; check(refused(v, "salt"), "a salt of 8 octets is refused");
        v = good(); v["srtpRocRate"] = "4";
        const auto with_rate = objectprotection::parse(v, problem);
        check(with_rate && with_rate->rocRate == 4, "srtpRocRate is the R of RFC 4771");
        check(objectprotection::parse(good(), problem)->rocRate == 1, "and is 1 when not given");
        v = good(); v["srtpRocRate"] = "0"; check(refused(v, "srtpRocRate"), "an R of 0 is refused");
        v = good(); v["srtpRocRate"] = "65536"; check(refused(v, "srtpRocRate"), "an R above 65535 is refused");
        v = good(); v["keyIssuerUrl"] = "https://mbssf.example/keys";
        const auto with_issuer = objectprotection::parse(v, problem);
        check(with_issuer && with_issuer->mtk.key_issuer_url == "https://mbssf.example/keys", "a key issuer URL is taken as it was given");
        v = good(); v["keyIssuerUrl"] = "mbssf.example/keys"; check(refused(v, "keyIssuerUrl"), "a key issuer URL that is no absolute URL is refused");
        v = good(); v["keyInfo"] = "00"; check(refused(v, "keyInfo"), "a setting that is not one of the MBSTF is refused, so that a mistake in a name does not leave the objects unprotected");
    }

    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
