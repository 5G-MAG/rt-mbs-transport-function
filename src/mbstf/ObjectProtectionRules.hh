#ifndef _MBS_TF_OBJECT_PROTECTION_RULES_HH_
#define _MBS_TF_OBJECT_PROTECTION_RULES_HH_
/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: the MTK that protects the objects of the Distribution Sessions, from mbstf.objectProtection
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

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "MbmsDownloadProtection.h"

#include "common.hh"

MBSTF_NAMESPACE_START

/** The MTK that the MBSTF protects the objects of its Distribution Sessions with, as the operator gives it, and the rules that decide whether what the operator gave is
 * an MTK. Pure functions on the values given.
 *
 * The specifications have the MBSTF protect the data with an MTK and do not say how the MBSTF gets the key (TS 26.502 clause 4.3.4A: the interactions between the MBSSF
 * and the MBSF or the MBSTF are not defined), so the MBSTF takes it from its configuration, the smallest option that an operator can see, as mbstf.objectProtection:
 *
 *   keyDomainId  the Key Domain ID, MCC || MNC, 3 octets in hexadecimal
 *   mskId        the MSK ID, 4 octets in hexadecimal, a Key Group part and a Key Number part that are not zero
 *   mtkId        the MTK ID, 1 to 65534
 *   mtk          the MTK, 16 octets in hexadecimal, or
 *   msk          the MSK, 16 octets in hexadecimal: the MBSTF then generates the MTK itself (and the CSB ID, when csbId is not given, and the salt, when salt is not given) and makes the
 *                MIKEY message that carries the MTK under this MSK, which the MBSF reads from the in-band carrier (TS 33.501 clause W.4.1.2)
 *   salt         the master salt of SRTP, 14 octets in hexadecimal: with it the streaming data of a Packet Distribution Session is protected with SRTP (the MTK is the master key)
 *   srtpRocRate  the R of the RFC 4771 integrity transform of SRTP, 1 to 65535, 1 by default
 *   csbId        the CSB ID of the common header of the MIKEY message that delivers the MTK, 0 to 4294967295 (a 0x prefix makes it hexadecimal)
 *   mikeyRand    the MIKEY-RAND that was sent with the MSK, at least 16 octets in hexadecimal
 *   keyIssuerUrl optional: the URL that a UE asks for the keys of this MTK, the KeyIssuerURL of the OMABCASTKeyInfoBox ('obki') of the DCFs (OMA-TS-DRM_XBS-V1_0-20090212-A clause 13.1.1)
 *   mtkLifetime  optional, with msk: the seconds that an MTK that the MBSTF made stays in use; then the MBSTF makes a new one (the next MTK ID, a new key and, when salt is not given, a new
 *                salt) and multicasts it, the MBS session security policy being no more than this: no interface gives the policy to the MBSTF. Without it the MTK is made once, at start.
 *   mtkRepeat    optional, with msk: the seconds between two sends of the MIKEY message of the MTK that the MBSTF made, in each ACTIVE Distribution Session that has a FLUTE session and (to UDP port
 *                2269 at the IP destination address of the RTP traffic) in each ACTIVE Packet Distribution Session with SRTP, 10 by default,
 *                0 for no send other than at the activation of the session and at a new MTK. The clauses give no interval (TS 33.246 clause 6.3.3.2.2 has the message sent again periodically, in streaming).
 */
namespace objectprotection {

/** The octets of a string of hexadecimal digits (an optional 0x in front, no separators), nothing when it is not one. */
inline std::optional<std::vector<uint8_t>> parseHex(const std::string &text)
{
    size_t start = (text.size() >= 2 && text[0] == '0' && (text[1] == 'x' || text[1] == 'X')) ? 2 : 0;
    if (text.size() == start || (text.size() - start) % 2 != 0) return std::nullopt;
    std::vector<uint8_t> octets;
    for (size_t i = start; i < text.size(); i += 2) {
        int pair = 0;
        for (size_t j = i; j < i + 2; j++) {
            const char c = text[j];
            int digit;
            if (c >= '0' && c <= '9') digit = c - '0';
            else if (c >= 'a' && c <= 'f') digit = c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') digit = c - 'A' + 10;
            else return std::nullopt;
            pair = pair * 16 + digit;
        }
        octets.push_back(static_cast<uint8_t>(pair));
    }
    return octets;
}

/** Whether a KeyIssuerURL is one: an absolute URL of printable ASCII with no blank, 65535 octets at most (the 16 bit length of the box). */
inline bool isUrl(const std::string &text)
{
    if (text.empty() || text.size() > 65535) return false;
    size_t colon = text.find("://");
    if (colon == std::string::npos || colon == 0 || colon + 3 >= text.size()) return false;
    for (size_t i = 0; i < colon; i++) {
        const char c = text[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (i > 0 && ((c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.')))) return false;
    }
    for (const char c : text) {
        if (c <= 0x20 || c >= 0x7f) return false;
    }
    return true;
}

/** What mbstf.objectProtection says. */
struct Settings {
    LibFlute::MbmsDownloadProtection::Mtk mtk;   ///< the MTK and what identifies it; the key, the CSB ID and the salt are filled by generate() when they are to be made
    std::vector<uint8_t> msk;                    ///< the MSK, when the MBSTF is to make the MTK
    bool mtkGiven = false;                       ///< the MTK is the operator's
    bool csbIdGiven = false;
    std::vector<uint8_t> salt;                   ///< the master salt of SRTP (14 octets), none when SRTP is not applied
    bool saltGiven = false;
    uint16_t rocRate = 1;                        ///< R of RFC 4771
    std::optional<std::chrono::seconds> mtkLifetime;   ///< how long the MTK that the MBSTF made stays in use, none: for ever
    std::chrono::seconds mtkRepeat{10};          ///< the interval at which the MIKEY message of that MTK is sent again, zero: not again
};

/** The MTK that the keys of mbstf.objectProtection name, with what goes with it, or nothing with the reason in \p problem.
 *  Basis: 3GPP TS 33.246 V19.0.0, clause 6.3.2.1. */
inline std::optional<Settings> parse(const std::map<std::string, std::string> &values, std::string &problem)
{
    auto need = [&](const char *name) -> const std::string * {
        const auto found = values.find(name);
        if (found == values.end()) {
            problem = std::string("mbstf.objectProtection needs ") + name;
            return nullptr;
        }
        return &found->second;
    };
    auto hexOf = [&](const char *name, size_t octets_min, size_t octets_max) -> std::optional<std::vector<uint8_t>> {
        const std::string *text = need(name);
        if (!text) return std::nullopt;
        auto octets = parseHex(*text);
        if (!octets || octets->size() < octets_min || octets->size() > octets_max) {
            problem = std::string("mbstf.objectProtection.") + name + " is " + (octets_min == octets_max ? std::to_string(octets_min) + " octets" : "at least " + std::to_string(octets_min) + " octets") + " in hexadecimal";
            return std::nullopt;
        }
        return octets;
    };
    auto numberOf = [&](const char *name, uint64_t low, uint64_t high) -> std::optional<uint64_t> {
        const std::string *text = need(name);
        if (!text) return std::nullopt;
        uint64_t value = 0;
        bool ok = !text->empty();
        if (ok && text->size() > 2 && (*text)[0] == '0' && ((*text)[1] == 'x' || (*text)[1] == 'X')) {
            const auto octets = parseHex(text->size() % 2 ? "0x0" + text->substr(2) : *text);
            ok = octets && octets->size() <= 8;
            if (ok) for (uint8_t octet : *octets) value = (value << 8) | octet;
        } else if (ok) {
            for (char c : *text) {
                if (c < '0' || c > '9' || value > (UINT64_MAX - 9) / 10) { ok = false; break; }
                value = value * 10 + static_cast<uint64_t>(c - '0');
            }
        }
        if (!ok || value < low || value > high) {
            problem = std::string("mbstf.objectProtection.") + name + " is a number from " + std::to_string(low) + " to " + std::to_string(high);
            return std::nullopt;
        }
        return value;
    };

    Settings settings;
    LibFlute::MbmsDownloadProtection::Mtk &mtk = settings.mtk;
    const auto domain = hexOf("keyDomainId", 3, 3);
    if (!domain) return std::nullopt;
    std::copy(domain->begin(), domain->end(), mtk.key_domain_id.begin());
    const auto msk = hexOf("mskId", 4, 4);
    if (!msk) return std::nullopt;
    mtk.msk_id = (uint32_t((*msk)[0]) << 24) | (uint32_t((*msk)[1]) << 16) | (uint32_t((*msk)[2]) << 8) | uint32_t((*msk)[3]);
    /* The Key Group part, the first two octets, is not zero; a Key Number part of zero names the current MSK of the group, which is no MSK that a KeyID can name.
       Basis: 3GPP TS 33.246 V19.0.0, clause 6.3.2.1. */
    if (((*msk)[0] == 0 && (*msk)[1] == 0) || ((*msk)[2] == 0 && (*msk)[3] == 0)) {
        problem = "mbstf.objectProtection.mskId has a Key Group part and a Key Number part that are not zero";
        return std::nullopt;
    }
    /* The MTK ID is above zero and below the largest value of its two octets, which is not allowed.
       Basis: 3GPP TS 33.246 V19.0.0, clause 6.3.3.1. */
    const auto mtk_id = numberOf("mtkId", 1, 65534);
    if (!mtk_id) return std::nullopt;
    mtk.mtk_id = static_cast<uint16_t>(*mtk_id);
    /* The MTK is given, or made from the MSK that is given: one of the two. */
    const bool has_mtk = values.count("mtk") > 0, has_msk = values.count("msk") > 0;
    if (has_mtk == has_msk) {
        problem = "mbstf.objectProtection needs mtk (the MTK) or msk (the MSK, to make the MTK from), and not both";
        return std::nullopt;
    }
    if (has_mtk) {
        const auto key = hexOf("mtk", 16, 16);
        if (!key) return std::nullopt;
        mtk.key = *key;
        settings.mtkGiven = true;
    } else {
        const auto msk_key = hexOf("msk", 16, 16);
        if (!msk_key) return std::nullopt;
        settings.msk = *msk_key;
    }
    if (has_mtk || values.count("csbId")) {
        const auto csb_id = numberOf("csbId", 0, 4294967295ULL);
        if (!csb_id) return std::nullopt;
        mtk.csb_id = static_cast<uint32_t>(*csb_id);
        settings.csbIdGiven = true;
    }
    if (values.count("salt")) {
        const auto salt = hexOf("salt", 14, 14);
        if (!salt) return std::nullopt;
        settings.salt = *salt;
        settings.saltGiven = true;
    }
    if (values.count("srtpRocRate")) {
        const auto rate = numberOf("srtpRocRate", 1, 65535);
        if (!rate) return std::nullopt;
        settings.rocRate = static_cast<uint16_t>(*rate);
    }
    if (values.count("mtkLifetime")) {
        if (has_mtk) {
            problem = "mbstf.objectProtection.mtkLifetime renews the MTK that the MBSTF made, so it goes with msk and not with mtk";
            return std::nullopt;
        }
        const auto lifetime = numberOf("mtkLifetime", 1, 31536000);
        if (!lifetime) return std::nullopt;
        settings.mtkLifetime = std::chrono::seconds(static_cast<int64_t>(*lifetime));
    }
    if (values.count("mtkRepeat")) {
        if (has_mtk) {
            problem = "mbstf.objectProtection.mtkRepeat is for the MTK that the MBSTF made, so it goes with msk and not with mtk";
            return std::nullopt;
        }
        const auto repeat = numberOf("mtkRepeat", 0, 86400);
        if (!repeat) return std::nullopt;
        settings.mtkRepeat = std::chrono::seconds(static_cast<int64_t>(*repeat));
    }
    const auto rand = hexOf("mikeyRand", 16, 4096);
    if (!rand) return std::nullopt;
    mtk.rand = *rand;
    if (const auto issuer = values.find("keyIssuerUrl"); issuer != values.end()) {
        if (!isUrl(issuer->second)) {
            problem = "mbstf.objectProtection.keyIssuerUrl is an absolute URL";
            return std::nullopt;
        }
        mtk.key_issuer_url = issuer->second;
    }
    for (const auto &entry : values) {
        static const char *const known[] = {"keyDomainId", "mskId", "mtkId", "mtk", "msk", "salt", "srtpRocRate", "csbId", "mikeyRand", "keyIssuerUrl", "mtkLifetime", "mtkRepeat"};
        bool is_known = false;
        for (const char *name : known) is_known = is_known || entry.first == name;
        if (!is_known) {
            problem = "mbstf.objectProtection." + entry.first + " is not a setting of the MBSTF";
            return std::nullopt;
        }
    }
    return settings;
}

}

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
#endif /* _MBS_TF_OBJECT_PROTECTION_RULES_HH_ */
