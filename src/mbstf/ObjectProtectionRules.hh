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
 *   mtk          the MTK, 16 octets in hexadecimal
 *   csbId        the CSB ID of the common header of the MIKEY message that delivers the MTK, 0 to 4294967295 (a 0x prefix makes it hexadecimal)
 *   mikeyRand    the MIKEY-RAND that was sent with the MSK, at least 16 octets in hexadecimal
 *   keyInfoBox   optional: the OMABCASTKeyInfoBox ('obki') for the extended headers of the DCF, as the octets of a box in hexadecimal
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

/** Whether the octets are a series of ISO boxes (a 32 bit size of at least 8, a type, the content) that ends where the octets end. */
inline bool areBoxes(const std::vector<uint8_t> &octets)
{
    size_t at = 0;
    while (at < octets.size()) {
        if (octets.size() - at < 8) return false;
        const uint64_t size = (uint64_t(octets[at]) << 24) | (uint64_t(octets[at + 1]) << 16) | (uint64_t(octets[at + 2]) << 8) | uint64_t(octets[at + 3]);
        if (size < 8 || size > octets.size() - at) return false;
        at += static_cast<size_t>(size);
    }
    return !octets.empty();
}

/** The MTK that the keys of mbstf.objectProtection name, or nothing with the reason in \p problem.
 *  Basis: 3GPP TS 33.246 V19.0.0, clause 6.3.2.1. */
inline std::optional<LibFlute::MbmsDownloadProtection::Mtk> parse(const std::map<std::string, std::string> &values, std::vector<uint8_t> &key_info_box, std::string &problem)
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

    LibFlute::MbmsDownloadProtection::Mtk mtk;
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
    const auto key = hexOf("mtk", 16, 16);
    if (!key) return std::nullopt;
    mtk.key = *key;
    const auto csb_id = numberOf("csbId", 0, 4294967295ULL);
    if (!csb_id) return std::nullopt;
    mtk.csb_id = static_cast<uint32_t>(*csb_id);
    const auto rand = hexOf("mikeyRand", 16, 4096);
    if (!rand) return std::nullopt;
    mtk.rand = *rand;
    key_info_box.clear();
    if (const auto box = values.find("keyInfoBox"); box != values.end()) {
        const auto octets = parseHex(box->second);
        if (!octets || !areBoxes(*octets)) {
            problem = "mbstf.objectProtection.keyInfoBox is the octets of a box in hexadecimal";
            return std::nullopt;
        }
        key_info_box = *octets;
    }
    for (const auto &entry : values) {
        static const char *const known[] = {"keyDomainId", "mskId", "mtkId", "mtk", "csbId", "mikeyRand", "keyInfoBox"};
        bool is_known = false;
        for (const char *name : known) is_known = is_known || entry.first == name;
        if (!is_known) {
            problem = "mbstf.objectProtection." + entry.first + " is not a setting of the MBSTF";
            return std::nullopt;
        }
    }
    return mtk;
}

}

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
#endif /* _MBS_TF_OBJECT_PROTECTION_RULES_HH_ */
