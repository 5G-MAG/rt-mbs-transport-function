#ifndef _MBS_TF_UPDATE_RESPONSE_RULES_HH_
#define _MBS_TF_UPDATE_RESPONSE_RULES_HH_
/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: the success response to a PATCH, 200 with the representation or 204 with no content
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

#include <cctype>
#include <optional>
#include <string>

#include "common.hh"

MBSTF_NAMESPACE_START

/** The success response to a PATCH of a Distribution Session, pure functions on the values given. These are the rules of the MBSF (UpdateResponseRules.hh of
 * rt-mbs-function), so that the two NFs answer an update in the same way and name the option alike (mbstf.updateResponse and mbsf.updateResponse).
 *
 * The specification gives two outcomes for an update that succeeded and no condition for either: the 204 No Content and the 200 OK with the updated
 * representation. The MBSTF answers with the one that mbstf.updateResponse sets (200, the default, or 204), and a consumer can ask for the other in a request
 * with the Prefer header field of RFC 7240 (return=minimal for the 204, return=representation for the 200), which is answered with the Preference-Applied
 * header field.
 */
namespace updateresponse {

enum class Style {
    REPRESENTATION,  ///< 200 OK, with the updated representation
    NO_CONTENT       ///< 204 No Content
};

/** The style that mbstf.updateResponse names: "200" or "204", nothing for any other value.
 *  Basis: 3GPP TS 29.581 V19.3.0, clause 5.2.2.3.1. */
inline std::optional<Style> parseConfiguration(const std::string &value)
{
    if (value == "200") return Style::REPRESENTATION;
    if (value == "204") return Style::NO_CONTENT;
    return std::nullopt;
}

/** The style that the return preference of a Prefer header field asks for, nothing when it asks for none. A preference is a token, optionally with a value, in a
 * comma separated list, and the names and values are read without regard to case.
 *  Basis: IETF RFC 7240, clause 4.2. */
inline std::optional<Style> parsePrefer(const std::string &prefer)
{
    std::optional<Style> result;
    size_t pos = 0;
    while (pos <= prefer.size()) {
        size_t end = prefer.find(',', pos);
        if (end == std::string::npos) end = prefer.size();
        std::string item(prefer.substr(pos, end - pos));
        pos = end + 1;
        /* The parameters of a preference follow a semicolon, and are of no use here. */
        const size_t semicolon = item.find(';');
        if (semicolon != std::string::npos) item.resize(semicolon);
        std::string lowered;
        for (const char ch : item) {
            if (!std::isspace(static_cast<unsigned char>(ch)) && ch != '"') lowered.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(ch))));
        }
        if (lowered == "return=minimal") result = Style::NO_CONTENT;
        else if (lowered == "return=representation") result = Style::REPRESENTATION;
    }
    return result;
}

/** How a successful update is answered. */
struct Answer {
    /** The status code: 200 with the representation, 204 without. */
    int status = 200;
    /** The response carries the representation. */
    bool withContent = true;
    /** The value of the Preference-Applied header field, when the request had a preference that was applied. */
    std::optional<std::string> preferenceApplied;
};

/** The answer to the PATCH of a Distribution Session that succeeded. Nothing in it is of a kind that the 204 could not carry, so the setting and the preference
 * decide, the preference first.
 *
 * \param configured the style mbstf.updateResponse sets.
 * \param prefer     the Prefer header field of the request, empty when it has none.
 *  Basis: 3GPP TS 29.581 V19.3.0, clause 5.2.2.3.1. */
inline Answer answer(Style configured, const std::string &prefer)
{
    Answer result;
    const std::optional<Style> preferred(parsePrefer(prefer));
    const Style style = preferred ? *preferred : configured;
    result.withContent = (style == Style::REPRESENTATION);
    result.status = result.withContent ? 200 : 204;
    /* The preference is applied when the answer is the one it names. */
    if (preferred) result.preferenceApplied = (style == Style::NO_CONTENT) ? "return=minimal" : "return=representation";
    return result;
}

} /* namespace updateresponse */

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
#endif /* _MBS_TF_UPDATE_RESPONSE_RULES_HH_ */
