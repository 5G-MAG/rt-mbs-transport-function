#ifndef _MBS_TF_QUERY_PARAMETER_RULES_HH_
#define _MBS_TF_QUERY_PARAMETER_RULES_HH_
/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: the query parameters of a request that the API does not support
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

#include <optional>
#include <string>

#include "common.hh"

MBSTF_NAMESPACE_START

/** The handling of an unsupported query parameter, as the MBSF has it (AdmissionRules.hh of rt-mbs-function, mbsf.unsupportedQueryParameters), pure functions on the values
 * given. The Nmbstf-distsession API defines no query parameter (the tables of URI query parameters of its methods have the entry n/a), so every query parameter of a request
 * is unsupported. A request with a method that is not safe is rejected with 400 and the cause INVALID_QUERY_PARAM whatever the settings say; for a safe method (GET and
 * the like) the producer may ignore the parameter or reject the request, which is mbstf.unsupportedQueryParameters: ignore, the default, or reject.
 */
namespace queryparameters {

/** The value of mbstf.unsupportedQueryParameters: "ignore", the default, or "reject". */
inline std::optional<bool> parseMode(const std::string &value)
{
    if (value == "ignore") return false;
    if (value == "reject") return true;
    return std::nullopt;
}

/** Whether the method is a safe one (RFC 9110 clause 9.2.1: GET, HEAD, OPTIONS and TRACE). */
inline bool safeMethod(const std::string &method)
{
    return method == "GET" || method == "HEAD" || method == "OPTIONS" || method == "TRACE";
}

/** Whether a request with an unsupported query parameter is rejected: always for a method that is not safe, and for a safe method as @p reject_for_safe_methods says.
 *  Basis: 3GPP TS 29.500 V19.7.1, clause 5.2.9. */
inline bool rejectsQueryParameters(const std::string &method, bool reject_for_safe_methods)
{
    return !safeMethod(method) || reject_for_safe_methods;
}

/** The supportedFeatures attribute of the ProblemDetails of the rejection: the features the service supports (a hexadecimal string, TS 29.571 SupportedFeatures), nothing
 * when it supports none ("if any").
 *  Basis: 3GPP TS 29.500 V19.7.1, clause 5.2.9. */
inline std::optional<std::string> listedFeatures(const char *supported_features)
{
    if (!supported_features) return std::nullopt;
    const std::string features(supported_features);
    for (const char ch : features) {
        if (ch != '0') return features;
    }
    return std::nullopt;
}

}

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
#endif /* _MBS_TF_QUERY_PARAMETER_RULES_HH_ */
