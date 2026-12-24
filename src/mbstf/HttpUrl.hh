#ifndef MBSTF_HTTP_URL_HH
#define MBSTF_HTTP_URL_HH
/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: what makes a usable http or https URL
 ******************************************************************************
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

#include <string>

#include <curl/curl.h>

#include "common.hh"

MBSTF_NAMESPACE_START

/** What is wrong with \p url as an absolute http or https URL, or an empty string when it is usable: it has to have a host. A base URL, to which a
 * path is appended, has no query and no fragment either (\p base). */
inline std::string httpUrlProblem(const std::string &url, bool base)
{
    CURLU *parsed = curl_url();
    if (!parsed) return "the URL could not be examined";
    std::string problem;
    if (curl_url_set(parsed, CURLUPART_URL, url.c_str(), 0) != CURLUE_OK) {
        problem = "it is not an absolute URL";
    } else {
        char *part = nullptr;
        if (curl_url_get(parsed, CURLUPART_SCHEME, &part, 0) != CURLUE_OK || !part ||
            (std::string(part) != "http" && std::string(part) != "https")) {
            problem = "its scheme is not http or https";
        }
        curl_free(part);
        part = nullptr;
        if (problem.empty() && (curl_url_get(parsed, CURLUPART_HOST, &part, 0) != CURLUE_OK || !part || !*part)) problem = "it has no host";
        curl_free(part);
        part = nullptr;
        if (problem.empty() && base && curl_url_get(parsed, CURLUPART_QUERY, &part, 0) == CURLUE_OK && part) problem = "it has a query";
        curl_free(part);
        part = nullptr;
        if (problem.empty() && base && curl_url_get(parsed, CURLUPART_FRAGMENT, &part, 0) == CURLUE_OK && part) problem = "it has a fragment";
        curl_free(part);
    }
    curl_url_cleanup(parsed);
    return problem;
}

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
#endif /* MBSTF_HTTP_URL_HH */
