#ifndef MBSTF_MBS_AS_TIME_SERVICE_HH
#define MBSTF_MBS_AS_TIME_SERVICE_HH
/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: the time service of the co-located MBS AS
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

#include <chrono>
#include <format>
#include <string>

#include "common.hh"
#include "MbsAsResponse.hh"

MBSTF_NAMESPACE_START

namespace mbsas {

/** The time service that the MBS AS hosts, so that an MBS Client can synchronise its clock without NR SIB9.
 *
 * It is the HTTP one of the timing schemes of the announcement, urn:mpeg:dash:utc:http-xsdate:2014, and its endpoint is the URL of path() on the address of
 * the MBS AS. The representation is the xs:dateTime in UTC that the scheme identifier names, with milliseconds: an assumption, because ISO/IEC 23009-1
 * clause 5.8.5.7, which that clause refers to, is not in the specification cache.
 * Basis: 3GPP TS 26.502 V19.6.0, clause 4.2.7; 3GPP TS 26.517 V19.3.0, clause C.3.
 */
namespace timeservice {

/** The path of the time service on the server of the MBS AS. A request path of an object is "/{session}/{path}", so it cannot be one. */
inline const char *path() { return "/time"; }

/** The time as an xs:dateTime in UTC, to the millisecond: 2026-12-23T12:34:56.789Z. */
inline std::string xsDateTime(const std::chrono::system_clock::time_point &when)
{
    return std::format("{:%FT%T}Z", std::chrono::floor<std::chrono::milliseconds>(when));
}

/** The answer to a request for the time service.
 *
 * GET and HEAD are answered as one, as the answers about objects are (the HTTP library keeps the length and drops the body of a HEAD answer); any other
 * method is answered 405 with the Allow header field. The time is never to be kept by a cache, and it is not a stored resource, so it has no entity tag and no
 * modification time.
 */
inline Reply respond(const std::string &method, const std::chrono::system_clock::time_point &now)
{
    Reply reply;
    if (method != "GET" && method != "HEAD") {
        reply.status = 405;
        reply.headers.emplace_back("Allow", "GET, HEAD");
        return reply;
    }
    const std::string text = xsDateTime(now);
    reply.status = 200;
    reply.headers.emplace_back("Content-Type", "text/plain; charset=utf-8");
    reply.headers.emplace_back("Cache-Control", "no-store");
    reply.body.assign(text.begin(), text.end());
    return reply;
}

}  // namespace timeservice

}  // namespace mbsas

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
#endif /* MBSTF_MBS_AS_TIME_SERVICE_HH */
