#ifndef MBSTF_MBS_AS_PULL_HH
#define MBSTF_MBS_AS_PULL_HH
/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: the MBSTF endpoint that the MBS AS server fetches objects from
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

#include <algorithm>
#include <cctype>
#include <chrono>
#include <map>
#include <optional>
#include <string>

#include "common.hh"

MBSTF_NAMESPACE_START

/** Pull-based ingest by the MBS AS server (mbstf.mbsAsPull): where an object that the server does not hold is fetched from.
 *
 * The MBS AS may be configured separately for each Distribution Session to fetch the objects from an endpoint of the MBSTF, and then behaves as a
 * reverse proxy that may cache what it fetched. The endpoint of a session is the Object repair exposure base URL that the MBSTF gave for it (which
 * ends with the identifier of the session) or, for the sessions that have none of their own, the origin that is given for all of them, followed by
 * the identifier of the session. The path of the request is appended to it.
 * Basis: 3GPP TS 26.502 V19.6.0, clause 4.3.4.
 */
class MbsAsPull {
public:
    struct Settings {
        std::optional<std::string> origin;                 //!< for every Distribution Session without an entry of its own; no trailing slash
        std::map<std::string, std::string> sessions;       //!< by Distribution Session id: the endpoint of the session, no trailing slash
        std::chrono::seconds timeout{10};                  //!< how long a fetch may take in all

        /** Whether any session is fetched. */
        bool enabled() const { return origin || !sessions.empty(); }

        /** The URL of the object at \p path (which starts with a slash, as the HTTP library gives it: with the percent-encoding taken off) of the
         * session \p session_id at the MBSTF, or none when the session is not fetched or the request is not one that is passed on. */
        std::optional<std::string> urlFor(const std::string &session_id, const std::string &path) const
        {
            if (!passable(session_id) || !passable(path)) return std::nullopt;
            const auto it = sessions.find(session_id);
            if (it != sessions.end()) return it->second + encoded(path);
            if (origin) return *origin + "/" + encoded(session_id) + encoded(path);
            return std::nullopt;
        }

        /** Whether a part of a request URL is safe to give to the MBSTF: no segment that stands for the directory itself or the one above (the path
         * of the request would then leave the endpoint of the session, as the client of the MBS AS did not mean to), no backslash, which a server may
         * take for a slash, and no control character. */
        static bool passable(const std::string &part)
        {
            for (const unsigned char c : part) {
                if (c < 0x20 || c == 0x7f || c == '\\') return false;
            }
            std::size_t start = 0;
            while (start <= part.size()) {
                const auto slash = part.find('/', start);
                const std::string segment = part.substr(start, slash == std::string::npos ? std::string::npos : slash - start);
                if (segment == "." || segment == "..") return false;
                if (slash == std::string::npos) break;
                start = slash + 1;
            }
            return true;
        }

        /** The part of a URL with every octet that is not an unreserved character or a slash percent-encoded (RFC 3986 clause 2.1): the part that the
         * HTTP library hands over has had its encoding taken off, and what is sent on has to be a URL again. */
        static std::string encoded(const std::string &part)
        {
            static const char hex[] = "0123456789ABCDEF";
            std::string out;
            for (const unsigned char c : part) {
                if (std::isalnum(c) || c == '-' || c == '.' || c == '_' || c == '~' || c == '/') {
                    out += static_cast<char>(c);
                } else {
                    out += '%';
                    out += hex[c >> 4];
                    out += hex[c & 15];
                }
            }
            return out;
        }
    };
};

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
#endif /* MBSTF_MBS_AS_PULL_HH */
