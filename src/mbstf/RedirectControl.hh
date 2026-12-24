#ifndef MBSTF_REDIRECT_CONTROL_HH
#define MBSTF_REDIRECT_CONTROL_HH
/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: the redirection of requests of the Nmbstf-distsession API to another MBSTF instance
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

#include <map>
#include <optional>
#include <string>

#include "common.hh"

MBSTF_NAMESPACE_START

/** The places where the MBSTF sends a request to instead of serving it, as the configuration (mbstf.redirect) names them.
 *
 * The specification says only that an HTTP request may be redirected to a different MBSTF service instance or to a different MBSTF of an MBSTF
 * set, and gives no condition for it, so nothing is redirected unless the operator names it: the apiRoot that new Distribution Sessions are
 * sent to (mbstf.redirect.create), and the Distribution Sessions that another MBSTF serves (mbstf.redirect.sessions), for which every request on
 * the session and on its subscriptions is redirected whether or not this MBSTF holds it.
 * Basis: 3GPP TS 29.581 V19.3.0, clause 6.1.10.
 */
class RedirectControl {
public:
    struct Target {
        /** The apiRoot of the MBSTF service instance that the request is redirected to (no trailing slash). */
        std::string apiRoot;
        /** The NF instance ID of the target, for the 3gpp-Sbi-Target-Nf-Id header. */
        std::optional<std::string> nfInstanceId;
        /** The NF service instance ID of the target, which the header gives after the NF instance ID. */
        std::optional<std::string> nfServiceInstanceId;
        /** 308 Permanent Redirect rather than 307 Temporary Redirect. */
        bool permanent = false;

        int statusCode() const { return permanent ? 308 : 307; }

        /** The URI at the target of the resource that the request names: the apiRoot of the target and the path of the request. */
        std::string location(const std::string &request_path) const { return apiRoot + request_path; }

        /** The value of the 3gpp-Sbi-Target-Nf-Id header, none when the target has no NF instance ID.
         * Basis: 3GPP TS 29.500 V19.7.1, clause 5.2.3.2.13.
         */
        std::optional<std::string> targetNfIdHeader() const
        {
            if (!nfInstanceId) return std::nullopt;
            std::string value = "nfinst=" + *nfInstanceId;
            if (nfServiceInstanceId) value += "; nfservinst=" + *nfServiceInstanceId;
            return value;
        }
    };

    /** Whether text is the apiRoot of an HTTP(S) server: a scheme, an authority and perhaps a deployment path, with no query or fragment. */
    static bool apiRootValid(const std::string &text)
    {
        const bool http = text.rfind("http://", 0) == 0;
        if (!http && text.rfind("https://", 0) != 0) return false;
        const std::string rest = text.substr(http ? 7 : 8);
        if (rest.empty() || rest.front() == '/') return false;
        for (char c : text) {
            if (c == '?' || c == '#' || c == ' ' || c == '\t' || c == '\r' || c == '\n') return false;
        }
        return true;
    }

    /** The apiRoot as it is joined to a request path: no slash at its end. */
    static std::string normalisedApiRoot(const std::string &text)
    {
        std::string result(text);
        while (!result.empty() && result.back() == '/') result.pop_back();
        return result;
    }

    /** The target that new Distribution Sessions (a POST on the collection) are sent to; none when none is. */
    static void createTarget(const std::optional<Target> &target) { s_create = target; }
    static const std::optional<Target> &createTarget() { return s_create; }

    /** Names the target that every request on a Distribution Session, and on its subscriptions, is sent to. */
    static void sessionTarget(const std::string &dist_session_id, const Target &target) { s_sessions[dist_session_id] = target; }
    static std::optional<Target> sessionTarget(const std::string &dist_session_id)
    {
        const auto it = s_sessions.find(dist_session_id);
        if (it == s_sessions.end()) return std::nullopt;
        return it->second;
    }

    /** Takes every redirection off. */
    static void clear() { s_create.reset(); s_sessions.clear(); }

private:
    static inline std::optional<Target> s_create;
    static inline std::map<std::string, Target> s_sessions;
};

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
#endif /* MBSTF_REDIRECT_CONTROL_HH */
