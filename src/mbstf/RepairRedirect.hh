#ifndef MBSTF_REPAIR_REDIRECT_HH
#define MBSTF_REPAIR_REDIRECT_HH
/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: the redirection of object repair to a broadcast/multicast repair session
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
#include <deque>
#include <map>
#include <mutex>
#include <optional>
#include <string>

#include "common.hh"

MBSTF_NAMESPACE_START

/** When the MBS AS of the MBSTF sends a client that asks for an object to a broadcast/multicast repair session instead, and to which one.
 *
 * How a repair server decides, or is instructed, to use broadcast/multicast repair is left to the implementation, so the decision is the operator's
 * (mbstf.broadcastRepair): when a number of repair requests for the objects of one Distribution Session arrive within a window, the requests that follow
 * during the window are redirected. Where they are redirected to is the Session Description of the repair session, which the operator announces: the one
 * of the session that delivered the objects, as is recommended where feasible, or a different one for a session that the configuration names. The
 * MBSTF does not send an object again by itself, so the session that is named has to be one that carries the repair (a repeat of the delivery that is
 * scheduled, or a session that the operator feeds).
 * Basis: 3GPP TS 26.346 V19.3.0, clauses 9.3.7.1 and 9.3.7.3.
 */
class RepairRedirect {
public:
    /** Where a session's clients are sent: the URI of the Session Description, and the Session Description itself when the operator gives it. */
    struct Target {
        std::string uri;
        std::optional<std::string> sessionDescription;
    };

    struct Settings {
        unsigned requests = 0;                       //!< repair requests within the window that make the MBS AS redirect; 0: never
        std::chrono::seconds window{60};
        std::optional<Target> defaultTarget;         //!< the repair session of every session that has none of its own
        std::map<std::string, Target> sessionTargets;  //!< by Distribution Session id
    };

    static void configure(const Settings &settings)
    {
        std::lock_guard<std::mutex> lock(mutex());
        current() = settings;
        states().clear();
    }

    static bool enabled()
    {
        std::lock_guard<std::mutex> lock(mutex());
        return current().requests > 0;
    }

    /** Whether the request for an object of the session \p session_id made at \p now is redirected, and to where. A request that fetches the object
     * (\p counts) is one of those that are counted; one that only asks about it (HEAD) is redirected while a redirection lasts and is not counted. */
    static std::optional<Target> decide(const std::string &session_id, bool counts, std::chrono::steady_clock::time_point now)
    {
        std::lock_guard<std::mutex> lock(mutex());
        const Settings &settings = current();
        if (settings.requests == 0) return std::nullopt;
        const auto target = settings.sessionTargets.find(session_id);
        const Target *where = target != settings.sessionTargets.end() ? &target->second : (settings.defaultTarget ? &*settings.defaultTarget : nullptr);
        if (!where) return std::nullopt;

        if (states().size() > MAX_SESSIONS) {
            for (auto it = states().begin(); it != states().end();) {
                it = (it->second.until < now && (it->second.requests.empty() || it->second.requests.back() + settings.window < now)) ? states().erase(it) : std::next(it);
            }
        }
        State &state = states()[session_id];
        if (now < state.until) return *where;
        if (!counts) return std::nullopt;
        state.requests.push_back(now);
        while (!state.requests.empty() && state.requests.front() + settings.window < now) state.requests.pop_front();
        if (state.requests.size() < settings.requests) return std::nullopt;
        state.until = now + settings.window;
        state.requests.clear();
        return *where;
    }

private:
    static constexpr std::size_t MAX_SESSIONS = 1024;
    struct State {
        std::deque<std::chrono::steady_clock::time_point> requests;
        std::chrono::steady_clock::time_point until{};
    };
    static std::mutex &mutex() { static std::mutex m; return m; }
    static Settings &current() { static Settings s; return s; }
    static std::map<std::string, State> &states() { static std::map<std::string, State> s; return s; }
};

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
#endif /* MBSTF_REPAIR_REDIRECT_HH */
