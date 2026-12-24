#ifndef MBSTF_REPAIR_EXPOSURE_HH
#define MBSTF_REPAIR_EXPOSURE_HH
/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: the endpoint from which an MBS AS fetches objects by pull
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

#include <mutex>
#include <optional>
#include <string>

#include "common.hh"

MBSTF_NAMESPACE_START

/** What the MBSTF tells an MBS AS that ingests objects by pull at MBS-12, as the configuration (mbstf.repairExposureBaseUrl) gives it.
 *
 * The content server that the objects are fetched from is the MBS AS server of the MBSTF (mbstf.mbsAs), which serves an object of a Distribution
 * Session at {base URL}/{Distribution Session id}/{path of the object}. The base URL by which an MBS AS outside the MBSTF reaches that server is the
 * operator's to give; a session is told it, with its id, as its Object repair exposure base URL, while the server runs.
 * Basis: 3GPP TS 26.502 V19.6.0, clause 4.3.3.2.
 */
class RepairExposure {
public:
    /** The base URL given by the configuration, without a trailing slash, or none. */
    static std::optional<std::string> baseUrl()
    {
        std::lock_guard<std::mutex> lock(mutex());
        return value();
    }

    static void baseUrl(const std::string &url)
    {
        std::string trimmed(url);
        while (!trimmed.empty() && trimmed.back() == '/') trimmed.pop_back();
        std::lock_guard<std::mutex> lock(mutex());
        value() = trimmed;
    }

    /** Whether the content server is running: no endpoint is given for a server that is not there. */
    static bool served()
    {
        std::lock_guard<std::mutex> lock(mutex());
        return running();
    }

    static void served(bool is_running)
    {
        std::lock_guard<std::mutex> lock(mutex());
        running() = is_running;
    }

    /** The Object repair exposure base URL of the Distribution Session \p session_id, or none when the MBSTF has none to give. */
    static std::optional<std::string> forSession(const std::string &session_id)
    {
        std::lock_guard<std::mutex> lock(mutex());
        if (!value() || !running()) return std::nullopt;
        return *value() + "/" + session_id + "/";
    }

private:
    static std::mutex &mutex() { static std::mutex m; return m; }
    static std::optional<std::string> &value() { static std::optional<std::string> v; return v; }
    static bool &running() { static bool r = false; return r; }
};

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
#endif /* MBSTF_REPAIR_EXPOSURE_HH */
