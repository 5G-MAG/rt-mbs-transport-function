#ifndef MBSTF_ADMISSION_CONTROL_HH
#define MBSTF_ADMISSION_CONTROL_HH
/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: the limits that turn requests of the Nmbstf-distsession API away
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
#include <cstddef>
#include <optional>

#include "common.hh"

MBSTF_NAMESPACE_START

/** Limits, none of which is set unless the configuration sets it (mbstf.maxDistributionSessions and mbstf.maxRequestRate for the service, mbstf.maxResources and
 * mbstf.maxNfRequestRate for the NF as a whole, the same two levels as mbsf.overloadControl has), that let the
 * MBSTF refuse a request when it would be overloaded: a request for a Distribution Session when the MBSTF holds as many as the limit is answered
 * with 503 and the cause NF_SERVICE_CONGESTION, and a request over the number of requests of a second that the limit gives is answered with 429 and
 * the cause NF_SERVICE_CONGESTION_RISK. The limits of the NF as a whole answer with the causes NF_CONGESTION (503, too many resources held) and NF_CONGESTION_RISK
 * (429, too many requests of a second), and are checked first. The specification leaves the choice of when an NF is overloaded to the NF, so the limits are the operator's.
 * Basis: 3GPP TS 29.500 V19.7.1, clause 6.4.2.1.
 */
class AdmissionControl {
public:
    using clock = std::chrono::steady_clock;

    /** The number of Distribution Sessions that the MBSTF holds at most; none is no limit. */
    static void maxDistributionSessions(const std::optional<std::size_t> &limit) { s_maxSessions = limit; }
    static const std::optional<std::size_t> &maxDistributionSessions() { return s_maxSessions; }

    /** The number of requests of the API that are taken in a second at most; none is no limit. */
    static void maxRequestRate(const std::optional<unsigned> &limit) { s_maxRate = limit; s_windowCount = 0; s_windowStart.reset(); }
    static const std::optional<unsigned> &maxRequestRate() { return s_maxRate; }

    /** The number of requests to the NF that are taken in a second at most (mbstf.maxNfRequestRate); none is no limit. The MBSTF has one service, so these are the
     * requests of that service as well, but the cause of the answer is that of the NF: 429 with NF_CONGESTION_RISK. */
    static void maxNfRequestRate(const std::optional<unsigned> &limit) { s_maxNfRate = limit; s_nfWindowCount = 0; s_nfWindowStart.reset(); }
    static const std::optional<unsigned> &maxNfRequestRate() { return s_maxNfRate; }

    /** The number of resources (Distribution Sessions and Status Subscriptions together) that the NF holds at most (mbstf.maxResources); none is no limit. */
    static void maxResources(const std::optional<std::size_t> &limit) { s_maxResources = limit; }
    static const std::optional<std::size_t> &maxResources() { return s_maxResources; }

    /** The seconds of the Retry-After header field of the 503 answers (mbstf.retryAfter): the estimate of how long the NF is expected to be unavailable, which only the operator
     * has; none is not to send the header field with them. The 429 answers carry it whether it is set or not, see retryAfterOfRate().
     * Basis: 3GPP TS 29.500 V19.7.1, clause 6.4.2.2. */
    static void retryAfter(const std::optional<unsigned> &seconds) { s_retryAfter = seconds; }
    static const std::optional<unsigned> &retryAfter() { return s_retryAfter; }

    /** The seconds that a consumer is told to wait after a 429: mbstf.retryAfter when set, else the second of the window that the rate limits count in, after which a request is
     * counted in a new window.
     * Basis: 3GPP TS 29.500 V19.7.1, clause 6.4.2.3. */
    static unsigned retryAfterOfRate() { return s_retryAfter.value_or(1); }

    /** @return true when the NF can hold no more resources: the limit is set and the NF holds that many. The answer is 503 with NF_CONGESTION. */
    static bool resourceLimitReached(std::size_t resources_held)
    {
        return s_maxResources && resources_held >= *s_maxResources;
    }

    /** Counts a request to the NF that arrives at @p now, in windows of a second as requestRateExceeded() does.
     * @return true when the request is over the limit of the window. */
    static bool nfRequestRateExceeded(const clock::time_point &now)
    {
        if (!s_maxNfRate) return false;
        if (!s_nfWindowStart || now - *s_nfWindowStart >= std::chrono::seconds(1) || now < *s_nfWindowStart) {
            s_nfWindowStart = now;
            s_nfWindowCount = 0;
        }
        s_nfWindowCount++;
        return s_nfWindowCount > *s_maxNfRate;
    }

    /** @return true when a Distribution Session can no longer be taken: the limit is set and the MBSTF holds that many. */
    static bool sessionLimitReached(std::size_t sessions_held)
    {
        return s_maxSessions && sessions_held >= *s_maxSessions;
    }

    /** Counts a request that arrives at @p now.
     *
     * The requests are counted in windows of a second, each starting with the first request after the one before has ended.
     *
     * @return true when the request is over the limit of the window.
     */
    static bool requestRateExceeded(const clock::time_point &now)
    {
        if (!s_maxRate) return false;
        if (!s_windowStart || now - *s_windowStart >= std::chrono::seconds(1) || now < *s_windowStart) {
            s_windowStart = now;
            s_windowCount = 0;
        }
        s_windowCount++;
        return s_windowCount > *s_maxRate;
    }

private:
    static inline std::optional<std::size_t> s_maxSessions;
    static inline std::optional<unsigned> s_maxRate;
    static inline std::optional<clock::time_point> s_windowStart;
    static inline unsigned s_windowCount = 0;
    static inline std::optional<unsigned> s_maxNfRate;
    static inline std::optional<std::size_t> s_maxResources;
    static inline std::optional<clock::time_point> s_nfWindowStart;
    static inline unsigned s_nfWindowCount = 0;
    static inline std::optional<unsigned> s_retryAfter;
};

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
#endif /* MBSTF_ADMISSION_CONTROL_HH */
