/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: the manifest is repeated by default, unit test
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Covers the interval at which the DASH MPD of a streaming Distribution Session, with its initialisation segments, is sent again
 * (manifestRepetitionRate()). The same rule is on the cards of the 5G-MAG project boards as case 7dc5f779ed32 (ProjectTrackers #280, Object
 * Distribution Method, general requirements) and, for the change of an ancillary resource being reflected at the next repeat, case b9b32514c7ea
 * (ProjectTrackers #279).
 *
 * TS 26.517 V19.3.0 clause 6.2.3.5: "The DASH MPD and its dependent ancillary resources shall be retransmitted on this MBS Distribution Session at a suitable frequency to allow an MBS Client to acquire them and initiate application service consumption in a timely fashion after establishing the MBS Distribution Session with the MBSTF."
 *
 * Without a configured interval the MBSTF sent the MPD once and never again, so an MBS Client that joined the session after that first
 * transmission had no manifest to start from. Any interval of the configuration still wins, and an interval of zero still switches the
 * repetition off.
 */

#include <chrono>
#include <cstdio>
#include <optional>
#include <string>

#include "common.hh"
#include "ManifestRepetition.hh"

using namespace std::chrono_literals;
MBSTF_NAMESPACE_USING;

static int g_pass = 0;
static int g_fail = 0;

static void check(bool ok, const std::string &what)
{
    if (ok) {
        g_pass++;
        std::printf("INFO: %s passed.\n", what.c_str());
    } else {
        g_fail++;
        std::printf("ERROR: %s failed.\n", what.c_str());
    }
}

static void case_7dc5f779ed32_the_manifest_is_repeated_when_nothing_is_configured()
{
    const auto rate = manifestRepetitionRate(std::nullopt, std::nullopt);
    check(rate.count() > 0, "with no interval configured the manifest is sent again after a positive interval (got " + std::to_string(rate.count()) + " ms)");
    check(rate == kDefaultManifestRepetitionRate, "the interval is the default one");
    check(rate > 0ms && rate <= 60s, "the default interval is short enough for a client that joins to wait for the manifest (at most one minute)");
}

static void case_7dc5f779ed32_a_configured_interval_wins()
{
    check(manifestRepetitionRate(2500ms, 10000ms) == 2500ms, "the interval of the manifest handler wins over the one of the streaming options");
    check(manifestRepetitionRate(std::nullopt, 10000ms) == 10000ms, "the interval of the streaming options wins over the default");
    check(manifestRepetitionRate(2500ms, std::nullopt) == 2500ms, "the interval of the manifest handler wins over the default");
}

static void case_7dc5f779ed32_zero_switches_the_repetition_off()
{
    check(manifestRepetitionRate(0ms, 10000ms) == 0ms, "an interval of zero of the manifest handler is kept");
    check(manifestRepetitionRate(std::nullopt, 0ms) == 0ms, "an interval of zero of the streaming options is kept");
}

int main()
{
    case_7dc5f779ed32_the_manifest_is_repeated_when_nothing_is_configured();
    case_7dc5f779ed32_a_configured_interval_wins();
    case_7dc5f779ed32_zero_switches_the_repetition_off();
    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
