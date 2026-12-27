/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: delivery of an object by its availability start time, unit test
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Case 37ae5c4c16e8 (ProjectTrackers #279), for the segment streaming operating mode of the Object Distribution Method.
 *
 * TS 26.517 V19.3.0 clause 6.2.3.5: “The MBSTF shall transmit each object in the object list such that the last packet of the delivered FLUTE transmission object (including any FEC recovery packets, when configured) is available at the MBSTF Client no later than its availability start time.”
 *
 * The packaging queue is ordered by availability start time already, earliest first (ObjectListPackager::earlierDeadlineFirst). What is
 * covered here is the test of whether an object, sent at the rate limit of the session with the repair symbols of its AL-FEC, can reach
 * the client by that time at all, which the packager makes when it starts to send an object and reports when the answer is no: sending cannot
 * be made faster than the rate limit, so a late object is reported (it is left to the operator to raise the bit rate or the distribution
 * offset) and not dropped. The estimate is a least time: the headers of the packets are not counted.
 *
 * With --old-behaviour the stand-in of the code before the case is used: no test, every object is taken to be in time.
 */

#include <chrono>
#include <cstdio>
#include <string>

#include "common.hh"
#include "ObjectListPackager.hh"

using namespace com::fiveg_mag::ref_tools::mbstf;
using namespace std::literals;
using time_type = ObjectListPackager::time_type;

static int g_pass = 0;
static int g_fail = 0;
static bool g_old_behaviour = false;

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

static bool in_time(const time_type &start, size_t octets, uint32_t kbps, uint32_t fec_percent, const time_type &availability_start)
{
    if (g_old_behaviour) return true;
    return ObjectListPackager::canBeDeliveredByAvailabilityStart(start, octets, kbps, fec_percent, availability_start);
}

int main(int argc, char **argv)
{
    for (int i = 1; i < argc; i++) {
        if (std::string(argv[i]) == "--old-behaviour") g_old_behaviour = true;
    }
    const time_type now = std::chrono::system_clock::now();

    if (!g_old_behaviour) {
        check(ObjectListPackager::transmissionTime(1000000, 8000, 0) == 1000ms, "a megaoctet at eight megabits per second takes a second");
        check(ObjectListPackager::transmissionTime(1000000, 8000, 25) == 1250ms, "with repair symbols of a quarter of the source symbols it takes a quarter longer");
        check(ObjectListPackager::transmissionTime(1000000, 0, 25) == 0ms, "with no rate limit there is no least time");
        check(ObjectListPackager::transmissionTime(1, 100000, 0) >= 1ms, "the least time is never rounded down to nothing for an object that has octets");
    }

    check(in_time(now, 1000000, 8000, 0, now + 2s), "an object that takes a second is in time for an availability start two seconds away");
    check(!in_time(now, 1000000, 8000, 0, now + 500ms), "and is not in time for one half a second away");
    check(!in_time(now, 1000000, 8000, 25, now + 1100ms), "with the repair symbols of the AL-FEC it takes 1.25 seconds, so it is not in time for 1.1 seconds");
    check(in_time(now, 1000000, 8000, 25, now + 1300ms), "but it is in time for 1.3 seconds");
    check(!in_time(now, 1000, 8000, 0, now - 1s), "an object whose availability start time has gone is not in time");
    check(in_time(now, 1000000, 0, 25, now + 1ms), "an object sent with no rate limit is in time if its availability start has not gone");

    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
