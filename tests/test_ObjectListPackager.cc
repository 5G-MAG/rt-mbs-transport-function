/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: ObjectListPackager tests
 ******************************************************************************
 * Copyright: (C)2024 British Broadcasting Corporation
 * License: 5G-MAG Public License v1
 * Author(s): Dev Audsin
 *
 * For full license terms please see the LICENSE file distributed with this
 * program. If this file is missing then the license can be retrieved from
 * https://drive.google.com/file/d/1cinCiA778IErENZ3JN52VFW-1ffHpx7Z/view
 */

/* Covers the transmission ordering the segment streaming operating mode requires.
 *
 * TS 26.517 V19.3.0 clause 6.2.3.5: "The MBSTF shall transmit each object in the object list such
 * that the last packet of the delivered FLUTE transmission object (including any FEC recovery
 * packets, when configured) is available at the MBSTF Client no later than its availability start
 * time."
 *
 * The packaging queue is ordered by each item's deadline, which for OBJECT_STREAMING is that
 * availability start time. Only the ordering is exercised here: constructing an ObjectListPackager
 * brings up a FLUTE transmitter and its sockets, which is not a unit test, so the predicate is
 * tested directly.
 */

#include <chrono>
#include <iostream>
#include <list>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include "ObjectStore.hh"
#include "ObjectListPackager.hh"

MBSTF_NAMESPACE_START
using namespace std::literals;

int pass = 0;
int fail = 0;

static void check(bool condition, const std::string &what)
{
    if (condition) {
        pass++;
        std::cout << "INFO: " << what << " passed." << std::endl;
    } else {
        fail++;
        std::cout << "ERROR: " << what << " failed." << std::endl;
    }
}

using time_type = ObjectListPackager::time_type;

static std::shared_ptr<ObjectStore::Object> makeObject(const std::string &object_id)
{
    ObjectStore::ObjectData data = {0x31, 0x32};
    ObjectStore::Metadata metadata(object_id, "application/octet-stream", "url-" + object_id,
                                   "fetched-" + object_id, "acquisition-" + object_id,
                                   std::chrono::system_clock::now());
    return std::make_shared<ObjectStore::Object>(std::move(data), std::move(metadata));
}

/* An object whose availability start time is earlier must be transmitted first. */
static void testEarlierDeadlineSortsFirst()
{
    auto now = std::chrono::system_clock::now();
    ObjectListPackager::PackageItem early(makeObject("early"), time_type(now + 10s));
    ObjectListPackager::PackageItem late(makeObject("late"), time_type(now + 60s));

    check(ObjectListPackager::PackageItem::earlierDeadlineFirst(early, late),
          "testEarlierDeadlineSortsFirst early before late");
    check(!ObjectListPackager::PackageItem::earlierDeadlineFirst(late, early),
          "testEarlierDeadlineSortsFirst late not before early");
}

/* An object with no known availability start time must not displace one that has a stated time. */
static void testItemWithoutDeadlineSortsLast()
{
    auto now = std::chrono::system_clock::now();
    ObjectListPackager::PackageItem dated(makeObject("dated"), time_type(now + 30s));
    ObjectListPackager::PackageItem undated(makeObject("undated"));

    check(ObjectListPackager::PackageItem::earlierDeadlineFirst(dated, undated),
          "testItemWithoutDeadlineSortsLast dated before undated");
    check(!ObjectListPackager::PackageItem::earlierDeadlineFirst(undated, dated),
          "testItemWithoutDeadlineSortsLast undated not before dated");
    check(!ObjectListPackager::PackageItem::earlierDeadlineFirst(undated, undated),
          "testItemWithoutDeadlineSortsLast undated not before itself");
}

/* The whole queue, sorted, must come out in availability start time order with the undated last.
 * This is the property the clause actually depends on, rather than any single comparison. */
static void testQueueSortsIntoAvailabilityOrder()
{
    auto now = std::chrono::system_clock::now();
    std::list<ObjectListPackager::PackageItem> queue;
    queue.emplace_back(makeObject("third"), time_type(now + 90s));
    queue.emplace_back(makeObject("undated"));
    queue.emplace_back(makeObject("first"), time_type(now + 10s));
    queue.emplace_back(makeObject("second"), time_type(now + 50s));

    queue.sort(ObjectListPackager::PackageItem::earlierDeadlineFirst);

    std::vector<std::string> order;
    for (auto &item : queue) {
        order.push_back(item.object()->second.objectId());
    }

    check(order.size() == 4 && order[0] == "first" && order[1] == "second" &&
          order[2] == "third" && order[3] == "undated",
          "testQueueSortsIntoAvailabilityOrder");
    if (fail) {
        std::cout << "       order was:";
        for (const auto &id : order) std::cout << " " << id;
        std::cout << std::endl;
    }
}

/* An object already past its availability start time must still sort ahead of later ones, so a
 * late arrival is sent next rather than being starved by objects due further out. */
static void testOverdueObjectSortsFirst()
{
    auto now = std::chrono::system_clock::now();
    ObjectListPackager::PackageItem overdue(makeObject("overdue"), time_type(now - 30s));
    ObjectListPackager::PackageItem upcoming(makeObject("upcoming"), time_type(now + 30s));

    check(ObjectListPackager::PackageItem::earlierDeadlineFirst(overdue, upcoming),
          "testOverdueObjectSortsFirst");
}

MBSTF_NAMESPACE_STOP

MBSTF_NAMESPACE_USING;

/* The availability end time is a ceiling on File@Expires (the object is not available after it), so
 * an ingest Cache-Control that would put it later must not win.
 */
static void testFileExpiryBoundedByAvailabilityEnd()
{
    const auto now = time_type::clock::now();
    const auto availability_end = now + 10s;
    const auto cache_expires = now + 60s;   // later than the ceiling
    const auto fallback = now + 3600s;

    check(ObjectListPackager::fileExpiryTime(cache_expires, availability_end, fallback) == availability_end,
          "testFileExpiryTime clamps a later Cache-Control down to the availability end time");
}

/* Equally, the clause says "equal to or earlier than", so an earlier Cache-Control is kept as is. */
static void testFileExpiryKeepsEarlierCacheControl()
{
    const auto now = time_type::clock::now();
    const auto availability_end = now + 60s;
    const auto cache_expires = now + 10s;   // earlier than the ceiling
    const auto fallback = now + 3600s;

    check(ObjectListPackager::fileExpiryTime(cache_expires, availability_end, fallback) == cache_expires,
          "testFileExpiryTime keeps a Cache-Control that is already earlier than the availability end time");
}

/* With no availability end time known the ceiling does not apply, and with no Cache-Control the
 * caller's fallback is used. Both are the pre-existing behaviour and must be unchanged.
 */
static void testFileExpiryWithoutAvailabilityEnd()
{
    const auto now = time_type::clock::now();
    const auto cache_expires = now + 60s;
    const auto fallback = now + 3600s;

    check(ObjectListPackager::fileExpiryTime(cache_expires, std::nullopt, fallback) == cache_expires,
          "testFileExpiryTime uses Cache-Control unchanged when no availability end time is known");
    check(ObjectListPackager::fileExpiryTime(std::nullopt, std::nullopt, fallback) == fallback,
          "testFileExpiryTime falls back when neither is known");
    check(ObjectListPackager::fileExpiryTime(std::nullopt, now + 10s, fallback) == now + 10s,
          "testFileExpiryTime clamps the fallback to the availability end time when only that is known");
}

/* An origin that sends an object already expired (Cache-Control max-age below Age) must not have it announced
 * expired in the FDT, or the MBS Client does not cache it (5G-MAG/rt-mbs-transport-function#79). The earliest
 * expiry raises the announced one, and the availability end time still caps the result.
 */
static void testFileExpiryEarliest()
{
    const auto now = time_type::clock::now();
    const auto fallback = now + 3600s;
    const auto earliest = now + 10s;

    check(ObjectListPackager::fileExpiryTime(now - 5s, std::nullopt, fallback, earliest) == earliest,
          "testFileExpiryEarliest raises an expiry that is already past to the earliest");
    check(ObjectListPackager::fileExpiryTime(now + 30s, std::nullopt, fallback, earliest) == now + 30s,
          "testFileExpiryEarliest leaves a later expiry alone");
    check(ObjectListPackager::fileExpiryTime(std::nullopt, std::nullopt, now + 2s, earliest) == earliest,
          "testFileExpiryEarliest raises the fallback too");
    check(ObjectListPackager::fileExpiryTime(now - 5s, now + 4s, fallback, earliest) == now + 4s,
          "testFileExpiryEarliest keeps the availability end time as the ceiling");
    check(ObjectListPackager::fileExpiryTime(now - 5s, std::nullopt, fallback) == now - 5s,
          "testFileExpiryEarliest changes nothing when no earliest is given");
}

/* Case c21efa066a80 (ProjectTrackers #280, File@Expires of an object of a segment stream):
 *
 * TS 26.517 V19.3.0 clause 6.2.3.5: “The File@Expires attribute for each object shall be set such that it is equal to or earlier than its latest availability start time.”
 *
 * The availability start time is the ceiling of File@Expires, as the sentence says, and the availability end time, which is not earlier than the
 * start time, still is one: the sentence that follows it gives the end time to Cache-Control@Expires.
 */
static void testFileExpiryBoundedByAvailabilityStart_c21efa066a80()
{
    const auto now = time_type::clock::now();
    const auto availability_start = now + 10s;
    const auto availability_end = now + 600s;
    const auto fallback = now + 3600s;

    check(ObjectListPackager::fileExpiryTime(now + 60s, availability_end, fallback, std::nullopt, availability_start) == availability_start,
          "testFileExpiryTime clamps a later Cache-Control down to the availability start time (c21efa066a80)");
    check(ObjectListPackager::fileExpiryTime(now + 5s, availability_end, fallback, std::nullopt, availability_start) == now + 5s,
          "testFileExpiryTime keeps a Cache-Control that is earlier than the availability start time (c21efa066a80)");
    check(ObjectListPackager::fileExpiryTime(std::nullopt, availability_end, fallback, std::nullopt, availability_start) == availability_start,
          "testFileExpiryTime clamps the fallback to the availability start time (c21efa066a80)");
    check(ObjectListPackager::fileExpiryTime(now + 60s, std::nullopt, fallback, std::nullopt, availability_start) == availability_start,
          "testFileExpiryTime clamps to the availability start time when no availability end time is known (c21efa066a80)");
    check(ObjectListPackager::fileExpiryTime(now + 60s, availability_end, fallback, std::nullopt, std::nullopt) == now + 60s,
          "testFileExpiryTime does not clamp to a start time that is not known (c21efa066a80)");
    check(ObjectListPackager::fileExpiryTime(now + 60s, now + 4s, fallback, std::nullopt, availability_start) == now + 4s,
          "testFileExpiryTime keeps the availability end time as a ceiling too when it is the earlier (c21efa066a80)");
    /* the earliest expiry that is raised for an origin that sends an object already expired is below the ceiling: the clause is a shall */
    check(ObjectListPackager::fileExpiryTime(now - 5s, availability_end, fallback, now + 30s, availability_start) == availability_start,
          "testFileExpiryTime does not raise the expiry above the availability start time for the earliest expiry (c21efa066a80)");
    check(ObjectListPackager::fileExpiryTime(now - 5s, availability_end, fallback, now + 5s, availability_start) == now + 5s,
          "testFileExpiryTime raises an expiry that is already past to the earliest when that is below the availability start time (c21efa066a80)");
}

/* The queue orders by deadline, so an item constructed without one cannot participate in that
 * ordering at all. Guards the wiring in ObjectStreamingController::sendToPackager(), which passes
 * the object's availability start time: before it, every segment-streaming item was undated and
 * sorted as though it had no availability constraint.
 */
static void testItemCarriesTheAvailabilityStartTimeAsItsDeadline_0e6e45e1ce3f()
{
    const auto now = time_type::clock::now();
    auto object = makeObject("with-availability");
    object->second.availabilityStartTime(now + 30s);

    ObjectListPackager::PackageItem item(object, object->second.availabilityStartTime());
    check(item.deadline().has_value(),
          "testItemCarriesTheAvailabilityStartTimeAsItsDeadline_0e6e45e1ce3f sets a deadline");
    check(item.deadline().value() == now + 30s,
          "testItemCarriesTheAvailabilityStartTimeAsItsDeadline_0e6e45e1ce3f uses the availability start time");

    auto undated = makeObject("without-availability");
    ObjectListPackager::PackageItem undated_item(undated, undated->second.availabilityStartTime());
    check(!undated_item.deadline().has_value(),
          "testItemCarriesTheAvailabilityStartTimeAsItsDeadline_0e6e45e1ce3f leaves an object without one undated");
    check(ObjectListPackager::PackageItem::earlierDeadlineFirst(item, undated_item),
          "testItemCarriesTheAvailabilityStartTimeAsItsDeadline_0e6e45e1ce3f sorts the dated item first");
}

int main()
{
    std::cout << "### ObjectListPackager: Test start ####" << std::endl;

    testEarlierDeadlineSortsFirst();
    testItemWithoutDeadlineSortsLast();
    testQueueSortsIntoAvailabilityOrder();
    testOverdueObjectSortsFirst();
    testFileExpiryBoundedByAvailabilityEnd();
    testFileExpiryKeepsEarlierCacheControl();
    testFileExpiryWithoutAvailabilityEnd();
    testFileExpiryEarliest();
    testFileExpiryBoundedByAvailabilityStart_c21efa066a80();
    testItemCarriesTheAvailabilityStartTimeAsItsDeadline_0e6e45e1ce3f();

    std::cout << "Test: ObjectListPackager Pass: " << pass << " Fail: " << fail << std::endl;
    std::cout << "### ObjectListPackager: Test finish ####" << std::endl;
    return fail ? 1 : 0;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
