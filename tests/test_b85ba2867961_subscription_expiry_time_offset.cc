/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: the expiryTime of a status subscription, unit test
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Case b85ba2867961 (ProjectTrackers #324, DistSessionSubscription of the Nmbstf_DistSession API): the expiryTime of a subscription, as
 * the consumer sends it when it creates the subscription and when it patches it.
 *
 * TS 29.581 V19.3.0 clause 6.1.6.2.10: “When present in the subscription creation request, it shall indicate the time up to which the subscription is desired to be kept active and after which the subscribed events shall stop generating notifications.”
 *
 * The type of the attribute is DateTime:
 *
 * TS 29.571 V19.8.0 clause 5.2.2: “String with format "date-time" as defined in OpenAPI Specification [3]”
 *
 * That is an RFC 3339 date-time, whose time zone is "Z" or a numeric offset such as "+01:00", and the generated model of the MBSTF accepts both.
 * The MBSTF read the time as a time in UTC only, so a time with an offset passed the check of the model and then failed to be read: the
 * subscription was left with an expiry time of the epoch, which is long past, and it was removed at once. The time is now read whatever its
 * offset, and a time that cannot be read (a month 13, say, which the pattern of the model lets through) is refused with 400, where it expired
 * the subscription before. The tests use a subscription that belongs to no Distribution Session, which has no timer to run.
 */

#include <chrono>
#include <cstdio>
#include <memory>
#include <optional>
#include <string>

#include "ogs-core.h"
#include "ogs-sbi.h" // include before "common.hh" to ensure correct logging domain

#include "common.hh"
#include "DistributionSessionSubscription.hh"
#include "openapi/model/CJson.hh"
#include "openapi/model/ModelException.hh"

MBSTF_NAMESPACE_USING;
using fiveg_mag_reftools::CJson;
using fiveg_mag_reftools::ModelException;
using namespace std::chrono_literals;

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

using time_point = std::chrono::system_clock::time_point;

/* The UTC time of 1 June 2030 at the hour, minute and seconds given, to the millisecond. */
static time_point at(std::chrono::milliseconds time_of_day)
{
    return std::chrono::time_point_cast<std::chrono::system_clock::duration>(
            std::chrono::sys_days{std::chrono::year{2030}/std::chrono::June/1} + time_of_day);
}

static std::string subscriptionJson(const std::optional<std::string> &expiry_time)
{
    std::string json = R"({"eventList":["SESSION_ACTIVATED"],"notifyUri":"http://127.0.0.1:1/notify")";
    if (expiry_time) json += ",\"expiryTime\":\"" + expiry_time.value() + "\"";
    return json + "}";
}

/* The expiry time that a subscription created with the time given holds, or nothing when none is held or the creation is refused. */
struct Created {
    bool refused;
    std::optional<time_point> expiry;
};

static Created create(const std::optional<std::string> &expiry_time)
{
    try {
        CJson json = CJson::parse(subscriptionJson(expiry_time));
        DistributionSessionSubscription subscription(std::weak_ptr<DistributionSession>(), json, true);
        return Created{false, subscription.expiryTime()};
    } catch (const ModelException &) {
        return Created{true, std::nullopt};
    }
}

static void checkCreated(const std::string &expiry_time, const time_point &expected)
{
    auto created = create(expiry_time);
    check(!created.refused && created.expiry && created.expiry.value() == expected,
          "a subscription created with the expiryTime " + expiry_time + " expires at the time that it gives");
}

static void case_b85ba2867961_a_subscription_is_created_with_an_expiryTime_of_any_offset()
{
    checkCreated("2030-06-01T12:00:00Z", at(12h));
    checkCreated("2030-06-01T12:00:00+01:00", at(11h));
    checkCreated("2030-06-01T12:00:00-05:30", at(17h + 30min));
    checkCreated("2030-06-01T12:00:00.5+02:00", at(10h + 500ms));
    checkCreated("2030-06-01T12:00:00.250Z", at(12h + 250ms));
    checkCreated("2030-06-01T12:00:00+00:00", at(12h));
    checkCreated("2030-06-01T00:30:00+01:00", at(-30min));   // the day before, in UTC

    auto none = create(std::nullopt);
    check(!none.refused && !none.expiry, "a subscription created without an expiryTime has none");
}

static void case_b85ba2867961_an_expiryTime_that_cannot_be_read_is_refused()
{
    check(create("2030-13-01T12:00:00Z").refused, "a subscription created with the month 13 is refused");
    check(create("2030-06-31T12:00:00+01:00").refused, "a subscription created with the 31st of June is refused");
    check(create("2030-06-01T25:00:00Z").refused, "a subscription created with the hour 25 is refused");
    check(create("2030-06-01T12:00:00+25:00").refused, "a subscription created with an offset of 25 hours is refused");
    check(create("2030-06-01T12:00:00+01:60").refused, "a subscription created with an offset of 60 minutes is refused");
}

/* PATCH of the expiryTime of a subscription: the operation is a replace of /expiryTime. */
static std::string replaceExpiry(const std::string &expiry_time)
{
    return R"([{"op":"replace","path":"/expiryTime","value":")" + expiry_time + "\"}]";
}

static void case_b85ba2867961_a_patch_of_the_expiryTime_takes_any_offset()
{
    CJson created = CJson::parse(subscriptionJson("2030-06-01T12:00:00Z"));
    DistributionSessionSubscription subscription(std::weak_ptr<DistributionSession>(), created, true);

    CJson patch = CJson::parse(replaceExpiry("2030-06-02T08:00:00+02:00"));
    subscription.update(patch, true);
    check(subscription.expiryTime() && subscription.expiryTime().value() == at(24h + 6h),
          "a patch that replaces the expiryTime by a time with an offset moves the expiry to that time");
    check(subscription.distSessionSubscription().getExpiryTime() == std::optional<std::string>("2030-06-02T08:00:00+02:00"),
          "the subscription keeps the expiryTime as it was given");

    CJson patch_utc = CJson::parse(replaceExpiry("2030-06-03T08:00:00Z"));
    subscription.update(patch_utc, true);
    check(subscription.expiryTime() && subscription.expiryTime().value() == at(48h + 8h), "a patch with a time in UTC moves the expiry to that time");

    /* a time that cannot be read is refused and the subscription keeps the time it had */
    bool refused = false;
    try {
        CJson bad = CJson::parse(replaceExpiry("2030-13-45T12:00:00+01:00"));
        subscription.update(bad, true);
    } catch (const ModelException &) {
        refused = true;
    }
    check(refused, "a patch with an expiryTime that cannot be read is refused");
    check(subscription.expiryTime() && subscription.expiryTime().value() == at(48h + 8h),
          "a subscription whose patch was refused keeps its expiry");
    check(subscription.distSessionSubscription().getExpiryTime() == std::optional<std::string>("2030-06-03T08:00:00Z"),
          "a subscription whose patch was refused keeps its expiryTime");
}

int main()
{
    ogs_core_initialize();
    initialise_logging();

    case_b85ba2867961_a_subscription_is_created_with_an_expiryTime_of_any_offset();
    case_b85ba2867961_an_expiryTime_that_cannot_be_read_is_refused();
    case_b85ba2867961_a_patch_of_the_expiryTime_takes_any_offset();

    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
