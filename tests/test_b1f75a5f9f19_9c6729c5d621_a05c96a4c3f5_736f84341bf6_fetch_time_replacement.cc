/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: earliestFetchTime and latestFetchTime of a replacement object manifest, unit test
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Cases b1f75a5f9f19 (ProjectTrackers #279, earliestFetchTime of the object manifest) and 9c6729c5d621 (#350, Earliest fetch time of the baseline
 * parameters of the object manifest), and cases a05c96a4c3f5 (#279, latestFetchTime) and 736f84341bf6 (#350, Latest fetch time), the part of
 * them that is a replacement of the object manifest.
 *
 * TS 26.517 V19.3.0 Table 6.1.2-1: “The MBSTF shall fetch the object no sooner than this UTC timestamp.”
 *
 * TS 26.517 V19.3.0 Table 6.1.2-1: “The MBSTF shall fetch the object no later than this UTC timestamp.”
 *
 * TS 26.502 V19.6.0 Table 4.5.10-1: “The MBSTF shall fetch the object no sooner than this time.”
 *
 * TS 26.502 V19.6.0 Table 4.5.10-1: “The MBSTF shall fetch the object no later than this time.”
 *
 * An object manifest can be replaced while the MBSTF runs, and what the replacement says about an object that it keeps is what holds from then on.
 * Before, ObjectManifestHandler::update() copied the values of a kept object but left its schedule as it was: an earliestFetchTime moved later did
 * not hold the first fetch of an object back, and an object that was not scheduled at all because its latestFetchTime had passed when the manifest
 * came was not scheduled when a replacement moved the latestFetchTime to a time to come. An object that has been fetched, or is being fetched, is
 * not scheduled again by either: the times say when its first fetch is allowed.
 *
 * The test is on nextIngestItems(), which reports what the handler would fetch next and when.
 */

#include <chrono>
#include <cmath>
#include <cstdio>
#include <format>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <utility>

#include "ogs-core.h"

#include "common.hh"
#include "ObjectController.hh"
#include "ObjectManifestHandler.hh"
#include "ObjectStore.hh"
#include "PullObjectIngester.hh"

using namespace com::fiveg_mag::ref_tools::mbstf;
using std::chrono::seconds;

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

/* An ObjectController that only owns an ObjectStore and ignores what the store tells it: the handler asks its
 * controller for the store and for nothing else. The Distribution Session it would belong to is never used. */
class StoreOnlyController : public ObjectController {
public:
    StoreOnlyController() : ObjectController(noSession()) {};
    virtual ~StoreOnlyController() {};

    virtual void processEvent(Event &, SubscriptionService &) override {};
    virtual void reconfigurePushObjectIngester() override {};
    virtual void reconfigurePullObjectIngesters() override {};
    virtual void reconfigureObjectPackager() override {};
    virtual void flushPackagerQueue() override {};

protected:
    virtual void initPushObjectIngester() override {};
    virtual void initPullObjectIngesters() override {};
    virtual void setObjectPackager() override {};
    virtual void activateObjectPackager() override {};
    virtual void deactivateObjectPackager() override {};

private:
    static DistributionSession &noSession()
    {
        alignas(std::max_align_t) static unsigned char unused[1];
        return *reinterpret_cast<DistributionSession*>(unused);
    };
};

static const std::string A = "http://origin.example/media/a.bin";
static const std::string B = "http://origin.example/media/b.bin";

/* The UTC time, as the object manifest writes it, that many seconds from now (negative for a time that has passed). */
static std::string at(long seconds_from_now)
{
    const auto when = std::chrono::floor<seconds>(std::chrono::system_clock::now()) + seconds(seconds_from_now);
    return std::format("{:%FT%TZ}", when);
}

struct Entry {
    std::string locator;
    std::optional<std::string> earliest;
    std::optional<std::string> latest;
};

/* An object manifest of the objects given, with the earliestFetchTime and latestFetchTime that each has, if it has. */
static std::shared_ptr<ObjectStore::Object> manifestOf(const std::list<Entry> &entries)
{
    std::string json = "{\"objects\":[";
    bool first = true;
    for (const auto &entry : entries) {
        if (!first) json += ",";
        first = false;
        json += "{\"locator\":\"" + entry.locator + "\"";
        if (entry.earliest) json += ",\"earliestFetchTime\":\"" + entry.earliest.value() + "\"";
        if (entry.latest) json += ",\"latestFetchTime\":\"" + entry.latest.value() + "\"";
        json += "}";
    }
    json += "]}";
    ObjectStore::ObjectData data(json.begin(), json.end());
    const std::string url("http://origin.example/manifest.json");
    ObjectStore::Metadata metadata("manifest", "application/3gpp-mbs-object-manifest+json", url, url, url,
                                   std::chrono::system_clock::now());
    return std::make_shared<ObjectStore::Object>(std::move(data), std::move(metadata));
}

struct Next {
    std::list<std::string> locators;   ///< the objects that the handler would fetch next
    double after;                      ///< in how many seconds from now, when there is something to fetch
};

static Next nextOf(ObjectManifestHandler &handler)
{
    const auto before = std::chrono::system_clock::now();
    auto next = handler.nextIngestItems();
    Next result{{}, 0.0};
    for (const auto &item : next.second) result.locators.push_back(item.acquisitionId());
    if (!result.locators.empty()) result.after = std::chrono::duration<double>(next.first - before).count();
    return result;
}

/* Whether the handler would fetch the one object given, and that one only, about that many seconds from now. */
static bool fetchesOnly(const Next &next, const std::string &locator, double after)
{
    return next.locators.size() == 1 && next.locators.front() == locator && std::abs(next.after - after) < 5.0;
}

static bool fetchesNothing(const Next &next)
{
    return next.locators.empty();
}

/* Cases b1f75a5f9f19 and 9c6729c5d621:
 *
 * TS 26.517 V19.3.0 Table 6.1.2-1: “The MBSTF shall fetch the object no sooner than this UTC timestamp.”
 *
 * TS 26.502 V19.6.0 Table 4.5.10-1: “The MBSTF shall fetch the object no sooner than this time.”
 */
static void case_b1f75a5f9f19_9c6729c5d621_an_earliestFetchTime_moved_later_holds_back_the_fetch_of_an_object_not_yet_fetched()
{
    {
        StoreOnlyController controller;
        ObjectManifestHandler handler(manifestOf({{A, std::nullopt, std::nullopt}}), &controller, true);
        check(fetchesOnly(nextOf(handler), A, 0.0), "an object without earliestFetchTime is fetched at once");
        handler.update(manifestOf({{A, at(3600), std::nullopt}}));
        check(fetchesOnly(nextOf(handler), A, 3600.0),
              "a replacement manifest that gives an object not yet fetched an earliestFetchTime an hour on holds its fetch back to then");
    }
    {
        StoreOnlyController controller;
        ObjectManifestHandler handler(manifestOf({{A, at(60), std::nullopt}}), &controller, true);
        check(fetchesOnly(nextOf(handler), A, 60.0), "an object with an earliestFetchTime a minute on is fetched then");
        handler.update(manifestOf({{A, at(7200), std::nullopt}}));
        check(fetchesOnly(nextOf(handler), A, 7200.0),
              "a replacement manifest that moves the earliestFetchTime of an object not yet fetched to two hours on holds its fetch back to then");
    }
    {
        StoreOnlyController controller;
        ObjectManifestHandler handler(manifestOf({{A, at(7200), std::nullopt}}), &controller, true);
        handler.update(manifestOf({{A, at(60), std::nullopt}}));
        check(fetchesOnly(nextOf(handler), A, 60.0),
              "a replacement manifest that moves the earliestFetchTime of an object not yet fetched earlier brings its fetch forward");
    }
    {
        StoreOnlyController controller;
        ObjectManifestHandler handler(manifestOf({{A, at(7200), std::nullopt}}), &controller, true);
        handler.update(manifestOf({{A, std::nullopt, std::nullopt}}));
        check(fetchesOnly(nextOf(handler), A, 0.0),
              "a replacement manifest that takes the earliestFetchTime of an object not yet fetched away lets it be fetched at once");
    }
    {
        /* the object that is kept is held back and the object that is added is not */
        StoreOnlyController controller;
        ObjectManifestHandler handler(manifestOf({{A, std::nullopt, std::nullopt}}), &controller, true);
        handler.update(manifestOf({{A, at(3600), std::nullopt}, {B, std::nullopt, std::nullopt}}));
        check(fetchesOnly(nextOf(handler), B, 0.0),
              "with a replacement manifest that holds one object back and adds another, the other is the one fetched now");
    }
}

/* The same cases: what the times say is when the first fetch is allowed, so they leave alone an object that is being fetched or has been.
 */
static void case_b1f75a5f9f19_9c6729c5d621_an_object_being_fetched_or_fetched_is_not_scheduled_again_by_an_earliestFetchTime()
{
    {
        StoreOnlyController controller;
        ObjectManifestHandler handler(manifestOf({{A, std::nullopt, std::nullopt}}), &controller, true);
        auto first = handler.nextIngestItems();
        check(first.second.size() == 1, "an object without earliestFetchTime is offered for fetching");
        if (!first.second.empty()) handler.startedFetch(first.second.front());
        handler.update(manifestOf({{A, at(3600), std::nullopt}}));
        check(fetchesNothing(nextOf(handler)), "an object whose fetch has started is not offered again by a replacement manifest");
    }
    {
        StoreOnlyController controller;
        ObjectManifestHandler handler(manifestOf({{A, std::nullopt, std::nullopt}}), &controller, true);
        auto first = handler.nextIngestItems();
        if (!first.second.empty()) handler.startedFetch(first.second.front());
        handler.finishRequest(A);
        check(fetchesNothing(nextOf(handler)), "an object that has been fetched, with no keepUpdatedInterval, is not offered again");
        handler.update(manifestOf({{A, at(3600), std::nullopt}}));
        check(fetchesNothing(nextOf(handler)),
              "a replacement manifest that gives a fetched object an earliestFetchTime does not have it fetched again");
        handler.update(manifestOf({{A, std::nullopt, at(3600)}}));
        check(fetchesNothing(nextOf(handler)),
              "a replacement manifest that gives a fetched object a latestFetchTime to come does not have it fetched again");
    }
}

/* Cases a05c96a4c3f5 and 736f84341bf6:
 *
 * TS 26.517 V19.3.0 Table 6.1.2-1: “The MBSTF shall fetch the object no later than this UTC timestamp.”
 *
 * TS 26.502 V19.6.0 Table 4.5.10-1: “The MBSTF shall fetch the object no later than this time.”
 */
static void case_a05c96a4c3f5_736f84341bf6_a_latestFetchTime_moved_later_lets_an_object_that_was_skipped_be_fetched()
{
    {
        StoreOnlyController controller;
        ObjectManifestHandler handler(manifestOf({{A, std::nullopt, at(-60)}}), &controller, true);
        check(fetchesNothing(nextOf(handler)), "an object whose latestFetchTime has passed is not fetched");
        handler.update(manifestOf({{A, std::nullopt, at(3600)}}));
        check(fetchesOnly(nextOf(handler), A, 0.0),
              "a replacement manifest that moves the latestFetchTime of an object that was skipped an hour on has it fetched");
    }
    {
        StoreOnlyController controller;
        ObjectManifestHandler handler(manifestOf({{A, at(-120), at(-60)}}), &controller, true);
        handler.update(manifestOf({{A, at(120), at(3600)}}));
        check(fetchesOnly(nextOf(handler), A, 120.0),
              "a replacement manifest that moves the latestFetchTime of an object that was skipped on, with an earliestFetchTime to come, has it fetched then");
    }
    {
        StoreOnlyController controller;
        ObjectManifestHandler handler(manifestOf({{A, std::nullopt, at(-60)}}), &controller, true);
        handler.update(manifestOf({{A, std::nullopt, at(-30)}}));
        check(fetchesNothing(nextOf(handler)),
              "a replacement manifest whose latestFetchTime for an object that was skipped has passed too does not have it fetched");
        handler.update(manifestOf({{A, std::nullopt, std::nullopt}}));
        check(fetchesOnly(nextOf(handler), A, 0.0),
              "a replacement manifest that takes the latestFetchTime of an object that was skipped away has it fetched");
    }
    {
        /* the object that is skipped is not the one that is fetched */
        StoreOnlyController controller;
        ObjectManifestHandler handler(manifestOf({{A, std::nullopt, at(-60)}, {B, std::nullopt, std::nullopt}}), &controller, true);
        check(fetchesOnly(nextOf(handler), B, 0.0), "of an object that was skipped and another, the other is fetched");
        handler.update(manifestOf({{A, std::nullopt, at(3600)}, {B, std::nullopt, std::nullopt}}));
        auto next = nextOf(handler);
        check(next.locators.size() == 2 && std::abs(next.after) < 5.0,
              "a replacement manifest that moves the latestFetchTime of the skipped object on has both objects fetched");
    }
    {
        /* an object that the replacement adds with a latestFetchTime that has passed, and a later replacement that moves it on */
        StoreOnlyController controller;
        ObjectManifestHandler handler(manifestOf({{A, std::nullopt, std::nullopt}}), &controller, true);
        handler.update(manifestOf({{A, std::nullopt, std::nullopt}, {B, std::nullopt, at(-60)}}));
        auto first = nextOf(handler);
        check(fetchesOnly(first, A, 0.0), "an object that a replacement manifest adds with a latestFetchTime that has passed is not fetched");
        handler.update(manifestOf({{A, std::nullopt, std::nullopt}, {B, std::nullopt, at(3600)}}));
        auto second = nextOf(handler);
        check(second.locators.size() == 2, "a later replacement manifest that moves its latestFetchTime on has it fetched");
    }
    {
        /* an object that was skipped, taken out by a replacement manifest and put back by a later one with a latestFetchTime to come */
        StoreOnlyController controller;
        ObjectManifestHandler handler(manifestOf({{A, std::nullopt, at(-60)}, {B, std::nullopt, std::nullopt}}), &controller, true);
        handler.update(manifestOf({{B, std::nullopt, std::nullopt}}));
        handler.update(manifestOf({{A, std::nullopt, at(3600)}, {B, std::nullopt, std::nullopt}}));
        auto next = nextOf(handler);
        check(next.locators.size() == 2, "an object that a replacement manifest takes out and a later one puts back with a latestFetchTime to come is fetched");
    }
}

int main(int argc, char *argv[])
{
    ogs_core_initialize();
    initialise_logging();

    case_b1f75a5f9f19_9c6729c5d621_an_earliestFetchTime_moved_later_holds_back_the_fetch_of_an_object_not_yet_fetched();
    case_b1f75a5f9f19_9c6729c5d621_an_object_being_fetched_or_fetched_is_not_scheduled_again_by_an_earliestFetchTime();
    case_a05c96a4c3f5_736f84341bf6_a_latestFetchTime_moved_later_lets_an_object_that_was_skipped_be_fetched();

    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
