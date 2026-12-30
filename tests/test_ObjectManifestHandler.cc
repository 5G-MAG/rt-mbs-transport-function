/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: when an object of an object manifest is checked for updates, unit test
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Covers what ObjectManifestHandler::finishRequest() leaves scheduled for an object of the object manifest once the
 * object has been fetched: whether the MBSTF fetches it again to check for updates at its origin, and when, as
 * nextIngestItems() reports it. The same rules are on the cards of the 5G-MAG project boards as case 8407a1c8d815
 * (ProjectTrackers #279, keepUpdatedInterval of the object manifest) and case 764a7210f09c (ProjectTrackers #350,
 * Update period of the baseline parameters of the object manifest).
 */

#include <microhttpd.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <cmath>
#include <cstdio>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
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
static std::string g_origin;   ///< the URL of the local server that stands in for the origin, without a path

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

static const char *const LOCATOR = "http://origin.example/media/a.bin";

/* An object manifest of the one object at the locator given, with the keepUpdatedInterval given or without one. */
static std::shared_ptr<ObjectStore::Object> manifestOf(const std::optional<int> &keep_updated_interval, const std::string &locator = LOCATOR)
{
    std::string json = std::string("{\"objects\":[{\"locator\":\"") + locator + "\"";
    if (keep_updated_interval) json += ",\"keepUpdatedInterval\":" + std::to_string(keep_updated_interval.value());
    json += "}]}";
    ObjectStore::ObjectData data(json.begin(), json.end());
    const std::string url("http://origin.example/manifest.json");
    ObjectStore::Metadata metadata("manifest", "application/3gpp-mbs-object-manifest+json", url, url, url,
                                   std::chrono::system_clock::now());
    return std::make_shared<ObjectStore::Object>(std::move(data), std::move(metadata));
}

/* The object at LOCATOR is fetched, with the HTTP cache lifetime given (when the origin sent no max-age, PullObjectIngester stores
 * the object with ObjectStore::Metadata::cacheExpiry() seconds and not as cache control of the origin), and the handler is told the
 * request is finished. Returns in how many seconds after the fetch the handler would fetch the object next, if it would fetch it
 * again at all. */
static std::optional<double>
nextFetchAfterFetching(const std::optional<int> &keep_updated_interval, seconds cache_lifetime, bool origin_cache_control,
                       bool collection_mode = false)
{
    StoreOnlyController controller;
    ObjectManifestHandler handler(manifestOf(keep_updated_interval), &controller, true);
    if (collection_mode) handler.objectCollectionMode(true);

    const auto fetched = std::chrono::system_clock::now();
    ObjectStore::ObjectData data(100, 'x');
    ObjectStore::Metadata metadata("object", "application/octet-stream", LOCATOR, LOCATOR, LOCATOR, fetched,
                                   std::nullopt, std::nullopt, fetched + cache_lifetime);
    metadata.originCacheControl(origin_cache_control);
    controller.objectStore()->addObject("object", std::move(data), std::move(metadata), true);

    handler.finishRequest(LOCATOR);

    auto next = handler.nextIngestItems();
    if (next.second.empty()) return std::nullopt;
    return std::chrono::duration<double>(next.first - fetched).count();
}

/* The object at LOCATOR was fetched a while ago, with the HTTP cache lifetime given (as for nextFetchAfterFetching()), under an object
 * manifest with the keepUpdatedInterval given or without one, and the handler was told the request is finished. The object manifest is
 * then replaced by one with the keepUpdatedInterval given, as the update of an object manifest does. Returns in how many seconds after
 * the fetch the handler would fetch the object next, if it would fetch it again at all, first before the update and then after it. */
struct Replaced {
    std::optional<double> before;
    std::optional<double> after;
};

static Replaced
nextFetchAfterReplacingManifest(const std::optional<int> &first_interval, const std::optional<int> &replacement_interval,
                                seconds fetched_ago, seconds cache_lifetime, bool origin_cache_control, bool collection_mode = false)
{
    StoreOnlyController controller;
    ObjectManifestHandler handler(manifestOf(first_interval), &controller, true);
    if (collection_mode) handler.objectCollectionMode(true);

    const auto fetched = std::chrono::system_clock::now() - fetched_ago;
    ObjectStore::ObjectData data(100, 'x');
    ObjectStore::Metadata metadata("object", "application/octet-stream", LOCATOR, LOCATOR, LOCATOR, fetched,
                                   std::nullopt, std::nullopt, fetched + cache_lifetime);
    metadata.originCacheControl(origin_cache_control);
    metadata.receivedTime(fetched);
    controller.objectStore()->addObject("object", std::move(data), std::move(metadata), true);

    handler.finishRequest(LOCATOR);

    Replaced result;
    auto before = handler.nextIngestItems();
    if (!before.second.empty()) result.before = std::chrono::duration<double>(before.first - fetched).count();

    handler.update(manifestOf(replacement_interval));

    auto after = handler.nextIngestItems();
    if (!after.second.empty()) result.after = std::chrono::duration<double>(after.first - fetched).count();
    return result;
}

/* Whether a time in seconds after the fetch is the one expected: a manifest handler counts a keepUpdatedInterval from when it was made, a little before the fetch. */
static bool isAbout(const std::optional<double> &after_fetch, double expected)
{
    return after_fetch && std::abs(after_fetch.value() - expected) < 5.0;
}

/* How many requests the origin has had for a path. */
static std::mutex g_requestsMutex;
static std::map<std::string, int> g_requests;

static int requestsFor(const std::string &path)
{
    std::lock_guard<std::mutex> lock(g_requestsMutex);
    return g_requests[path];
}

/* A local HTTP server stands in for the origin of the objects: the path /cached is sent with a max-age of an hour, any other path
 * without cache control. */
static MHD_Result originHandler(void *, struct MHD_Connection *connection, const char *url, const char *, const char *, const char *, size_t *, void **)
{
    {
        std::lock_guard<std::mutex> lock(g_requestsMutex);
        g_requests[url]++;
    }
    static const char body[] = "object data";
    struct MHD_Response *response = MHD_create_response_from_buffer(sizeof(body) - 1, const_cast<char *>(body), MHD_RESPMEM_PERSISTENT);
    MHD_add_response_header(response, "Content-Type", "application/octet-stream");
    if (std::string(url) == "/cached") MHD_add_response_header(response, "Cache-Control", "max-age=3600, public");
    const MHD_Result result = MHD_queue_response(connection, 200, response);
    MHD_destroy_response(response);
    return result;
}

static struct MHD_Daemon *startOrigin(unsigned short first, unsigned short &port)
{
    for (unsigned short candidate = first; candidate < first + 100; candidate++) {
        struct sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(candidate);
        inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
        struct MHD_Daemon *daemon = MHD_start_daemon(MHD_USE_SELECT_INTERNALLY, candidate, nullptr, nullptr, originHandler, nullptr,
                                                     MHD_OPTION_SOCK_ADDR, reinterpret_cast<const struct sockaddr *>(&addr), MHD_OPTION_END);
        if (daemon) { port = candidate; return daemon; }
    }
    port = 0;
    return nullptr;
}

struct Pulled {
    bool stored;                  ///< the object arrived in the object store
    std::optional<double> next;   ///< in how many seconds after the start the handler would fetch the object next, if it would fetch it again at all
};

/* The object at the origin is pulled by a PullObjectIngester, as the MBSTF pulls it, and the handler is told the request is finished. */
static Pulled pull(const std::string &locator, const std::optional<int> &keep_updated_interval, bool collection_mode = false)
{
    StoreOnlyController controller;
    ObjectManifestHandler handler(manifestOf(keep_updated_interval, locator), &controller, true);
    if (collection_mode) handler.objectCollectionMode(true);
    const auto start = std::chrono::system_clock::now();

    PullObjectIngester ingester(controller.objectStore(), controller, std::list<PullObjectIngester::IngestItem>{
                                PullObjectIngester::IngestItem("object", locator, locator)});
    for (int i = 0; i < 100 && !controller.objectStore()->tryGetMetadata("object"); i++) std::this_thread::sleep_for(std::chrono::milliseconds(100));
    if (!controller.objectStore()->tryGetMetadata("object")) return Pulled{false, std::nullopt};

    handler.finishRequest(locator);

    auto next = handler.nextIngestItems();
    if (next.second.empty()) return Pulled{true, std::nullopt};
    return Pulled{true, std::chrono::duration<double>(next.first - start).count()};
}

/* Case 8407a1c8d815 (ProjectTrackers #279) and case 764a7210f09c (ProjectTrackers #350):
 *
 * TS 26.517 V19.3.0 Table 6.1.2-1: "If omitted, the MBSTF shall not attempt to check for updates to the object."
 *
 * TS 26.502 V19.6.0 Table 4.5.10-1: "If omitted, the MBSTF shall not attempt to check for updates to the object."
 */
static void case_8407a1c8d815_764a7210f09c_an_object_without_keepUpdatedInterval_is_not_checked_again()
{
    /* the decision itself */
    const auto last_check = std::chrono::system_clock::time_point(seconds(1700000000));
    check(!ObjectManifestHandler::nextUpdateCheck(std::nullopt, last_check, std::nullopt),
          "an object that is not stored, without keepUpdatedInterval, has no next check");
    check(!ObjectManifestHandler::nextUpdateCheck(std::nullopt, last_check, last_check + seconds(ObjectStore::Metadata::cacheExpiry())),
          "an object with the default cache lifetime, without keepUpdatedInterval, has no next check");
    check(!ObjectManifestHandler::nextUpdateCheck(std::nullopt, last_check, last_check + seconds(3600)),
          "an object with a cache lifetime of an hour from its origin, without keepUpdatedInterval, has no next check");
    auto with_interval = ObjectManifestHandler::nextUpdateCheck(7200, last_check, std::nullopt);
    check(with_interval && with_interval.value() == last_check + seconds(7200),
          "an object that is not stored is checked again after its keepUpdatedInterval");
    auto with_interval_and_lifetime = ObjectManifestHandler::nextUpdateCheck(7200, last_check, last_check + seconds(3600));
    check(with_interval_and_lifetime && with_interval_and_lifetime.value() <= last_check + seconds(7200),
          "an object with a keepUpdatedInterval is checked again by the end of it");

    /* what finishRequest() leaves scheduled */
    auto after_default_lifetime = nextFetchAfterFetching(std::nullopt, seconds(ObjectStore::Metadata::cacheExpiry()), false);
    check(!after_default_lifetime, "an object without keepUpdatedInterval, whose origin gave it no cache lifetime, is not fetched again");

    auto after_max_age = nextFetchAfterFetching(std::nullopt, seconds(3600), true);
    check(!after_max_age, "an object without keepUpdatedInterval, whose origin gave it a max-age of an hour, is not fetched again");

    /* an object pulled from an origin */
    const auto pulled = pull(g_origin + "/cached", std::nullopt);
    check(pulled.stored && !pulled.next, "an object without keepUpdatedInterval, pulled from an origin that sends a max-age of an hour, is not fetched again");
    const auto pulled_plain = pull(g_origin + "/plain", std::nullopt);
    check(pulled_plain.stored && !pulled_plain.next, "an object without keepUpdatedInterval, pulled from an origin that sends no cache control, is not fetched again");
}

/* Case 8407a1c8d815 (ProjectTrackers #279) and case 764a7210f09c (ProjectTrackers #350):
 *
 * TS 26.517 V19.3.0 Table 6.1.2-1: "In case of conflicting information, the MBSTF should give precedence in determining the update interval to the HTTP cache control metadata included in the HTTP response from the object origin."
 *
 * TS 26.502 V19.6.0 Table 4.5.10-1: "In case of conflicting information, cache control metadata provided by the object origin should take precedence over this parameter."
 */
static void case_8407a1c8d815_764a7210f09c_cache_control_of_the_origin_takes_precedence_over_keepUpdatedInterval()
{
    /* the decision itself */
    const auto last_check = std::chrono::system_clock::time_point(seconds(1700000000));
    auto longer_cache = ObjectManifestHandler::nextUpdateCheck(60, last_check, last_check + seconds(3600));
    check(longer_cache && longer_cache.value() == last_check + seconds(3600),
          "an object whose origin gave a cache lifetime of an hour is checked again after it, not after a keepUpdatedInterval of a minute");
    auto shorter_cache = ObjectManifestHandler::nextUpdateCheck(3600, last_check, last_check + seconds(60));
    check(shorter_cache && shorter_cache.value() == last_check + seconds(60),
          "an object whose origin gave a cache lifetime of a minute is checked again after it, not after a keepUpdatedInterval of an hour");
    auto no_cache_control = ObjectManifestHandler::nextUpdateCheck(3600, last_check, std::nullopt);
    check(no_cache_control && no_cache_control.value() == last_check + seconds(3600),
          "an object whose origin gave no cache control is checked again after its keepUpdatedInterval");

    /* what finishRequest() leaves scheduled */
    check(isAbout(nextFetchAfterFetching(60, seconds(3600), true), 3600),
          "a fetched object with a keepUpdatedInterval of a minute and a max-age of an hour from its origin is fetched again after the hour");
    check(isAbout(nextFetchAfterFetching(3600, seconds(60), true), 60),
          "a fetched object with a keepUpdatedInterval of an hour and a max-age of a minute from its origin is fetched again after the minute");
    check(isAbout(nextFetchAfterFetching(3600, seconds(ObjectStore::Metadata::cacheExpiry()), false), 3600),
          "a fetched object with a keepUpdatedInterval of an hour and no max-age from its origin is fetched again after the hour, not after the cache lifetime assumed for it");

    /* an object pulled from an origin */
    const auto pulled_cached = pull(g_origin + "/cached", 60);
    check(pulled_cached.stored && isAbout(pulled_cached.next, 3600),
          "an object pulled from an origin that sends a max-age of an hour, with a keepUpdatedInterval of a minute, is fetched again after the hour");
    const auto pulled_plain = pull(g_origin + "/plain", 3600);
    check(pulled_plain.stored && isAbout(pulled_plain.next, 3600),
          "an object pulled from an origin that sends no cache control, with a keepUpdatedInterval of an hour, is fetched again after the hour");
}

/* Case 8407a1c8d815 (ProjectTrackers #279) and case 13413e8c51a9 (ProjectTrackers #350):
 *
 * TS 26.517 V19.3.0 Table 6.1.2-1: "If omitted, the MBSTF shall not attempt to check for updates to the object. Ignored by the MBSTF in Object Collection operating mode."
 *
 * TS 26.502 V19.6.0 Table 4.5.10-1: "NOTE: Not applicable to OBJECT_COLLECTION operating mode."
 */
static void case_8407a1c8d815_13413e8c51a9_keepUpdatedInterval_is_ignored_in_object_collection_mode()
{
    /* the object manifest handler of an Object Collection Distribution Session: the objects are distributed only once */
    check(!nextFetchAfterFetching(60, seconds(ObjectStore::Metadata::cacheExpiry()), false, true),
          "in Object Collection operating mode, a fetched object with a keepUpdatedInterval of a minute and no max-age from its origin is not fetched again");
    check(!nextFetchAfterFetching(60, seconds(3600), true, true),
          "in Object Collection operating mode, a fetched object with a keepUpdatedInterval of a minute and a max-age of an hour from its origin is not fetched again");

    const auto pulled = pull(g_origin + "/plain", 60, true);
    check(pulled.stored && !pulled.next,
          "in Object Collection operating mode, an object pulled from an origin, with a keepUpdatedInterval of a minute, is not fetched again");

    /* the same object manifest in Object Carousel operating mode, where keepUpdatedInterval applies */
    check(isAbout(nextFetchAfterFetching(60, seconds(ObjectStore::Metadata::cacheExpiry()), false), 60),
          "in Object Carousel operating mode, a fetched object with a keepUpdatedInterval of a minute and no max-age from its origin is fetched again after the minute");
}

/* Case 8407a1c8d815 (ProjectTrackers #279) and case 764a7210f09c (ProjectTrackers #350):
 *
 * TS 26.517 V19.3.0 clause 6.2.3.4: "The list of objects described in the manifest may be updated over time by providing a replacement object manifest."
 *
 * TS 26.517 V19.3.0 clause 6.1.2: "For each object to be delivered in the MBS Distribution session, the attributes under the objects property in table 6.1.2-1 shall be maintained by the MBSTF."
 *
 * TS 26.517 V19.3.0 Table 6.1.2-1: "The time interval, expressed in seconds, according to which the MBSTF is expected to check for updates made to the object at its origin"
 *
 * TS 26.502 V19.6.0 Table 4.5.10-1: "The maximum period of time that the MBSTF waits after acquiring the object and before checking for changes to the object at its origin Location"
 */
static void case_8407a1c8d815_764a7210f09c_a_replacement_manifest_that_adds_keepUpdatedInterval_starts_the_checks_of_a_fetched_object()
{
    /* an object fetched ten seconds ago, whose manifest entry had no keepUpdatedInterval: it is not checked, until the replacement gives it one */
    auto added = nextFetchAfterReplacingManifest(std::nullopt, 60, seconds(10), seconds(ObjectStore::Metadata::cacheExpiry()), false);
    check(!added.before, "a fetched object without keepUpdatedInterval is not checked before the object manifest is replaced");
    check(isAbout(added.after, 60),
          "a fetched object is checked a keepUpdatedInterval after its fetch, when a replacement object manifest gives it one");

    /* the keepUpdatedInterval had run out before the replacement: the check is due at once and not a whole interval after the replacement */
    auto overdue = nextFetchAfterReplacingManifest(std::nullopt, 60, seconds(300), seconds(ObjectStore::Metadata::cacheExpiry()), false);
    check(isAbout(overdue.after, 300),
          "a fetched object whose keepUpdatedInterval, given by a replacement object manifest, has already run out is checked at once");

    /* the origin cache control still takes precedence over the keepUpdatedInterval that the replacement gives */
    auto cached = nextFetchAfterReplacingManifest(std::nullopt, 60, seconds(10), seconds(3600), true);
    check(isAbout(cached.after, 3600),
          "a fetched object whose origin gave a max-age of an hour is checked after the hour, when a replacement object manifest gives it a keepUpdatedInterval of a minute");

    /* a replacement without a keepUpdatedInterval changes nothing, and neither does one in Object Collection operating mode */
    auto not_added = nextFetchAfterReplacingManifest(std::nullopt, std::nullopt, seconds(10), seconds(ObjectStore::Metadata::cacheExpiry()), false);
    check(!not_added.after, "a fetched object is not checked, when a replacement object manifest gives it no keepUpdatedInterval");
    auto collection = nextFetchAfterReplacingManifest(std::nullopt, 60, seconds(10), seconds(ObjectStore::Metadata::cacheExpiry()), false, true);
    check(!collection.after, "in Object Collection operating mode, a fetched object is not checked, when a replacement object manifest gives it a keepUpdatedInterval");
}

/* Case 8407a1c8d815 (ProjectTrackers #279) and case 764a7210f09c (ProjectTrackers #350):
 *
 * TS 26.517 V19.3.0 Table 6.1.2-1: "If omitted, the MBSTF shall not attempt to check for updates to the object."
 *
 * TS 26.502 V19.6.0 Table 4.5.10-1: "If omitted, the MBSTF shall not attempt to check for updates to the object."
 *
 * A replacement object manifest that takes the keepUpdatedInterval away from an object leaves the check that was pending for it with
 * the earlier object manifest scheduled, and the MBSTF would then fetch the object once more to check it for updates. An object that
 * the MBSTF has not fetched yet is still fetched once, the keepUpdatedInterval is about checking it for updates after that.
 */
static void case_8407a1c8d815_764a7210f09c_a_replacement_manifest_that_removes_keepUpdatedInterval_ends_the_checks_of_a_fetched_object()
{
    /* an object fetched ten seconds ago under a keepUpdatedInterval of a minute, counted from when the handler was made, so seventy seconds after the fetch:
     * its check is pending until the replacement takes the keepUpdatedInterval away */
    auto removed = nextFetchAfterReplacingManifest(60, std::nullopt, seconds(10), seconds(ObjectStore::Metadata::cacheExpiry()), false);
    check(isAbout(removed.before, 70),
          "a fetched object with a keepUpdatedInterval of a minute is checked after the minute, before the object manifest is replaced");
    check(!removed.after, "a fetched object is not checked, when a replacement object manifest takes its keepUpdatedInterval away");

    /* the same where the origin gave the object a max-age of an hour: the check is pending at the end of that hour */
    auto removed_cached = nextFetchAfterReplacingManifest(60, std::nullopt, seconds(10), seconds(3600), true);
    check(isAbout(removed_cached.before, 3600),
          "a fetched object whose origin gave a max-age of an hour is checked after the hour, before the object manifest is replaced");
    check(!removed_cached.after,
          "a fetched object whose origin gave a max-age of an hour is not checked, when a replacement object manifest takes its keepUpdatedInterval away");

    /* the replacement keeps the keepUpdatedInterval, or changes it: the check goes on */
    auto kept = nextFetchAfterReplacingManifest(60, 60, seconds(10), seconds(ObjectStore::Metadata::cacheExpiry()), false);
    check(isAbout(kept.after, 70), "a fetched object is still checked after its keepUpdatedInterval, when a replacement object manifest keeps it");

    /* an object that is not fetched yet is still fetched once */
    {
        StoreOnlyController controller;
        ObjectManifestHandler handler(manifestOf(60), &controller, true);
        check(!handler.nextIngestItems().second.empty(), "an object that is not fetched yet is due to be fetched");
        handler.update(manifestOf(std::nullopt));
        check(!handler.nextIngestItems().second.empty(),
              "an object that is not fetched yet is still due to be fetched once, when a replacement object manifest takes its keepUpdatedInterval away");
    }
}

/* Case 8407a1c8d815 (ProjectTrackers #279) and case 764a7210f09c (ProjectTrackers #350):
 *
 * TS 26.517 V19.3.0 Table 6.1.2-1: "The time interval, expressed in seconds, according to which the MBSTF is expected to check for updates made to the object at its origin"
 *
 * TS 26.502 V19.6.0 Table 4.5.10-1: "The maximum period of time that the MBSTF waits after acquiring the object and before checking for changes to the object at its origin Location"
 *
 * An origin that sends no max-age gives no cache control metadata, so the MBSTF has nothing to give precedence to: the cache lifetime
 * of ObjectStore::Metadata::cacheExpiry() seconds that it stores for such an object is its own, and must not hold back a check that
 * the keepUpdatedInterval calls for sooner.
 */
static void case_8407a1c8d815_764a7210f09c_a_keepUpdatedInterval_below_the_cache_lifetime_assumed_for_an_object_is_kept()
{
    const std::string path = "/short";
    const std::string locator = g_origin + path;
    const int interval = 2;
    check(interval < ObjectStore::Metadata::cacheExpiry(), "the keepUpdatedInterval under test is shorter than the cache lifetime assumed for an object");

    StoreOnlyController controller;
    const auto start = std::chrono::system_clock::now();
    ObjectManifestHandler handler(manifestOf(interval, locator), &controller, true);
    PullObjectIngester ingester(controller.objectStore(), controller, std::list<PullObjectIngester::IngestItem>{
                                PullObjectIngester::IngestItem("object", locator, locator)});
    for (int i = 0; i < 100 && !controller.objectStore()->tryGetMetadata("object"); i++) std::this_thread::sleep_for(std::chrono::milliseconds(100));
    check(controller.objectStore()->tryGetMetadata("object").has_value() && requestsFor(path) == 1,
          "an object is pulled from an origin that sends no cache control, with a keepUpdatedInterval of two seconds");

    handler.finishRequest(locator);
    auto next = handler.nextIngestItems();
    const double due = std::chrono::duration<double>(next.first - start).count();
    check(!next.second.empty() && due > 1.0 && due < 3.5,
          "the object is due to be fetched again after its keepUpdatedInterval of two seconds");
    if (next.second.empty()) return;

    /* when it is due, the ingest item the handler gave is fetched */
    std::this_thread::sleep_until(next.first);
    ingester.fetch(next.second.front());
    for (int i = 0; i < 50 && requestsFor(path) < 2; i++) std::this_thread::sleep_for(std::chrono::milliseconds(100));
    check(requestsFor(path) == 2,
          "the origin is asked again after the keepUpdatedInterval of two seconds, not answered from the cache lifetime assumed for the object");
}

/* Case a09b6ca5f77e (ProjectTrackers #280, note): the two ways in which pull-based object ingest happens. An object whose entry in the object manifest
 * has no keepUpdatedInterval is pulled once, when it is first due, and the origin is not asked for it again; one that has a keepUpdatedInterval is
 * revalidated at that interval, for example once per rotation of an object carousel, and the origin is asked for it again then.
 *
 * TS 26.502 V19.6.0 clause 6.1: "NOTE: Pull-based object ingest may occur once at the start of each active period of the associated MBS User Data Ingest Session, or the pulled objects may be revalidated (and possibly re-ingested) periodically, for example once per rotation of an object carousel."
 */
static void case_a09b6ca5f77e_pulled_objects_are_ingested_once_or_revalidated_periodically()
{
    /* once */
    const std::string once_path = "/ingested-once";
    const auto once = pull(g_origin + once_path, std::nullopt);
    check(once.stored && requestsFor(once_path) == 1, "a09b6ca5f77e: an object that has no keepUpdatedInterval is pulled from the origin once");
    check(!once.next, "a09b6ca5f77e: and the origin is not asked for it again");

    /* periodically */
    const std::string rotation_path = "/rotation";
    const std::string locator = g_origin + rotation_path;
    const int rotation = 2;
    StoreOnlyController controller;
    const auto start = std::chrono::system_clock::now();
    ObjectManifestHandler handler(manifestOf(rotation, locator), &controller, true);
    PullObjectIngester ingester(controller.objectStore(), controller, std::list<PullObjectIngester::IngestItem>{
                                PullObjectIngester::IngestItem("object", locator, locator)});
    for (int i = 0; i < 100 && !controller.objectStore()->tryGetMetadata("object"); i++) std::this_thread::sleep_for(std::chrono::milliseconds(100));
    check(controller.objectStore()->tryGetMetadata("object").has_value() && requestsFor(rotation_path) == 1,
          "a09b6ca5f77e: an object that has a keepUpdatedInterval is pulled when it is first due");
    handler.finishRequest(locator);
    auto next = handler.nextIngestItems();
    const double due = std::chrono::duration<double>(next.first - start).count();
    check(!next.second.empty() && due > 1.0 && due < 3.5, "a09b6ca5f77e: it is due to be revalidated after its keepUpdatedInterval, as a carousel object is once per rotation");
    if (next.second.empty()) return;
    std::this_thread::sleep_until(next.first);
    ingester.fetch(next.second.front());
    for (int i = 0; i < 50 && requestsFor(rotation_path) < 2; i++) std::this_thread::sleep_for(std::chrono::milliseconds(100));
    check(requestsFor(rotation_path) == 2, "a09b6ca5f77e: the origin is asked for the object again when the interval has passed");
    check(requestsFor(once_path) == 1, "a09b6ca5f77e: while the object without an interval was never asked for again");
}

int main(int argc, char *argv[])
{
    ogs_core_initialize(); // the log that Curl writes to, under the domain that App::App() makes
    initialise_logging();
    unsigned short origin_port = 0;
    struct MHD_Daemon *origin = startOrigin(32000 + static_cast<unsigned short>(::getpid() % 2000), origin_port);
    check(origin != nullptr, "an HTTP server for the origin starts on the loopback address");
    g_origin = "http://127.0.0.1:" + std::to_string(origin_port);

    case_8407a1c8d815_764a7210f09c_an_object_without_keepUpdatedInterval_is_not_checked_again();
    case_8407a1c8d815_764a7210f09c_cache_control_of_the_origin_takes_precedence_over_keepUpdatedInterval();
    case_8407a1c8d815_13413e8c51a9_keepUpdatedInterval_is_ignored_in_object_collection_mode();
    case_8407a1c8d815_764a7210f09c_a_replacement_manifest_that_adds_keepUpdatedInterval_starts_the_checks_of_a_fetched_object();
    case_8407a1c8d815_764a7210f09c_a_replacement_manifest_that_removes_keepUpdatedInterval_ends_the_checks_of_a_fetched_object();
    case_8407a1c8d815_764a7210f09c_a_keepUpdatedInterval_below_the_cache_lifetime_assumed_for_an_object_is_kept();
    case_a09b6ca5f77e_pulled_objects_are_ingested_once_or_revalidated_periodically();

    if (origin) MHD_stop_daemon(origin);

    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
