/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: when an object of an object manifest is checked for updates, unit test
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Covers what ObjectManifestHandler::finishRequest() leaves scheduled for an object of the object manifest once the
 * object has been fetched: whether the MBSTF fetches it again to check for updates at its origin, as nextIngestItems()
 * reports it. The same rule is on the cards of the 5G-MAG project boards as case 8407a1c8d815 (ProjectTrackers #279,
 * keepUpdatedInterval of the object manifest) and case 764a7210f09c (ProjectTrackers #350, Update period of the
 * baseline parameters of the object manifest).
 */

#include <chrono>
#include <cstdio>
#include <memory>
#include <optional>
#include <string>
#include <utility>

#include "common.hh"
#include "ObjectController.hh"
#include "ObjectManifestHandler.hh"
#include "ObjectStore.hh"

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

static const char *const LOCATOR = "http://origin.example/media/a.bin";

/* An object manifest of the one object at LOCATOR, with the keepUpdatedInterval given or without one. */
static std::shared_ptr<ObjectStore::Object> manifestOf(const std::optional<int> &keep_updated_interval)
{
    std::string json = std::string("{\"objects\":[{\"locator\":\"") + LOCATOR + "\"";
    if (keep_updated_interval) json += ",\"keepUpdatedInterval\":" + std::to_string(keep_updated_interval.value());
    json += "}]}";
    ObjectStore::ObjectData data(json.begin(), json.end());
    const std::string url("http://origin.example/manifest.json");
    ObjectStore::Metadata metadata("manifest", "application/3gpp-mbs-object-manifest+json", url, url, url,
                                   std::chrono::system_clock::now());
    return std::make_shared<ObjectStore::Object>(std::move(data), std::move(metadata));
}

/* The object at LOCATOR is fetched, with the HTTP cache lifetime given (as PullObjectIngester stores it when the origin
 * sends no max-age, that is ObjectStore::Metadata::cacheExpiry() seconds), and the handler is told the request is finished.
 * Returns when the handler would fetch the object next, if it would fetch it again at all. */
static std::optional<std::chrono::system_clock::time_point>
nextFetchAfterFetching(const std::optional<int> &keep_updated_interval, seconds cache_lifetime)
{
    StoreOnlyController controller;
    ObjectManifestHandler handler(manifestOf(keep_updated_interval), &controller, true);

    const auto fetched = std::chrono::system_clock::now();
    ObjectStore::ObjectData data(100, 'x');
    ObjectStore::Metadata metadata("object", "application/octet-stream", LOCATOR, LOCATOR, LOCATOR, fetched,
                                   std::nullopt, std::nullopt, fetched + cache_lifetime);
    controller.objectStore()->addObject("object", std::move(data), std::move(metadata), true);

    handler.finishRequest(LOCATOR);

    auto next = handler.nextIngestItems();
    if (next.second.empty()) return std::nullopt;
    return next.first;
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
          "an object with a cache lifetime of an hour, without keepUpdatedInterval, has no next check");
    auto with_interval = ObjectManifestHandler::nextUpdateCheck(7200, last_check, std::nullopt);
    check(with_interval && with_interval.value() == last_check + seconds(7200),
          "an object that is not stored is checked again after its keepUpdatedInterval");
    auto with_interval_and_lifetime = ObjectManifestHandler::nextUpdateCheck(7200, last_check, last_check + seconds(3600));
    check(with_interval_and_lifetime && with_interval_and_lifetime.value() <= last_check + seconds(7200),
          "an object with a keepUpdatedInterval is checked again by the end of it");

    /* what finishRequest() leaves scheduled */
    auto after_default_lifetime = nextFetchAfterFetching(std::nullopt, seconds(ObjectStore::Metadata::cacheExpiry()));
    check(!after_default_lifetime, "an object without keepUpdatedInterval, whose origin gave it no cache lifetime, is not fetched again");

    auto after_max_age = nextFetchAfterFetching(std::nullopt, seconds(3600));
    check(!after_max_age, "an object without keepUpdatedInterval, whose origin gave it a cache lifetime of an hour, is not fetched again");
}

int main(int argc, char *argv[])
{
    case_8407a1c8d815_764a7210f09c_an_object_without_keepUpdatedInterval_is_not_checked_again();

    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
