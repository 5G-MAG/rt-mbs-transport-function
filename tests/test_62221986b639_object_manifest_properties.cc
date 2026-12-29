/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: the properties of an object manifest as the MBSTF keeps them, unit test
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Rows of the cards of the 5G-MAG project boards for the object manifest of TS 26.517 clause 6.1.2 and clause D.1: 62221986b639, 841c17599013, a1b1f9604d8f,
 * 3e32fa92e84f, 4db1ba70646a, 0caefc742712, f2b3763ec72d, 9d521f943dcc, d1feea1c79f9, f1be0e613505 and 1b68f1fd5219. An object manifest is given to the
 * ObjectManifestHandler (the handler that the MBSTF makes for it, here also through the ManifestHandlerFactory that the MBSTF uses) and what the MBSTF keeps and
 * schedules is read through the entry points of the handler: getObjects(), getRepetitionIntervalForUrl(), nextIngestItems() and update().
 *
 * TS 26.517 V19.3.0 clause 6.1.2: "For each object to be delivered in the MBS Distribution session, the attributes under the objects property in table 6.1.2-1 shall be maintained by the MBSTF."
 *
 * TS 26.517 V19.3.0 Table 6.1.2-1: "objects | Mandatory | The list of objects to be carouselled from the MBSTF to the MBSTF Client."
 *
 * TS 26.517 V19.3.0 Table 6.1.2-1: "locator | Mandatory | The URL from which the object is to be ingested by the MBSTF."
 *
 * TS 26.517 V19.3.0 Table 6.1.2-1: "updateInterval | Optional | The time interval, expressed in seconds, according to which the MBSTF attempts to re-acquire the object manifest when pull-based object acquisition is provisioned. Ignored by the MBSTF for push-based object acquisition."
 *
 * TS 26.517 V19.3.0 Table 6.1.2-1: "repetitionInterval | Optional | The time interval, expressed in milliseconds, according to which the object is to be periodically sent to the MBSTF Client. If omitted, the MBSTF determines the repetition interval for the object. Ignored by the MBSTF in Object Collection operating mode."
 *
 * TS 26.502 V19.6.0 clause 4.5.10: "- When a pull-based object acquisition method is provisioned, the MBSTF shall poll for updates to the object manifest at this interval."
 *
 * TS 26.517 V19.3.0 clause D.1: “- The version parameter (see clause E.3.2) shall contain the value "Rel17" to indicate conformance with this version of the present document.”
 */

#include <vector>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <format>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>

#include "ogs-core.h"
#include "ogs-sbi.h"

#include "common.hh"
#include "ManifestHandlerFactory.hh"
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

/* An ObjectController that only owns an ObjectStore: the handler asks its controller for the store and for nothing else. */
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

static const std::string MANIFEST_TYPE = "application/3gpp-mbs-object-manifest+json";

static std::shared_ptr<ObjectStore::Object> manifest(const std::string &json, const std::string &media_type = MANIFEST_TYPE,
                                                    std::chrono::system_clock::time_point received = std::chrono::system_clock::now())
{
    ObjectStore::ObjectData data(json.begin(), json.end());
    const std::string url("http://origin.example/manifest.json");
    ObjectStore::Metadata metadata("manifest", media_type, url, url, url, received);
    metadata.receivedTime(received);
    return std::make_shared<ObjectStore::Object>(std::move(data), std::move(metadata));
}

template <typename F>
static bool refused(F &&make)
{
    try {
        make();
    } catch (const std::invalid_argument &) {
        return true;
    } catch (...) {
        return true;
    }
    return false;
}

static bool accepted(const std::string &json, bool pull = true, const std::string &media_type = MANIFEST_TYPE)
{
    StoreOnlyController controller;
    return !refused([&] { ObjectManifestHandler handler(manifest(json, media_type), &controller, pull); });
}

static void case_841c17599013_the_objects_property_is_mandatory()
{
    check(!accepted(R"({"updateInterval": 5})"), "841c17599013: an object manifest without the objects property is refused");
    check(!accepted("{}"), "841c17599013: an empty object manifest is refused");
    check(accepted(R"({"objects": []})"), "841c17599013: an object manifest with the objects property (a list of no objects) is taken");
    check(accepted(R"({"objects": [{"locator": "http://origin.example/a.bin"}]})"), "841c17599013: an object manifest with a list of objects is taken");
    check(!accepted(R"({"objects": "http://origin.example/a.bin"})"), "841c17599013: objects that is not a list is refused");
}

static void case_a1b1f9604d8f_3e32fa92e84f_the_locator_is_mandatory_and_is_the_url_the_object_is_ingested_from()
{
    check(!accepted(R"({"objects": [{"repetitionInterval": 1000}]})"), "a1b1f9604d8f: an object without a locator is refused");
    check(!accepted(R"({"objects": [{"locator": "http://origin.example/a.bin"}, {"keepUpdatedInterval": 60}]})"), "a1b1f9604d8f: a manifest with one object that has no locator is refused");
    StoreOnlyController controller;
    ObjectManifestHandler handler(manifest(R"({"objects": [{"locator": "http://origin.example/a.bin"}]})"), &controller, true);
    const auto next = handler.nextIngestItems();
    bool found = false;
    for (const auto &item : next.second) found = found || item.url() == "http://origin.example/a.bin";
    check(found, "3e32fa92e84f: the object is ingested from its locator (the ingest list has the URL http://origin.example/a.bin)");
}

static void case_4db1ba70646a_0caefc742712_the_repetition_interval_is_in_milliseconds_and_left_to_the_MBSTF_when_omitted()
{
    StoreOnlyController controller;
    ObjectManifestHandler handler(manifest(R"({"objects": [{"locator": "http://origin.example/a.bin", "repetitionInterval": 2500},
                                                         {"locator": "http://origin.example/b.bin"}]})"), &controller, true);
    check(std::fabs(handler.getRepetitionIntervalForUrl("http://origin.example/a.bin") - 2.5) < 1e-9, "4db1ba70646a: a repetitionInterval of 2500 milliseconds is kept as 2.5 seconds");
    check(std::isnan(handler.getRepetitionIntervalForUrl("http://origin.example/b.bin")), "0caefc742712 4db1ba70646a: an omitted repetitionInterval is left open (not a number), for the MBSTF to determine");
}

static void case_f2b3763ec72d_9d521f943dcc_d1feea1c79f9_the_manifest_is_polled_at_the_update_interval_when_pulled_and_never_when_pushed()
{
    const auto received = std::chrono::system_clock::now() - seconds(5);
    const std::string json = R"({"updateInterval": 30, "objects": [{"locator": "http://origin.example/a.bin", "latestFetchTime": "2000-01-01T00:00:00Z"}]})";
    {
        StoreOnlyController controller;
        ObjectManifestHandler handler(manifest(json, MANIFEST_TYPE, received), &controller, true);
        const auto next = handler.nextIngestItems();
        check(!next.second.empty() && std::fabs(std::chrono::duration<double>(next.first - (received + seconds(30))).count()) < 1.0,
              "f2b3763ec72d 9d521f943dcc: with pull-based acquisition the manifest is fetched again updateInterval seconds (30) after it was received");
        bool is_manifest = false;
        for (const auto &item : next.second) is_manifest = is_manifest || item.url() == "http://origin.example/manifest.json";
        check(is_manifest, "9d521f943dcc: and what is fetched again is the object manifest itself");
    }
    {
        StoreOnlyController controller;
        ObjectManifestHandler handler(manifest(json, MANIFEST_TYPE, received), &controller, false);
        check(handler.nextIngestItems().second.empty(), "f2b3763ec72d: with push-based acquisition the updateInterval is ignored (nothing is fetched again)");
    }
    {
        StoreOnlyController controller;
        ObjectManifestHandler handler(manifest(R"({"objects": [{"locator": "http://origin.example/a.bin", "latestFetchTime": "2000-01-01T00:00:00Z"}]})", MANIFEST_TYPE, received), &controller, true);
        check(handler.nextIngestItems().second.empty(), "d1feea1c79f9: a manifest without an updateInterval is not polled");
        handler.update(manifest(json, MANIFEST_TYPE, received));
        const auto next = handler.nextIngestItems();
        check(!next.second.empty(), "d1feea1c79f9: a replacement manifest with an updateInterval gives the manifest its own update period");
    }
}

static void case_62221986b639_the_attributes_of_each_object_are_maintained()
{
    StoreOnlyController controller;
    const auto later = std::chrono::system_clock::now() + seconds(3600);
    const std::string eft = std::format("{:%FT%TZ}", std::chrono::floor<seconds>(later));
    const std::string json = std::string(R"({"objects": [{"locator": "http://origin.example/late.bin", "earliestFetchTime": ")") + eft +
                             R"(", "repetitionInterval": 1500, "keepUpdatedInterval": 600},
                                {"locator": "http://origin.example/over.bin", "latestFetchTime": "2000-01-01T00:00:00Z"}]})";
    ObjectManifestHandler handler(manifest(json), &controller, true);
    std::vector<std::shared_ptr<reftools::mbstf::Object>> objects;
    for (const auto &entry : handler.getObjects()) objects.push_back(entry.value());
    check(objects.size() == 2 && objects[0]->getLocator() == "http://origin.example/late.bin", "62221986b639: the objects are kept in the order of the manifest, each with its locator");
    check(objects[0]->getRepetitionInterval() && objects[0]->getRepetitionInterval().value() == 1500, "62221986b639: the repetitionInterval of an object is kept");
    check(objects[0]->getKeepUpdatedInterval() && objects[0]->getKeepUpdatedInterval().value() == 600, "62221986b639: the keepUpdatedInterval of an object is kept");
    check(objects[0]->getEarliestFetchTime() && objects[0]->getEarliestFetchTime().value() == eft, "62221986b639: the earliestFetchTime of an object is kept");
    const auto next = handler.nextIngestItems();
    check(!next.second.empty() && next.first >= later - seconds(2), "62221986b639: the object is scheduled no sooner than its earliestFetchTime");
    bool over_scheduled = false;
    for (const auto &item : next.second) over_scheduled = over_scheduled || item.url() == "http://origin.example/over.bin";
    check(!over_scheduled, "62221986b639: an object whose latestFetchTime has passed is not scheduled");
}

static void case_f1be0e613505_the_list_of_objects_is_updated_by_a_replacement_manifest()
{
    StoreOnlyController controller;
    ObjectManifestHandler handler(manifest(R"({"objects": [{"locator": "http://origin.example/a.bin"}, {"locator": "http://origin.example/b.bin"}]})"), &controller, true);
    handler.update(manifest(R"({"objects": [{"locator": "http://origin.example/b.bin"}, {"locator": "http://origin.example/c.bin"}]})"));
    std::string seen;
    for (const auto &obj : handler.getObjects()) seen += obj.value()->getLocator() + " ";
    check(seen.find("a.bin") == std::string::npos && seen.find("b.bin") != std::string::npos && seen.find("c.bin") != std::string::npos,
          "f1be0e613505: after the replacement the list has the object that stays and the one that was added, and not the one that was removed (got " + seen + ")");
    check(refused([&] { handler.update(manifest(R"({"nothing": 1})")); }), "f1be0e613505: a replacement that is not an object manifest is refused");
}

static void case_1b68f1fd5219_the_media_type_of_the_object_manifest_has_the_version_Rel17()
{
    const std::string one = R"({"objects": []})";
    check(accepted(one, true, MANIFEST_TYPE + ";version=Rel17"), "1b68f1fd5219: the media type with the version parameter Rel17 is taken");
    check(accepted(one, true, MANIFEST_TYPE + ";version=\"Rel17\""), "1b68f1fd5219: the media type with the version parameter \"Rel17\" in quotes is taken");
    check(!accepted(one, true, MANIFEST_TYPE + ";version=Rel18"), "1b68f1fd5219: a version parameter other than Rel17 is refused");
    check(!accepted(one, true, "application/json"), "1b68f1fd5219: another media type is refused");
    StoreOnlyController controller;
    for (const std::string &type : {MANIFEST_TYPE, MANIFEST_TYPE + ";version=Rel17", MANIFEST_TYPE + ";version=\"Rel17\""}) {
        std::unique_ptr<ManifestHandler> handler(ManifestHandlerFactory::makeManifestHandler(manifest(one, type), &controller, true, SUITABLE_FOR_CAROUSEL));
        check(!!handler, "1b68f1fd5219: a handler is registered for " + type);
    }
}

int main()
{
    ogs_core_initialize();
    initialise_logging();
    ogs_log_install_domain(&__ogs_sbi_domain, "sbi", ogs_core()->log.level);
    case_841c17599013_the_objects_property_is_mandatory();
    case_a1b1f9604d8f_3e32fa92e84f_the_locator_is_mandatory_and_is_the_url_the_object_is_ingested_from();
    case_4db1ba70646a_0caefc742712_the_repetition_interval_is_in_milliseconds_and_left_to_the_MBSTF_when_omitted();
    case_f2b3763ec72d_9d521f943dcc_d1feea1c79f9_the_manifest_is_polled_at_the_update_interval_when_pulled_and_never_when_pushed();
    case_62221986b639_the_attributes_of_each_object_are_maintained();
    case_f1be0e613505_the_list_of_objects_is_updated_by_a_replacement_manifest();
    case_1b68f1fd5219_the_media_type_of_the_object_manifest_has_the_version_Rel17();
    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
