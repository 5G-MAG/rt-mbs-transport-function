/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: availability times of the objects of a DASH segment stream, unit test
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Cases 45b011288537 (the availability start time), 20cb20d979e8 (the availability end time) and 37ae5c4c16e8 (delivery by the availability
 * start time), ProjectTrackers #279, for the segment streaming operating mode of the Object Distribution Method, when the Application
 * Service Entry Point document is a DASH MPD.
 *
 * TS 26.517 V19.3.0 clause 6.2.3.5: “This value is determined for each object based on an availability start time at the point of ingest (i.e. reception of first byte of the object) combined with a configured distribution offset.”
 *
 * TS 26.517 V19.3.0 clause 6.2.3.5: “This value is determined for each object based on an availability start time at the point of ingest (i.e. reception of first byte of the object) combined with a configured clean-up time.”
 *
 * TS 26.517 V19.3.0 clause 6.2.3.5: “The MBSTF shall transmit each object in the object list such that the last packet of the delivered FLUTE transmission object (including any FEC recovery packets, when configured) is available at the MBSTF Client no later than its availability start time. When the Application Service Entry Point document is a DASH MPD, the availability start time is signalled in this document.”
 *
 * Rows 1475c4f3fdb8 (card 280) and bbe3d143e609 (card 279) are about the MPD being the object list of the segment stream:
 *
 * TS 26.517 V19.3.0 clause 6.2.3.5: "The object list may also be defined by a presentation manifest (e.g. DASH MPD), for example in the case of an Application Service, for which the manifest is provided as part of the User Service Description."
 *
 * TS 26.502 V19.6.0 clause 6.1: "- Real-time object streaming, for example for regular-latency or low-latency streaming delivery. In the latter case, the objects distributed may be CMAF segments as defined by the 5G Media Streaming DASH Interoperability Point specified in clause 7.3.11 of TS 26.247 [10]."
 *
 * The clause gives no exception for a DASH MPD in the two values of the object list: the availability start time that the MPD signals is the
 * time from which the object can be taken at the point of ingest, and the configured distribution offset (mbstf.manifestHandler.distributionOffset)
 * is combined with it. A DASH segment is fetched at its availability start time in the MPD, so it cannot be at the MBS Client by that time:
 * only with the offset can the delivery by the availability start time of the object list be met. The clean-up time (mbstf.manifestHandler.cleanUpTime)
 * gives the end of availability of a media segment from its first byte. Where the offset or the clean-up time is not configured the times that
 * the MPD gives are kept, which is what the handler did before.
 *
 * What is covered: the DASH handler passes the two settings on the ingest items of the MPD (the offset to each, the clean-up time to the media
 * segments that are sent once and not to the MPD and the initialisation segments that are sent again and again), the times that an item then
 * gets at its ingest (availabilityTimesAtIngest()), whether such a segment can then reach the client by its availability start time
 * (ObjectListPackager::canBeDeliveredByAvailabilityStart()), and that the streaming controller gives the settings to the DASH handler.
 *
 * With --old-behaviour the stand-in of the code before the cases is used: the handler is not given the settings and the item's own
 * times alone are the times of the object, to show that the checks fail then.
 */

#include <chrono>
#include <cstdio>
#include <format>
#include <list>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "ogs-core.h"
#include "ogs-sbi.h"

#include "common.hh"
#include "DASHManifestHandler.hh"
#include "DistributionSession.hh"
#include "ManifestHandlerFactory.hh"
#include "ObjectController.hh"
#include "ObjectListPackager.hh"
#include "ObjectStore.hh"
#include "ObjectStreamingController.hh"
#include "PullObjectIngester.hh"

using namespace com::fiveg_mag::ref_tools::mbstf;
using namespace std::literals;
using fiveg_mag_reftools::CJson;
using time_type = PullObjectIngester::time_type;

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

static const std::string ORIGIN = "http://origin.example/live/";
static const std::string MPD_URL = ORIGIN + "live.mpd";

/* A live MPD of two-second segments that has been available for forty seconds. */
static std::string live_mpd()
{
    const auto started = std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now() - 40s);
    return std::format(R"(<?xml version="1.0" encoding="UTF-8"?>
<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" type="dynamic" availabilityStartTime="{:%FT%T}Z" publishTime="{:%FT%T}Z"
     timeShiftBufferDepth="PT30S" maxSegmentDuration="PT2S" minBufferTime="PT2S" profiles="urn:mpeg:dash:profile:isoff-live:2011">
  <BaseURL>{}</BaseURL>
  <Period id="1" start="PT0S">
    <AdaptationSet contentType="video" mimeType="video/mp4" segmentAlignment="true">
      <SegmentTemplate timescale="1000" duration="2000" startNumber="1" initialization="init.mp4" media="seg$Number$.m4s"/>
      <Representation id="v1" bandwidth="1000000" codecs="avc1.4d401f"/>
    </AdaptationSet>
  </Period>
</MPD>
)", started, started, ORIGIN);
}

static CJson streaming_request()
{
    return CJson::parse(R"({"distSession": {"distSessionId": "7a3d3e2c-6bd4-4a43-8c3e-1d4c8a3a8f11", "distSessionState": "INACTIVE",
        "mbUpfTunAddr": {"ipv4Addr": "127.0.0.7", "portNumber": 5678}, "mbr": "10 Mbps",
        "upTrafficFlowInfo": {"transportSessionId": 1001, "srcIpAddr": {"ipv4Addr": "127.0.0.7"},
                              "destIpAddr": {"ipv4Addr": "232.0.0.1"}, "portNumber": 5000},
        "objDistributionData": {"objDistributionOperatingMode": "STREAMING", "objAcquisitionMethod": "PULL",
                                "objIngestBaseUrl": "http://origin.example/live/", "objAcquisitionIdsPull": ["live.mpd"]}}})");
}

class IdleController : public ObjectController {
public:
    IdleController(DistributionSession &session) : ObjectController(session) {};
    virtual ~IdleController() {};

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
};

static std::shared_ptr<ObjectStore::Object> mpd_object()
{
    const std::string text = live_mpd();
    ObjectStore::ObjectData data(text.begin(), text.end());
    ObjectStore::Metadata metadata(MPD_URL, "application/dash+xml", MPD_URL, MPD_URL, MPD_URL, std::chrono::system_clock::now());
    return std::make_shared<ObjectStore::Object>(std::move(data), std::move(metadata));
}

/* What the handler has asked the ingest for in its first rounds. */
static std::list<PullObjectIngester::IngestItem> first_items(ManifestHandler &handler)
{
    std::list<PullObjectIngester::IngestItem> items;
    for (int i = 0; i < 6; i++) {
        auto next = handler.nextIngestItems();
        if (next.second.empty()) break;
        for (const auto &item : next.second) {
            items.push_back(item);
            handler.startedFetch(item);
        }
    }
    return items;
}

static bool is_media_segment(const PullObjectIngester::IngestItem &item)
{
    return item.url().find("/seg") != std::string::npos;
}

static bool is_ancillary(const PullObjectIngester::IngestItem &item)
{
    return item.url() == ORIGIN + "init.mp4" || item.url() == MPD_URL;
}

/* The code before the cases: the times of the item are the times of the object. */
static std::pair<std::optional<time_type>, std::optional<time_type>> times_at_ingest(const PullObjectIngester::IngestItem &item, const time_type &first_byte)
{
    if (g_old_behaviour) return std::make_pair(item.availabilityStartTime(), item.availabilityEndTime());
    return PullObjectIngester::availabilityTimesAtIngest(item, first_byte);
}

static void give_times(DASHManifestHandler &handler, const std::optional<std::chrono::milliseconds> &offset, const std::optional<std::chrono::milliseconds> &clean_up)
{
    if (!g_old_behaviour) handler.streamingTimes(offset, clean_up);
}

/* Rows 1475c4f3fdb8 and bbe3d143e609: the MPD is the object list. The handler that the factory makes for the media type of the MPD asks for the initialisation
   segment and the media segments that the MPD describes, each at the address that its template and base URL give, and in the order of their numbers. */
static void the_segments_of_the_mpd_are_the_objects_of_the_object_list()
{
    CJson request = streaming_request();
    DistributionSession session(request, true);
    IdleController controller(session);
    std::unique_ptr<ManifestHandler> made(ManifestHandlerFactory::makeManifestHandler(mpd_object(), &controller, true, SUITABLE_FOR_STREAMING));
    check(made && dynamic_cast<DASHManifestHandler*>(made.get()) != nullptr,
          "bbe3d143e609: the handler that is made for a manifest of the media type application/dash+xml in the segment streaming operating mode is the DASH handler");
    if (!made) return;

    const auto items = first_items(*made);
    unsigned initialisation = 0;
    std::vector<unsigned> numbers;
    bool at_the_base_url = true;
    for (const auto &item : items) {
        if (item.url() == MPD_URL) continue;
        at_the_base_url = at_the_base_url && item.url().starts_with(ORIGIN);
        if (item.url() == ORIGIN + "init.mp4") {
            initialisation++;
        } else if (item.url().starts_with(ORIGIN + "seg") && item.url().ends_with(".m4s")) {
            numbers.push_back(static_cast<unsigned>(std::stoul(item.url().substr(ORIGIN.size() + 3))));
        }
    }
    check(initialisation == 1, "1475c4f3fdb8 bbe3d143e609: the initialisation segment that the MPD names is one object of the list (asked for " + std::to_string(initialisation) + " times)");
    check(!numbers.empty(), "1475c4f3fdb8 bbe3d143e609: and the media segments that the MPD describes are objects of the list too (got " + std::to_string(numbers.size()) + ")");
    bool consecutive = !numbers.empty();
    for (size_t i = 0; i < numbers.size(); i++) consecutive = consecutive && numbers[i] >= 1 && (i == 0 || numbers[i] == numbers[i - 1] + 1);
    check(consecutive, "1475c4f3fdb8: the media segments are named by the numbers of the template, which start at the startNumber of the MPD, one after the other");
    check(at_the_base_url && !items.empty(), "bbe3d143e609: and every object of the list is at the address that the base URL of the MPD gives");
}

static void the_items_of_the_mpd_carry_the_settings()
{
    CJson request = streaming_request();
    DistributionSession session(request, true);
    IdleController controller(session);
    DASHManifestHandler handler(mpd_object(), &controller, true);
    give_times(handler, 2000ms, 300000ms);

    const auto items = first_items(handler);
    size_t media = 0, ancillary = 0;
    bool media_offset = true, media_clean_up = true, ancillary_offset = true, ancillary_no_clean_up = true, mpd_times = true;
    for (const auto &item : items) {
        mpd_times = mpd_times && item.availabilityStartTime();
        if (is_media_segment(item)) {
            media++;
            media_offset = media_offset && item.distributionOffset() && *item.distributionOffset() == 2000ms;
            media_clean_up = media_clean_up && item.cleanUpTime() && *item.cleanUpTime() == 300000ms;
        } else if (is_ancillary(item)) {
            ancillary++;
            ancillary_offset = ancillary_offset && item.distributionOffset() && *item.distributionOffset() == 2000ms;
            ancillary_no_clean_up = ancillary_no_clean_up && !item.cleanUpTime();
        }
    }
    check(media > 0 && ancillary > 0, "the handler asks for media segments and for the MPD and the initialisation segment (got " + std::to_string(media) +
                                      " and " + std::to_string(ancillary) + ")");
    check(media > 0 && media_offset, "each media segment carries the distribution offset of the configuration");
    check(media > 0 && media_clean_up, "each media segment carries the clean-up time of the configuration");
    check(ancillary > 0 && ancillary_offset, "the MPD and the initialisation segment carry the distribution offset too");
    check(ancillary > 0 && ancillary_no_clean_up, "but no clean-up time, as they are sent again and again and are not to end");
    check(!items.empty() && mpd_times, "and each item still has the availability start time that the MPD gives");
}

static void the_times_of_a_segment_are_worked_out_from_its_first_byte()
{
    CJson request = streaming_request();
    DistributionSession session(request, true);
    IdleController controller(session);
    DASHManifestHandler handler(mpd_object(), &controller, true);
    give_times(handler, 2000ms, 300000ms);

    const auto items = first_items(handler);
    std::optional<PullObjectIngester::IngestItem> segment;
    for (const auto &item : items) if (is_media_segment(item)) { segment.emplace(item); break; }
    if (!segment) { check(false, "a media segment is asked for"); return; }

    const time_type mpd_start = *segment->availabilityStartTime();
    const time_type first_byte = mpd_start + 150ms;
    auto [start, end] = times_at_ingest(*segment, first_byte);
    check(start && *start == first_byte + 2s, "the availability start time is the reception of the first byte combined with the distribution offset, "
                                              "and not the time that the MPD gives");
    check(end && *end == first_byte + 300s, "the availability end time is the reception of the first byte combined with the clean-up time");

    /* a segment received before the time that the MPD gives for it is not available before that time */
    const time_type early_first_byte = mpd_start - 400ms;
    auto [early_start, early_end] = times_at_ingest(*segment, early_first_byte);
    check(early_start && *early_start == mpd_start + 2s, "a segment that arrives before its time in the MPD is dated from that time with the offset");
    check(early_end && *early_end == early_first_byte + 300s, "and its end of availability is still from its first byte");
}

static void without_the_settings_the_times_of_the_mpd_are_kept()
{
    CJson request = streaming_request();
    DistributionSession session(request, true);
    IdleController controller(session);
    DASHManifestHandler handler(mpd_object(), &controller, true);

    const auto items = first_items(handler);
    bool none = !items.empty();
    for (const auto &item : items) none = none && !item.distributionOffset() && !item.cleanUpTime();
    check(none, "a handler that is not given the settings leaves them unset on its items");

    std::optional<PullObjectIngester::IngestItem> segment;
    for (const auto &item : items) if (is_media_segment(item)) { segment.emplace(item); break; }
    if (!segment) { check(false, "a media segment is asked for"); return; }
    const time_type first_byte = *segment->availabilityStartTime() + 150ms;
    auto [start, end] = times_at_ingest(*segment, first_byte);
    check(start && *start == *segment->availabilityStartTime(), "the availability start time is the one that the MPD gives");
    check(end == segment->availabilityEndTime(), "and so is the availability end time");
}

static void the_offset_makes_the_delivery_by_the_availability_start_possible()
{
    CJson request = streaming_request();
    DistributionSession session(request, true);
    IdleController controller(session);
    DASHManifestHandler plain(mpd_object(), &controller, true);
    DASHManifestHandler offset(mpd_object(), &controller, true);
    give_times(offset, 2000ms, std::nullopt);
    DASHManifestHandler short_offset(mpd_object(), &controller, true);
    give_times(short_offset, 500ms, std::nullopt);

    auto first_segment = [](ManifestHandler &handler) {
        for (const auto &item : first_items(handler)) if (is_media_segment(item)) return std::optional<PullObjectIngester::IngestItem>(item);
        return std::optional<PullObjectIngester::IngestItem>();
    };
    const auto plain_segment = first_segment(plain);
    const auto offset_segment = first_segment(offset);
    const auto short_segment = first_segment(short_offset);
    check(plain_segment && offset_segment && short_segment, "the media segments of the three handlers are known");
    if (!plain_segment || !offset_segment || !short_segment) return;

    /* a megaoctet at eight megabits per second takes a second to send, and the first byte arrives when the MPD says that the segment is available */
    const time_type first_byte = *plain_segment->availabilityStartTime() + 100ms;
    const size_t octets = 1000000;
    const uint32_t kbps = 8000;
    auto delivered_in_time = [&](const PullObjectIngester::IngestItem &item) {
        const auto start = times_at_ingest(item, first_byte).first;
        return start && ObjectListPackager::canBeDeliveredByAvailabilityStart(first_byte, octets, kbps, 0, *start);
    };
    check(!delivered_in_time(*plain_segment), "a segment dated with the availability start time of the MPD cannot be at the client by then: it is fetched at that time");
    check(delivered_in_time(*offset_segment), "with a distribution offset of two seconds a megaoctet at eight megabits per second is at the client by its availability start time");
    check(!delivered_in_time(*short_segment), "with an offset of half a second it still is not, which is reported and not hidden");
}

/* ---- the controller ---- */

class TestStreamingController : public ObjectStreamingController {
public:
    TestStreamingController(DistributionSession &session) : ObjectStreamingController(session) {};
    virtual ~TestStreamingController() {};

    void configure(ManifestHandler &handler) { configureManifestHandler(handler); };

protected:
    virtual std::pair<std::optional<std::chrono::milliseconds>, std::optional<std::chrono::milliseconds> > streamingTimes() const override
    {
        return std::make_pair(std::optional<std::chrono::milliseconds>(700ms), std::optional<std::chrono::milliseconds>(45000ms));
    };
};

static void the_streaming_controller_gives_the_settings_to_the_dash_handler()
{
    CJson request = streaming_request();
    DistributionSession session(request, true);
    TestStreamingController controller(session);
    IdleController store_owner(session);
    DASHManifestHandler handler(mpd_object(), &store_owner, true);
    controller.configure(handler);

    const auto items = first_items(handler);
    bool offset = false, clean_up = false;
    for (const auto &item : items) {
        if (!is_media_segment(item)) continue;
        offset = item.distributionOffset() && *item.distributionOffset() == 700ms;
        clean_up = item.cleanUpTime() && *item.cleanUpTime() == 45000ms;
        break;
    }
    check(offset, "the distribution offset of the configuration reaches the DASH handler before it is used");
    check(clean_up, "and so does the clean-up time");
}

int main(int argc, char **argv)
{
    for (int i = 1; i < argc; i++) {
        if (std::string(argv[i]) == "--old-behaviour") g_old_behaviour = true;
    }
    ogs_core_initialize();
    initialise_logging();
    ogs_log_install_domain(&__ogs_sbi_domain, "sbi", ogs_core()->log.level);

    the_segments_of_the_mpd_are_the_objects_of_the_object_list();
    the_items_of_the_mpd_carry_the_settings();
    the_times_of_a_segment_are_worked_out_from_its_first_byte();
    without_the_settings_the_times_of_the_mpd_are_kept();
    the_offset_makes_the_delivery_by_the_availability_start_possible();
    the_streaming_controller_gives_the_settings_to_the_dash_handler();

    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
