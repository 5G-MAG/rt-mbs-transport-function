/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: an object manifest as the object list of a segment stream, unit test
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Case f2807d7aa7d1 (ProjectTrackers #279, "may"), with the use that cases 45b011288537 and 20cb20d979e8 make of it, for the segment
 * streaming operating mode of the Object Distribution Method.
 *
 * TS 26.517 V19.3.0 clause 6.2.3.5: “The object list may, for example, be provided by an explicit object distribution manifest.”
 *
 * Case 008169e472f2 (ProjectTrackers #279, note): the segment streaming operating mode serves a flow of objects that are not media, with no Application Service Description
 * and so no presentation manifest: the object manifest is the object list, handled by the object manifest handler and not by the DASH or the HLS one.
 *
 * TS 26.517 V19.3.0 clause 6.2.3.5: “NOTE: This operating mode may also be used for non-media object flows, e.g. in the absence of an Application Service Description.”
 *
 * TS 26.517 V19.3.0 clause 5.1.1: “When multiple Application Service Entry Point documents are referenced by the same Distribution Session Description (not permitted in this release), an MBS Client shall select only one on the basis of a distinct MIME content type indicated in the Application Service Description object.”
 *
 * What is covered: the object manifest handler is a manifest handler that a segment stream can use (ManifestHandlerFactory), in that mode it
 * hands the objects out dated from their first byte with the configured offset and clean-up time (and an object that an origin sends is
 * so dated in the object store), ignores keepUpdatedInterval and keeps an object that a replacement manifest no longer lists until it has
 * been sent, the streaming controller passes the handler what it needs and leaves the object manifest out of the stream, and a session of
 * this mode names one entry point. Specification defect: Table 6.1.2-1 of TS 26.517 defines the format of the object manifest and clause
 * 6.2.3.5 says that none is defined, and Annex D.1 gives the format for the Object Collection and Object Carousel operating modes. The
 * format of the table is the one used here.
 *
 * With --old-behaviour the stand-in of the code before the case is used: no handler for a segment stream from the factory and the handler
 * is not told that it serves one, to show that the checks fail then. (The limit of one entry point is not part of the stand-in.)
 */

#include <microhttpd.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <cstdio>
#include <list>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <utility>

#include "ogs-core.h"
#include "ogs-sbi.h"

#include "common.hh"
#include "ControllerFactory.hh"
#include "DASHManifestHandler.hh"
#include "DistributionSession.hh"
#include "ManifestHandlerFactory.hh"
#include "ObjectController.hh"
#include "ObjectManifestHandler.hh"
#include "ObjectStore.hh"
#include "ObjectStreamingController.hh"
#include "PullObjectIngester.hh"
#include "openapi/model/ModelException.hh"
#include "openapi/model/ProblemCause.hh"

using namespace com::fiveg_mag::ref_tools::mbstf;
using namespace std::literals;
using fiveg_mag_reftools::CJson;
using fiveg_mag_reftools::ModelException;
using fiveg_mag_reftools::ProblemCause;

static int g_pass = 0;
static int g_fail = 0;
static bool g_old_behaviour = false;
static std::string g_origin;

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

/* An ObjectController that only owns an ObjectStore, as in test_ObjectManifestHandler.cc. */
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

static const std::string MANIFEST_URL = "http://origin.example/manifest.json";

/* An object manifest of the locators given, each with the keepUpdatedInterval given (60 seconds). */
static std::shared_ptr<ObjectStore::Object> manifestOf(const std::list<std::string> &locators, const std::string &media_type = "application/3gpp-mbs-object-manifest+json")
{
    std::string json = "{\"objects\":[";
    bool first = true;
    for (const auto &locator : locators) {
        if (!first) json += ",";
        first = false;
        json += "{\"locator\":\"" + locator + "\",\"keepUpdatedInterval\":60}";
    }
    json += "]}";
    ObjectStore::ObjectData data(json.begin(), json.end());
    ObjectStore::Metadata metadata("manifest", media_type, MANIFEST_URL, MANIFEST_URL, MANIFEST_URL, std::chrono::system_clock::now());
    return std::make_shared<ObjectStore::Object>(std::move(data), std::move(metadata));
}

static void a_segment_stream_can_use_the_object_manifest_handler()
{
    StoreOnlyController controller;
    for (const char *media_type : {"application/3gpp-mbs-object-manifest+json", "application/3gpp-mbs-object-manifest+json;version=Rel17",
                                   "application/3gpp-mbs-object-manifest+json;version=\"Rel17\""}) {
        auto manifest = manifestOf({"http://origin.example/seg1.m4s"}, media_type);
        // before the case the object manifest handler was registered for carousels and collections only, so there was none to get for a stream
        std::unique_ptr<ManifestHandler> handler;
        if (!g_old_behaviour) handler.reset(ManifestHandlerFactory::makeManifestHandler(manifest, &controller, true, SUITABLE_FOR_STREAMING));
        check(handler && handler->manifestHandlerType() == ObjectManifestHandler::manifestHandlerTypeName(),
              std::string("an object manifest of the media type ") + media_type + " gets the object manifest handler for a segment stream");
    }
    auto manifest = manifestOf({"http://origin.example/seg1.m4s"});
    std::unique_ptr<ManifestHandler> carousel_handler(ManifestHandlerFactory::makeManifestHandler(manifest, &controller, true, SUITABLE_FOR_CAROUSEL));
    check(carousel_handler && carousel_handler->manifestHandlerType() == ObjectManifestHandler::manifestHandlerTypeName(),
          "and still gets it for a carousel or a collection");
}

static void streaming_mode(ObjectManifestHandler &handler, const std::optional<std::chrono::milliseconds> &offset, const std::optional<std::chrono::milliseconds> &clean_up)
{
    if (!g_old_behaviour) handler.objectStreamingMode(true, offset, clean_up);
}

static void the_objects_are_handed_out_dated_from_their_first_byte()
{
    StoreOnlyController controller;
    ObjectManifestHandler handler(manifestOf({"http://origin.example/seg1.m4s", "http://origin.example/seg2.m4s"}), &controller, true);
    streaming_mode(handler, 1500ms, 90000ms);
    auto items = handler.nextIngestItems();
    check(items.second.size() == 2, "both objects of the object manifest are due");
    bool all_offset = !items.second.empty(), all_clean_up = !items.second.empty();
    for (const auto &item : items.second) {
        all_offset = all_offset && item.distributionOffset() && *item.distributionOffset() == 1500ms;
        all_clean_up = all_clean_up && item.cleanUpTime() && *item.cleanUpTime() == 90000ms;
    }
    check(all_offset, "each is handed out with the configured distribution offset");
    check(all_clean_up, "and the configured clean-up time");

    StoreOnlyController other_controller;
    ObjectManifestHandler other(manifestOf({"http://origin.example/seg1.m4s"}), &other_controller, true);
    streaming_mode(other, std::nullopt, std::nullopt);
    auto other_items = other.nextIngestItems();
    check(!other_items.second.empty() && other_items.second.front().distributionOffset() && *other_items.second.front().distributionOffset() == 0ms,
          "with no distribution offset configured the offset is zero, so that the object is available from its first byte");
    check(!other_items.second.empty() && !other_items.second.front().cleanUpTime(), "and with no clean-up time configured the object has no end of availability");

    /* an object that was fetched before keeps no times from then */
    StoreOnlyController refetch_controller;
    ObjectManifestHandler refetch(manifestOf({"http://origin.example/seg1.m4s"}), &refetch_controller, true);
    streaming_mode(refetch, 0ms, std::nullopt);
    const auto earlier = std::chrono::system_clock::now() - 1h;
    ObjectStore::Metadata metadata("seg1", "video/mp4", "http://origin.example/seg1.m4s", "http://origin.example/seg1.m4s", "http://origin.example/seg1.m4s",
                                   earlier);
    metadata.availabilityStartTime(earlier).availabilityEndTime(earlier + 5min);
    refetch_controller.objectStore()->addObject("seg1", ObjectStore::ObjectData(10, 'x'), std::move(metadata), true);
    auto refetch_items = refetch.nextIngestItems();
    check(!refetch_items.second.empty() && !refetch_items.second.front().availabilityStartTime() && !refetch_items.second.front().availabilityEndTime(),
          "an object that is fetched again is dated again from its new first byte, not from the times of the fetch before");
}

static void keepUpdatedInterval_is_not_acted_on()
{
    StoreOnlyController controller;
    ObjectManifestHandler handler(manifestOf({"http://origin.example/seg1.m4s"}), &controller, true);
    streaming_mode(handler, std::nullopt, std::nullopt);
    const auto fetched = std::chrono::system_clock::now();
    ObjectStore::Metadata metadata("object", "video/mp4", "http://origin.example/seg1.m4s", "http://origin.example/seg1.m4s", "http://origin.example/seg1.m4s",
                                   fetched);
    controller.objectStore()->addObject("object", ObjectStore::ObjectData(100, 'x'), std::move(metadata), true);
    handler.finishRequest("http://origin.example/seg1.m4s");
    check(handler.nextIngestItems().second.empty(),
          "an object of a segment stream whose entry in the object manifest has a keepUpdatedInterval is not fetched again to check it for updates");
}

static bool in_store(StoreOnlyController &controller, const std::string &url)
{
    return controller.objectStore()->findMetadataByURL(url).has_value();
}

static void an_object_that_leaves_the_list_stays_until_it_is_sent()
{
    const std::string seg1 = "http://origin.example/seg1.m4s";
    const std::string seg2 = "http://origin.example/seg2.m4s";
    StoreOnlyController controller;
    ObjectManifestHandler handler(manifestOf({seg1, seg2}), &controller, true);
    streaming_mode(handler, std::nullopt, std::nullopt);
    for (const auto &url : {seg1, seg2}) {
        ObjectStore::Metadata metadata(url, "video/mp4", url, url, url, std::chrono::system_clock::now());
        controller.objectStore()->addObject(url, ObjectStore::ObjectData(100, 'x'), std::move(metadata), true);
    }
    handler.update(manifestOf({seg2}));
    check(in_store(controller, seg1), "an object that a replacement manifest no longer lists is still in the object store, as it may be waiting to be sent");
    check(in_store(controller, seg2), "and the one it lists is");

    /* a carousel, for contrast, drops the object it no longer carries */
    StoreOnlyController carousel_controller;
    ObjectManifestHandler carousel(manifestOf({seg1, seg2}), &carousel_controller, true);
    for (const auto &url : {seg1, seg2}) {
        ObjectStore::Metadata metadata(url, "video/mp4", url, url, url, std::chrono::system_clock::now());
        carousel_controller.objectStore()->addObject(url, ObjectStore::ObjectData(100, 'x'), std::move(metadata), true);
    }
    carousel.update(manifestOf({seg2}));
    check(!in_store(carousel_controller, seg1), "while a carousel takes it out of the object store");
}

/* ---- an object from an origin ---- */

static MHD_Result origin_handler(void *, struct MHD_Connection *connection, const char *, const char *, const char *, const char *, size_t *, void **)
{
    static const char body[] = "segment data";
    struct MHD_Response *response = MHD_create_response_from_buffer(sizeof(body) - 1, const_cast<char *>(body), MHD_RESPMEM_PERSISTENT);
    MHD_add_response_header(response, "Content-Type", "video/mp4");
    const MHD_Result result = MHD_queue_response(connection, 200, response);
    MHD_destroy_response(response);
    return result;
}

static struct MHD_Daemon *start_origin(unsigned short first, unsigned short &port)
{
    for (unsigned short candidate = first; candidate < first + 100; candidate++) {
        struct sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(candidate);
        inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
        struct MHD_Daemon *daemon = MHD_start_daemon(MHD_USE_SELECT_INTERNALLY, candidate, nullptr, nullptr, origin_handler, nullptr,
                                                     MHD_OPTION_SOCK_ADDR, reinterpret_cast<const struct sockaddr *>(&addr), MHD_OPTION_END);
        if (daemon) { port = candidate; return daemon; }
    }
    port = 0;
    return nullptr;
}

static void an_object_from_the_origin_is_dated_in_the_object_store()
{
    const std::string locator = g_origin + "/seg1.m4s";
    StoreOnlyController controller;
    ObjectManifestHandler handler(manifestOf({locator}), &controller, true);
    streaming_mode(handler, 2000ms, 60000ms);
    auto items = handler.nextIngestItems();
    check(items.second.size() == 1, "the object at the origin is due");
    if (items.second.empty()) return;
    const std::string object_id = items.second.front().objectId();

    const auto before = std::chrono::system_clock::now();
    PullObjectIngester ingester(controller.objectStore(), controller, std::list<PullObjectIngester::IngestItem>{items.second.front()});
    for (int i = 0; i < 100 && !controller.objectStore()->tryGetMetadata(object_id); i++) std::this_thread::sleep_for(100ms);
    const auto after = std::chrono::system_clock::now();
    auto metadata = controller.objectStore()->tryGetMetadata(object_id);
    check(metadata.has_value(), "the object arrives in the object store");
    if (!metadata) return;
    const auto start = metadata->availabilityStartTime();
    const auto end = metadata->availabilityEndTime();
    check(start && *start >= before + 2s && *start <= after + 2s, "its availability start time is the reception of its first byte plus the distribution offset of two seconds");
    check(end && *end >= before + 60s && *end <= after + 60s, "and its availability end time is the reception of its first byte plus the clean-up time of a minute");
}

/* ---- the controller ---- */

class TestStreamingController : public ObjectStreamingController {
public:
    TestStreamingController(DistributionSession &session) : ObjectStreamingController(session) {};
    virtual ~TestStreamingController() {};

    void use(std::shared_ptr<ManifestHandler> &&handler) { manifestHandler(std::move(handler)); };
    bool includes() { return includeManifest(); };
    void configure(ManifestHandler &handler) { configureManifestHandler(handler); };
    bool active(const std::shared_ptr<ObjectStore::Object> &object) { return checkObjectActiveInManifest(object); };
    void finished(const std::shared_ptr<ObjectStore::Object> &object) { finishRequestInManifestHandler(object); };

protected:
    virtual std::pair<std::optional<std::chrono::milliseconds>, std::optional<std::chrono::milliseconds> > streamingTimes() const override
    {
        return std::make_pair(std::optional<std::chrono::milliseconds>(1000ms), std::optional<std::chrono::milliseconds>(30000ms));
    };
};

/* The create request of an object Distribution Session in the segment streaming operating mode with the entry points given. */
static CJson streaming_request(const std::list<std::string> &entry_points)
{
    std::string json = R"({"distSession": {"distSessionId": "cab87e4b-01b1-4138-9018-7d30bcb1606c", "distSessionState": "INACTIVE",
        "mbUpfTunAddr": {"ipv4Addr": "127.0.0.7", "portNumber": 5678}, "mbr": "10 Mbps",
        "upTrafficFlowInfo": {"transportSessionId": 1001, "srcIpAddr": {"ipv4Addr": "127.0.0.7"},
                              "destIpAddr": {"ipv4Addr": "232.0.0.1"}, "portNumber": 5000},
        "objDistributionData": {"objDistributionOperatingMode": "STREAMING", "objAcquisitionMethod": "PULL",
                                "objIngestBaseUrl": "http://origin.example/", "objAcquisitionIdsPull": [)";
    bool first = true;
    for (const auto &entry_point : entry_points) {
        if (!first) json += ",";
        first = false;
        json += "\"" + entry_point + "\"";
    }
    json += "]}}}";
    return CJson::parse(json);
}

static void the_streaming_controller_serves_an_object_manifest()
{
    CJson request = streaming_request({"manifest.json"});
    DistributionSession session(request, true);
    TestStreamingController controller(session);

    check(controller.includes(), "the segment stream includes the entry point when it is a presentation manifest (no handler yet)");

    StoreOnlyController store_owner;
    const std::string seg1 = "http://origin.example/seg1.m4s";
    auto manifest = manifestOf({seg1});
    std::shared_ptr<ObjectManifestHandler> handler(new ObjectManifestHandler(manifest, &store_owner, true));
    controller.use(handler);
    if (!g_old_behaviour) controller.configure(*handler);
    check(!controller.includes() || g_old_behaviour, "but not an object manifest, which is the list of the objects and not one of them");

    auto items = handler->nextIngestItems();
    check(!items.second.empty() && items.second.front().distributionOffset() && *items.second.front().distributionOffset() == 1000ms &&
          items.second.front().cleanUpTime() && *items.second.front().cleanUpTime() == 30000ms,
          "the handler that the controller was given the times of the configuration serves the objects with them");

    auto listed = std::make_shared<ObjectStore::Object>(ObjectStore::ObjectData(10, 'x'),
            ObjectStore::Metadata("listed", "video/mp4", seg1, seg1, seg1, std::chrono::system_clock::now()));
    const std::string other = "http://origin.example/other.m4s";
    auto unlisted = std::make_shared<ObjectStore::Object>(ObjectStore::ObjectData(10, 'x'),
            ObjectStore::Metadata("unlisted", "video/mp4", other, other, other, std::chrono::system_clock::now()));
    check(controller.active(listed), "an object that the object manifest lists is active");
    check(!controller.active(unlisted) || g_old_behaviour, "an object that it does not list is not");

    store_owner.objectStore()->addObject("listed", ObjectStore::ObjectData(10, 'x'),
            ObjectStore::Metadata("listed", "video/mp4", seg1, seg1, seg1, std::chrono::system_clock::now()), true);
    controller.finished(listed);
    check(handler->nextIngestItems().second.empty(), "and once an object has arrived the handler does not ask for it again");
}

/* The controller that the session gets when it is created, which is where the entry points are checked. */
static bool controller_is_made(const std::list<std::string> &entry_points, std::string &refused_parameter)
{
    CJson request = streaming_request(entry_points);
    DistributionSession session(request, true);
    try {
        std::unique_ptr<Controller> controller(ControllerFactory::makeController(session));
        return controller != nullptr;
    } catch (const ModelException &ex) {
        refused_parameter = ex.parameter;
        return false;
    }
}

static void a_segment_stream_names_one_entry_point()
{
    /* The DASH handler is the other type of manifest handler that a segment stream has; naming it links it in, so that it is registered here as in the daemon. */
    check(DASHManifestHandler::manifestHandlerTypeName() != ObjectManifestHandler::manifestHandlerTypeName() &&
          ManifestHandlerFactory::numberOfManifestHandlerTypes(SUITABLE_FOR_STREAMING) >= 2,
          "a segment stream has more than one type of manifest handler to choose from");
    std::string parameter;
    check(controller_is_made({"manifest.json"}, parameter), "a session of the segment streaming operating mode with one entry point is accepted");

    parameter.clear();
    const bool made = controller_is_made({"manifest.json", "manifest.mpd"}, parameter);
    check(!made, "a session with two entry points is refused");
    check(!made && parameter == "distSession.objDistributionData.objAcquisitionIdsPull", "and the refusal names objAcquisitionIdsPull");
}

/* Case 008169e472f2: a flow of objects that are not media (a binary, a JSON document) in the segment streaming operating mode, whose only entry point is an object
 * manifest, with no presentation manifest of the kind that an Application Service Description gives. */
static void a_flow_of_objects_that_are_not_media_is_streamed_without_a_presentation_manifest()
{
    std::string parameter;
    check(controller_is_made({"flow.json"}, parameter), "008169e472f2: a session of the segment streaming operating mode whose entry point is an object manifest is accepted");

    const std::string part1 = "http://origin.example/data/part-1.bin";
    const std::string part2 = "http://origin.example/data/state.json";
    auto manifest = manifestOf({part1, part2});
    StoreOnlyController store_owner;
    std::unique_ptr<ManifestHandler> made(ManifestHandlerFactory::makeManifestHandler(manifest, &store_owner, true, SUITABLE_FOR_STREAMING));
    check(made && made->manifestHandlerType() == ObjectManifestHandler::manifestHandlerTypeName() && made->manifestHandlerType() != DASHManifestHandler::manifestHandlerTypeName(),
          "008169e472f2: the handler of a segment stream whose list is an object manifest is the object manifest handler, not a presentation manifest handler");

    CJson request = streaming_request({"flow.json"});
    DistributionSession session(request, true);
    TestStreamingController controller(session);
    std::shared_ptr<ObjectManifestHandler> handler(new ObjectManifestHandler(manifest, &store_owner, true));
    controller.use(handler);
    if (!g_old_behaviour) controller.configure(*handler);
    auto items = handler->nextIngestItems();
    check(items.second.size() == 2, "008169e472f2: both objects of the flow are due to be ingested");
    bool dated = !items.second.empty();
    for (const auto &item : items.second) dated = dated && item.distributionOffset() && *item.distributionOffset() == 1000ms && item.cleanUpTime() && *item.cleanUpTime() == 30000ms;
    check(dated, "008169e472f2: each is distributed as an object of a segment stream, with the distribution offset and the clean-up time of the session");

    const auto now = std::chrono::system_clock::now();
    auto binary = std::make_shared<ObjectStore::Object>(ObjectStore::ObjectData(10, 'x'), ObjectStore::Metadata("part-1", "application/octet-stream", part1, part1, part1, now));
    auto document = std::make_shared<ObjectStore::Object>(ObjectStore::ObjectData(10, '{'), ObjectStore::Metadata("state", "application/json", part2, part2, part2, now));
    check(controller.active(binary) && controller.active(document), "008169e472f2: an object of a media type that is no media (a binary, a JSON document) that the object manifest lists is active");
}

int main(int argc, char **argv)
{
    for (int i = 1; i < argc; i++) {
        if (std::string(argv[i]) == "--old-behaviour") g_old_behaviour = true;
    }
    ogs_core_initialize();
    initialise_logging();
    ogs_log_install_domain(&__ogs_sbi_domain, "sbi", ogs_core()->log.level);

    unsigned short origin_port = 0;
    struct MHD_Daemon *origin = start_origin(33000 + static_cast<unsigned short>(::getpid() % 2000), origin_port);
    check(origin != nullptr, "an HTTP server for the origin starts on the loopback address");
    g_origin = "http://127.0.0.1:" + std::to_string(origin_port);

    a_segment_stream_can_use_the_object_manifest_handler();
    the_objects_are_handed_out_dated_from_their_first_byte();
    keepUpdatedInterval_is_not_acted_on();
    an_object_that_leaves_the_list_stays_until_it_is_sent();
    an_object_from_the_origin_is_dated_in_the_object_store();
    the_streaming_controller_serves_an_object_manifest();
    a_segment_stream_names_one_entry_point();
    a_flow_of_objects_that_are_not_media_is_streamed_without_a_presentation_manifest();

    if (origin) MHD_stop_daemon(origin);
    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
