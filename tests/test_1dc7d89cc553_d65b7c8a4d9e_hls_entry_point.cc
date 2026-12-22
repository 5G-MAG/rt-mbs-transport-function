/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: an HLS playlist as the entry point of a segment stream, unit test
 ******************************************************************************/

/* Cases 1dc7d89cc553 (shall) and d65b7c8a4d9e (should), ProjectTrackers #279 and #429, for the segment streaming operating mode of the
 * Object Distribution Method.
 *
 * TS 26.502 V19.6.0 Table 6.1-1: “As a consequence, the referenced Application Service Entry Point document(s) and any ancillary object(s) referenced from these document(s) shall be ingested by the MBSTF and transmitted in the relevant MBS Distribution Session(s) associated with the MBS User Data Ingest Session in question according to an appropriate repetition pattern (see NOTE 2).”
 *
 * TS 26.517 V19.3.0 clause 6.2.3.5: “This operating mode is recommended for streaming DASH or HLS content to a Media Player in the UE using MBS User Services.”
 *
 * TS 26.502 V19.6.0 clause B.2.1: “The objects they reference (e.g., CMAF segments) are pulled by the MBSTF and inserted into the MBS Distribution Session according to the presentation timeline in the Application Service Entry Point document(s).”
 *
 * What is covered: the playlist reader (HLSPlaylist), the media types that give the HLS handler (ManifestHandlerFactory), and what the handler
 * schedules for the ingest: the media playlists, the media initialisation sections and the session data that the entry point refers to,
 * ingested at once and sent again at the repetition rate, a live playlist fetched again as it grows, and the media segments once each on the
 * timeline of their playlist, with the availability times of the configuration. The playlists are those of RFC 8216; the keys of encrypted
 * content are not objects to distribute. What the specifications leave open is decided in HLSManifestHandler.hh.
 *
 * With --old-behaviour the stand-in of the code before the cases is used: there is no handler for an HLS playlist, so that none is made,
 * to show that the checks fail then. The reader of the playlists is new and is not part of the stand-in.
 */

#include <chrono>
#include <cstdio>
#include <list>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include "ogs-core.h"
#include "ogs-sbi.h"

#include "common.hh"
#include "DistributionSession.hh"
#include "HLSManifestHandler.hh"
#include "HLSPlaylist.hh"
#include "ManifestHandlerFactory.hh"
#include "ObjectController.hh"
#include "ObjectStore.hh"
#include "ObjectStreamingController.hh"
#include "PullObjectIngester.hh"
#include "openapi/model/ModelException.hh"

using namespace com::fiveg_mag::ref_tools::mbstf;
using namespace std::literals;
using fiveg_mag_reftools::CJson;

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

/* ---- the playlists ---- */

static const std::string ORIGIN = "http://origin.example/live/";
static const std::string MASTER_URL = ORIGIN + "master.m3u8";

static const char *const MASTER =
    "#EXTM3U\r\n"
    "#EXT-X-VERSION:6\r\n"
    "# a comment\r\n"
    "#EXT-X-SESSION-DATA:DATA-ID=\"com.example.title\",URI=\"title.json\"\r\n"
    "#EXT-X-SESSION-KEY:METHOD=AES-128,URI=\"https://keys.example/session\"\r\n"
    "#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID=\"aud\",NAME=\"English\",URI=\"audio/en.m3u8\"\r\n"
    "#EXT-X-STREAM-INF:BANDWIDTH=1280000,CODECS=\"avc1.4d401f,mp4a.40.2\",AUDIO=\"aud\"\r\n"
    "video/low.m3u8\r\n"
    "\r\n"
    "#EXT-X-STREAM-INF:BANDWIDTH=2560000,CODECS=\"avc1.4d401f,mp4a.40.2\",AUDIO=\"aud\"\r\n"
    "video/high.m3u8\r\n"
    "#EXT-X-STREAM-INF:BANDWIDTH=2560000,AUDIO=\"aud\"\r\n"
    "video/high.m3u8\r\n"
    "#EXT-X-I-FRAME-STREAM-INF:BANDWIDTH=86000,URI=\"video/iframes.m3u8\"\r\n";

static std::string media_playlist(int first_sequence, int segments, const std::string &prefix, bool ended, double duration = 4.0,
                                  const std::string &extra = std::string())
{
    std::string text = "#EXTM3U\n#EXT-X-VERSION:7\n#EXT-X-TARGETDURATION:" + std::to_string(static_cast<int>(duration)) + "\n" +
                       "#EXT-X-MEDIA-SEQUENCE:" + std::to_string(first_sequence) + "\n" + extra;
    for (int i = 0; i < segments; i++) {
        text += "#EXTINF:" + std::to_string(duration) + ",\n" + prefix + std::to_string(first_sequence + i) + ".m4s\n";
    }
    if (ended) text += "#EXT-X-ENDLIST\n";
    return text;
}

static void the_playlist_reader()
{
    const auto master = HLSPlaylist::parse(MASTER);
    check(master.isMaster(), "a playlist with variant streams is a master playlist");
    check(master.mediaPlaylistUris() == std::vector<std::string>({"audio/en.m3u8", "video/low.m3u8", "video/high.m3u8", "video/iframes.m3u8"}),
          "the media playlists of a master playlist are those of its renditions, variant streams and I-frame streams, once each, whatever else the tag lines hold");
    check(master.sessionDataUris() == std::vector<std::string>({"title.json"}), "and its session data objects are listed, not its keys");

    const auto media = HLSPlaylist::parse(media_playlist(100, 3, "seg", false, 2.0, "#EXT-X-MAP:URI=\"init.mp4\",BYTERANGE=\"720@0\"\n#EXT-X-KEY:METHOD=AES-128,URI=\"https://keys.example/k1\"\n"));
    check(!media.isMaster(), "a playlist with segments is a media playlist");
    check(media.segments().size() == 3 && media.segments()[0].uri == "seg100.m4s" && media.segments()[2].uri == "seg102.m4s" &&
          media.segments()[1].duration == 2.0, "its segments are read in order with their durations");
    check(media.initSegmentUris() == std::vector<std::string>({"init.mp4"}), "its media initialisation section is read");
    check(media.targetDuration() && *media.targetDuration() == 2.0, "its target duration is read");
    check(!media.ended(), "a playlist without EXT-X-ENDLIST is live");
    check(media.mediaPlaylistUris().empty() && media.sessionDataUris().empty(), "the key of encrypted content is not an object of the playlist");

    check(HLSPlaylist::parse(media_playlist(0, 2, "s", true)).ended(), "a playlist with EXT-X-ENDLIST has ended");
    check(HLSPlaylist::parse("#EXTM3U\n#EXT-X-PLAYLIST-TYPE:VOD\n#EXT-X-TARGETDURATION:4\n#EXTINF:4,\na.ts\n").ended(), "and so has one of the type VOD");
    check(HLSPlaylist::parse("\xEF\xBB\xBF#EXTM3U\n#EXTINF:4,t\na.ts\n").segments().size() == 1, "a byte order mark before the first tag is allowed");

    const auto attributes = HLSPlaylist::parseAttributeList("URI=\"a,b.m3u8\",BANDWIDTH=1000,CODECS=\"avc1.4d401f,mp4a.40.2\"");
    check(attributes.size() == 3 && attributes.at("URI") == "a,b.m3u8" && attributes.at("BANDWIDTH") == "1000" &&
          attributes.at("CODECS") == "avc1.4d401f,mp4a.40.2", "a quoted attribute value may hold commas");

    bool refused = false;
    try { HLSPlaylist::parse("<MPD></MPD>"); } catch (const std::invalid_argument &) { refused = true; }
    check(refused, "a document that does not start with #EXTM3U is not a playlist");
    refused = false;
    try { HLSPlaylist::parse(""); } catch (const std::invalid_argument &) { refused = true; }
    check(refused, "and nor is an empty one");
}

/* ---- the handler ---- */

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

static CJson streaming_request()
{
    return CJson::parse(R"({"distSession": {"distSessionId": "cab87e4b-01b1-4138-9018-7d30bcb1606d", "distSessionState": "INACTIVE",
        "mbUpfTunAddr": {"ipv4Addr": "127.0.0.7", "portNumber": 5678}, "mbr": "10 Mbps",
        "upTrafficFlowInfo": {"transportSessionId": 1001, "srcIpAddr": {"ipv4Addr": "127.0.0.7"},
                              "destIpAddr": {"ipv4Addr": "232.0.0.1"}, "portNumber": 5000},
        "objDistributionData": {"objDistributionOperatingMode": "STREAMING", "objAcquisitionMethod": "PULL",
                                "objIngestBaseUrl": "http://origin.example/live/", "objAcquisitionIdsPull": ["master.m3u8"]}}})");
}

static std::shared_ptr<ObjectStore::Object> object_of(const std::string &text, const std::string &url,
                                                      const std::string &media_type = "application/vnd.apple.mpegurl")
{
    ObjectStore::ObjectData data(text.begin(), text.end());
    ObjectStore::Metadata metadata(url, media_type, url, url, url, std::chrono::system_clock::now());
    return std::make_shared<ObjectStore::Object>(std::move(data), std::move(metadata));
}

/* What the ingest has been handed: the items that are due now, each marked as started as the ingest worker does, with how soon the next are due. */
struct Round {
    std::map<std::string, PullObjectIngester::IngestItem> items;
    std::optional<double> next_in;   ///< seconds until the next items are due, if any are
};

static Round take_due(ManifestHandler &handler)
{
    Round round;
    const auto now = std::chrono::system_clock::now();
    for (int i = 0; i < 10; i++) {
        auto next = handler.nextIngestItems();
        if (next.second.empty()) { round.next_in = std::nullopt; return round; }
        const double wait = std::chrono::duration<double>(next.first - now).count();
        if (wait > 0.2) { round.next_in = wait; return round; }
        for (const auto &item : next.second) {
            round.items.emplace(item.url(), item);
            handler.startedFetch(item);
        }
    }
    return round;
}

static bool has(const Round &round, const std::string &url) { return round.items.find(url) != round.items.end(); }

static std::unique_ptr<HLSManifestHandler> make_handler(ObjectController &controller, const std::string &text, const std::string &url,
                                                        const std::optional<std::chrono::milliseconds> &offset = 1500ms,
                                                        const std::optional<std::chrono::milliseconds> &clean_up = 90000ms)
{
    if (g_old_behaviour) return nullptr;
    std::unique_ptr<HLSManifestHandler> handler(new HLSManifestHandler(object_of(text, url), &controller, true));
    handler->streamingTimes(offset, clean_up);
    return handler;
}

static void the_handler_for_each_media_type()
{
    CJson request = streaming_request();
    DistributionSession session(request, true);
    IdleController controller(session);
    for (const char *media_type : {"application/vnd.apple.mpegurl", "application/x-mpegURL", "application/vnd.apple.mpegurl;charset=UTF-8",
                                   "audio/mpegurl", "audio/x-mpegurl"}) {
        std::unique_ptr<ManifestHandler> handler;
        if (!g_old_behaviour) handler.reset(ManifestHandlerFactory::makeManifestHandler(object_of(MASTER, MASTER_URL, media_type), &controller, true, SUITABLE_FOR_STREAMING));
        check(handler && handler->manifestHandlerType() == HLSManifestHandler::manifestHandlerTypeName(),
              std::string("a playlist of the media type ") + media_type + " gets the HLS handler for a segment stream");
    }
    std::unique_ptr<ManifestHandler> carousel(ManifestHandlerFactory::makeManifestHandler(object_of(MASTER, MASTER_URL), &controller, true, SUITABLE_FOR_CAROUSEL));
    check(!carousel, "but a carousel or a collection does not get one");
    bool refused = false;
    try {
        HLSManifestHandler handler(object_of("<MPD/>", MASTER_URL), &controller, true);
    } catch (const std::invalid_argument &) {
        refused = true;
    }
    check(refused, "and a document that is not a playlist is not taken by it");
}

static void the_master_playlist_and_what_it_refers_to_are_ingested_and_repeated()
{
    HLSManifestHandler::playlistRepetitionRate(5000ms);
    CJson request = streaming_request();
    DistributionSession session(request, true);
    IdleController controller(session);
    auto handler = make_handler(controller, MASTER, MASTER_URL);
    if (!handler) { check(false, "the HLS handler is made for a master playlist"); return; }

    Round first = take_due(*handler);
    check(first.items.size() == 5, "the four media playlists and the session data that the master playlist refers to are due at once (got " + std::to_string(first.items.size()) + ")");
    for (const char *relative : {"audio/en.m3u8", "video/low.m3u8", "video/high.m3u8", "video/iframes.m3u8", "title.json"}) {
        check(has(first, ORIGIN + relative), std::string("the object ") + relative + " is ingested, at its URL resolved against that of the master playlist");
    }
    check(!has(first, "https://keys.example/session"), "the key of the session is not");
    bool all_kept = !first.items.empty(), all_offset = !first.items.empty(), none_clean_up = true, bases = !first.items.empty();
    for (const auto &[url, item] : first.items) {
        all_kept = all_kept && item.markAsKeepAfterSend();
        all_offset = all_offset && item.distributionOffset() && *item.distributionOffset() == 1500ms;
        none_clean_up = none_clean_up && !item.cleanUpTime();
        bases = bases && item.objIngestBaseUrl() && *item.objIngestBaseUrl() == ORIGIN;
    }
    check(all_kept, "the ancillary objects are kept after they are sent, as they are sent again");
    check(all_offset, "they are dated from their first byte with the distribution offset");
    check(none_clean_up, "and have no end of availability, as they are sent again and again");
    check(bases, "and carry the object ingest base URL of the Distribution Session, for the rewriting of their URLs");

    check(first.next_in && *first.next_in > 3.5 && *first.next_in < 6.0,
          "the master playlist and the objects come round again after the repetition rate of five seconds");

    /* a second round of the repetition is made of the same objects: the entry point and the five */
    auto next = handler->nextIngestItems();
    std::set<std::string> repeated;
    for (const auto &item : next.second) repeated.insert(item.url());
    check(repeated.contains(MASTER_URL), "the entry point itself is among the objects that are sent again");
}

static void a_live_media_playlist_gives_its_segments_as_it_grows()
{
    HLSManifestHandler::playlistRepetitionRate(30000ms);
    CJson request = streaming_request();
    DistributionSession session(request, true);
    IdleController controller(session);
    auto handler = make_handler(controller, MASTER, MASTER_URL);
    if (!handler) { check(false, "the HLS handler is made for a master playlist"); return; }
    take_due(*handler);

    const std::string low = ORIGIN + "video/low.m3u8";
    handler->objectIngested(object_of(media_playlist(100, 3, "seg", false, 2.0, "#EXT-X-MAP:URI=\"init.mp4\"\n"), low));
    Round round = take_due(*handler);
    check(has(round, ORIGIN + "video/init.mp4"), "the media initialisation section of a media playlist is ingested");
    check(has(round, ORIGIN + "video/seg100.m4s") && has(round, ORIGIN + "video/seg101.m4s") && has(round, ORIGIN + "video/seg102.m4s"),
          "the segments that a live playlist lists are due at once");
    if (has(round, ORIGIN + "video/seg100.m4s")) {
        const auto &item = round.items.at(ORIGIN + "video/seg100.m4s");
        check(!item.markAsKeepAfterSend() && item.distributionOffset() && *item.distributionOffset() == 1500ms &&
              item.cleanUpTime() && *item.cleanUpTime() == 90000ms,
              "a segment is sent once, and is dated with the distribution offset and the clean-up time");
    }
    if (has(round, ORIGIN + "video/init.mp4")) {
        const auto &item = round.items.at(ORIGIN + "video/init.mp4");
        check(item.markAsKeepAfterSend() && !item.cleanUpTime(), "while the initialisation section is kept and has no end of availability");
    }
    check(round.next_in && *round.next_in > 1.0 && *round.next_in < 2.6,
          "a live playlist with a target duration of two seconds is fetched again after it, and not at the repetition rate of thirty seconds");

    /* the playlist grows by one segment: only that one is new */
    const std::string grown = media_playlist(101, 3, "seg", false, 2.0, "#EXT-X-MAP:URI=\"init.mp4\"\n");
    handler->objectIngested(object_of(grown, low));
    round = take_due(*handler);
    check(round.items.size() == 1 && has(round, ORIGIN + "video/seg103.m4s"), "when the playlist is read again only the segment that it added is due (got " + std::to_string(round.items.size()) + " objects)");

    /* the refresh of the playlist asks for the origin's current copy */
    auto upcoming = handler->nextIngestItems();
    bool refresh_forced = false;
    for (const auto &item : upcoming.second) {
        if (item.url() == low) refresh_forced = item.forceRecache();
    }
    check(refresh_forced, "and the refresh of a live playlist is not answered from the cache");
}

static void a_playlist_that_has_ended_gives_its_segments_on_its_timeline()
{
    HLSManifestHandler::playlistRepetitionRate(60000ms);
    CJson request = streaming_request();
    DistributionSession session(request, true);
    IdleController controller(session);
    auto handler = make_handler(controller, MASTER, MASTER_URL);
    if (!handler) { check(false, "the HLS handler is made for a master playlist"); return; }
    take_due(*handler);

    const std::string low = ORIGIN + "video/low.m3u8";
    handler->objectIngested(object_of(media_playlist(0, 3, "vod", true, 4.0), low));
    Round round = take_due(*handler);
    check(has(round, ORIGIN + "video/vod0.m4s") && !has(round, ORIGIN + "video/vod1.m4s"), "of a playlist that has ended the first segment is due at once and the next is not");
    check(round.next_in && *round.next_in > 3.0 && *round.next_in < 4.6, "the next segment is due after the duration of the first, four seconds, on the timeline of the playlist");
}

static void a_media_playlist_can_be_the_entry_point()
{
    HLSManifestHandler::playlistRepetitionRate(30000ms);
    CJson request = streaming_request();
    DistributionSession session(request, true);
    IdleController controller(session);
    const std::string url = ORIGIN + "video/live.m3u8";
    auto handler = make_handler(controller, media_playlist(7, 2, "s", false, 2.0, "#EXT-X-MAP:URI=\"init.mp4\"\n"), url);
    if (!handler) { check(false, "the HLS handler is made for a media playlist"); return; }
    Round round = take_due(*handler);
    check(has(round, ORIGIN + "video/s7.m4s") && has(round, ORIGIN + "video/s8.m4s") && has(round, ORIGIN + "video/init.mp4"),
          "a media playlist as the entry point gives its segments and its initialisation section");
    check(round.next_in && *round.next_in < 2.6, "and is fetched again as it grows");

    /* the entry point is read again when it is ingested again (the controller calls update()) */
    handler->update(object_of(media_playlist(8, 2, "s", false, 2.0, "#EXT-X-MAP:URI=\"init.mp4\"\n"), url));
    round = take_due(*handler);
    check(round.items.size() == 1 && has(round, ORIGIN + "video/s9.m4s"), "and then only the segment that it added is due (got " + std::to_string(round.items.size()) + " objects)");
}

static void a_replacement_master_playlist_drops_what_it_no_longer_refers_to()
{
    HLSManifestHandler::playlistRepetitionRate(60000ms);
    CJson request = streaming_request();
    DistributionSession session(request, true);
    IdleController controller(session);
    auto handler = make_handler(controller, MASTER, MASTER_URL);
    if (!handler) { check(false, "the HLS handler is made for a master playlist"); return; }
    take_due(*handler);
    handler->objectIngested(object_of(media_playlist(0, 3, "vod", true, 4.0), ORIGIN + "video/low.m3u8"));
    take_due(*handler); /* the first segment; the others are not due for four seconds */

    const std::string replacement =
        "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=2560000\nvideo/high.m3u8\n";
    handler->update(object_of(replacement, MASTER_URL));
    /* what was waiting on the timeline of the playlist that is gone is gone, so nothing but the repetition is due */
    auto next = handler->nextIngestItems();
    bool segment_left = false;
    for (const auto &item : next.second) {
        if (item.url().find("vod") != std::string::npos) segment_left = true;
    }
    check(!segment_left, "the segments of a media playlist that the master playlist no longer refers to are no longer scheduled");
    const double wait = std::chrono::duration<double>(next.first - std::chrono::system_clock::now()).count();
    check(wait > 10.0, "and neither is the playlist, so that nothing is due until the repetition (got " + std::to_string(wait) + " seconds)");
}

static void without_a_repetition_rate_nothing_comes_round_again()
{
    HLSManifestHandler::playlistRepetitionRate(0ms);
    CJson request = streaming_request();
    DistributionSession session(request, true);
    IdleController controller(session);
    auto handler = make_handler(controller, MASTER, MASTER_URL);
    if (!handler) { check(false, "the HLS handler is made for a master playlist"); return; }
    Round round = take_due(*handler);
    check(round.items.size() == 5 && !round.next_in, "a repetition rate of zero leaves the master playlist and its objects each ingested once (got " + std::to_string(round.items.size()) + " objects)");

    handler->objectIngested(object_of(media_playlist(0, 1, "live", false, 2.0), ORIGIN + "video/low.m3u8"));
    round = take_due(*handler);
    check(has(round, ORIGIN + "video/live0.m4s") && round.next_in && *round.next_in < 2.6,
          "but a live playlist is still fetched again as it grows");
    HLSManifestHandler::playlistRepetitionRate(std::nullopt);
}

/* ---- the controller ---- */

class TestStreamingController : public ObjectStreamingController {
public:
    TestStreamingController(DistributionSession &session) : ObjectStreamingController(session) {};
    virtual ~TestStreamingController() {};

    void configure(ManifestHandler &handler) { configureManifestHandler(handler); };
    bool includes() { return includeManifest(); };
    bool active(const std::shared_ptr<ObjectStore::Object> &object) { return checkObjectActiveInManifest(object); };
    void ingested(const std::shared_ptr<ObjectStore::Object> &object) { finishRequestInManifestHandler(object); };
    void use(std::shared_ptr<ManifestHandler> &&handler) { manifestHandler(std::move(handler)); };

protected:
    virtual std::pair<std::optional<std::chrono::milliseconds>, std::optional<std::chrono::milliseconds> > streamingTimes() const override
    {
        return std::make_pair(std::optional<std::chrono::milliseconds>(700ms), std::optional<std::chrono::milliseconds>(45000ms));
    };
};

static void the_streaming_controller_serves_an_hls_playlist()
{
    HLSManifestHandler::playlistRepetitionRate(30000ms);
    CJson request = streaming_request();
    DistributionSession session(request, true);
    TestStreamingController controller(session);
    if (g_old_behaviour) { check(false, "the streaming controller serves an HLS playlist"); return; }

    IdleController store_owner(session);
    std::shared_ptr<HLSManifestHandler> handler(new HLSManifestHandler(object_of(MASTER, MASTER_URL), &store_owner, true));
    controller.configure(*handler);
    controller.use(handler);

    check(controller.includes(), "the controller puts the entry point in the stream, which is where a client that joins finds it");
    Round round = take_due(*handler);
    bool times = !round.items.empty();
    for (const auto &[url, item] : round.items) times = times && item.distributionOffset() && *item.distributionOffset() == 700ms;
    check(times, "the times of the configuration reach the handler before it is used");

    const std::string low = ORIGIN + "video/low.m3u8";
    auto playlist = object_of(media_playlist(0, 2, "c", false, 2.0), low);
    check(controller.active(playlist), "an object that the HLS handler fetched is active");
    controller.ingested(playlist);
    round = take_due(*handler);
    check(has(round, ORIGIN + "video/c0.m4s") && has(round, ORIGIN + "video/c1.m4s"),
          "and a media playlist that has been ingested is read by the handler, which then asks for its segments");
    if (has(round, ORIGIN + "video/c0.m4s")) {
        const auto &item = round.items.at(ORIGIN + "video/c0.m4s");
        check(item.cleanUpTime() && *item.cleanUpTime() == 45000ms, "with the clean-up time of the configuration");
    }
}

int main(int argc, char **argv)
{
    for (int i = 1; i < argc; i++) {
        if (std::string(argv[i]) == "--old-behaviour") g_old_behaviour = true;
    }
    ogs_core_initialize();
    initialise_logging();
    ogs_log_install_domain(&__ogs_sbi_domain, "sbi", ogs_core()->log.level);

    HLSManifestHandler::playlistRepetitionRate(5000ms); // so that no application is needed for the configuration
    the_playlist_reader();
    the_handler_for_each_media_type();
    the_master_playlist_and_what_it_refers_to_are_ingested_and_repeated();
    a_live_media_playlist_gives_its_segments_as_it_grows();
    a_playlist_that_has_ended_gives_its_segments_on_its_timeline();
    a_media_playlist_can_be_the_entry_point();
    a_replacement_master_playlist_drops_what_it_no_longer_refers_to();
    without_a_repetition_rate_nothing_comes_round_again();
    the_streaming_controller_serves_an_hls_playlist();

    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
