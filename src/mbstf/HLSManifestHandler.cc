/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: HLS Manifest Handler class
 ******************************************************************************
 * License: 5G-MAG Public License v1
 *
 * For full license terms please see the LICENSE file distributed with this
 * program. If this file is missing then the license can be retrieved from
 * https://drive.google.com/file/d/1cinCiA778IErENZ3JN52VFW-1ffHpx7Z/view
 */
#include <algorithm>
#include <chrono>
#include <list>
#include <memory>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <utility>

#include <uuid/uuid.h>

#include "ogs-app.h"
#include "ogs-sbi.h" // include before "common.hh" to ensure correct logging domain

#include <libmpd++/BaseURL.hh>
#include <libmpd++/URI.hh>

#include "common.hh"
#include "App.hh"
#include "Context.hh"
#include "DistributionSession.hh"
#include "HLSPlaylist.hh"
#include "ManifestHandler.hh"
#include "ManifestHandlerFactory.hh"
#include "ManifestRepetition.hh"
#include "ObjectController.hh"
#include "ObjectManifestHandler.hh"
#include "ObjectStore.hh"
#include "Open5GSYamlIter.hh"
#include "PullObjectIngester.hh"

#include "HLSManifestHandler.hh"

using namespace std::literals::chrono_literals;

LIBMPDPP_NAMESPACE_USING(BaseURL);
LIBMPDPP_NAMESPACE_USING(URI);

MBSTF_NAMESPACE_START

namespace {
static struct {
    std::optional<std::chrono::milliseconds> playlistRepetitionRate = std::nullopt;
} g_config;

/* The shortest interval at which a live playlist is fetched, so that a target duration of nothing is not a request in a loop. */
static constexpr std::chrono::milliseconds kShortestRefresh{500};
/* The interval at which a live playlist whose target duration is not known is fetched. */
static constexpr std::chrono::milliseconds kDefaultRefresh{6000};

std::optional<std::string> resolve_uri(const std::string &base, const std::string &uri)
{
    try {
        return URI(uri).resolveUsingBaseURLs(std::list<BaseURL>{BaseURL(base)}).str();
    } catch (const std::exception &ex) {
        ogs_warn("Ignoring the HLS playlist URI \"%s\" of %s: %s", uri.c_str(), base.c_str(), ex.what());
    }
    return std::nullopt;
}

std::chrono::milliseconds milliseconds_of(double seconds)
{
    return std::chrono::milliseconds(static_cast<long long>(seconds * 1000.0));
}
}

HLSManifestHandler::HLSManifestHandler(const std::shared_ptr<ObjectStore::Object> &object, ObjectController *controller,
                                       bool pull_distribution)
    :ManifestHandler(controller, pull_distribution)
    ,m_mutex()
    ,m_entryUrl()
    ,m_entryIsMaster(false)
    ,m_masterPlaylistUrls()
    ,m_masterDataUrls()
    ,m_playlists()
    ,m_schedule()
    ,m_knownSegments()
    ,m_distributionOffset()
    ,m_cleanUpTime()
{
    std::lock_guard<std::recursive_mutex> lock(m_mutex);
    readEntryPoint(object, std::chrono::system_clock::now());
}

HLSManifestHandler::~HLSManifestHandler()
{
}

void HLSManifestHandler::streamingTimes(const std::optional<std::chrono::milliseconds> &distribution_offset,
                                        const std::optional<std::chrono::milliseconds> &clean_up_time)
{
    std::lock_guard<std::recursive_mutex> lock(m_mutex);
    m_distributionOffset = distribution_offset;
    m_cleanUpTime = clean_up_time;
}

std::pair<ManifestHandler::time_type, ManifestHandler::ingest_list> HLSManifestHandler::nextIngestItems()
{
    ManifestHandler::ingest_list ingest_items;
    const auto now = std::chrono::system_clock::now();

    std::lock_guard<std::recursive_mutex> lock(m_mutex);
    if (m_schedule.empty()) return std::make_pair(ManifestHandler::time_type(), ingest_items);

    /* Everything that is due goes together; when nothing is due yet, whatever is due soonest does. */
    auto fetch_time = std::min_element(m_schedule.begin(), m_schedule.end(), [](const auto &a, const auto &b) {
                                            return a.second.due < b.second.due;
                                        })->second.due;
    if (fetch_time < now) fetch_time = now;

    const auto &object_store = m_controller->objectStore();
    const auto &obj_ingest_base_url = m_controller->distributionSession().getObjectIngestBaseUrl();
    const auto &obj_dist_base_url = m_controller->distributionSession().objectDistributionBaseUrl();
    static const std::string no_acquisition_id;

    for (auto &[url, entry] : m_schedule) {
        if (entry.due > fetch_time) continue;
        std::optional<PullObjectIngester::IngestItem> item;
        const auto existing = object_store->findMetadataByURL(url);
        if (existing) {
            item.emplace(*existing, std::nullopt, entry.forceRecache, entry.keepAfterSend, false);
            /* an object that is fetched again is dated again from the first byte of the new fetch */
            item->availabilityStartTime(std::nullopt).availabilityEndTime(std::nullopt);
        } else {
            item.emplace(nextObjectId(), url, no_acquisition_id, obj_ingest_base_url, obj_dist_base_url, std::nullopt, entry.forceRecache,
                         entry.keepAfterSend, false);
        }
        /* HLS gives no availability times, so an object is dated from its first byte with the configured offset (a segment with the clean-up time too).
           Basis: 3GPP TS 26.517 V19.3.0, clause 6.2.3.5. */
        item->distributionOffset(m_distributionOffset.value_or(0ms));
        if (entry.kind == Kind::SEGMENT) item->cleanUpTime(m_cleanUpTime);
        entry.issuedUrl = item->url();
        ingest_items.push_back(*item);
    }

    return std::make_pair(fetch_time, ingest_items);
}

ManifestHandler::durn_type HLSManifestHandler::getDefaultDeadline()
{
    return 10s;
}

bool HLSManifestHandler::update(const std::shared_ptr<ObjectStore::Object> &new_manifest)
{
    // Process the new entry point and see what has changed, throw an exception if the object is not understood
    {
        std::lock_guard<std::recursive_mutex> lock(m_mutex);
        readEntryPoint(new_manifest, std::chrono::system_clock::now());
    }

    ObjectManifestHandler::ObjectManifestChangeEvent evt;
    sendEventSynchronous(evt);

    return true; // update completed successfully
}

void HLSManifestHandler::startedFetch(const PullObjectIngester::IngestItem &item)
{
    const auto now = std::chrono::system_clock::now();
    std::lock_guard<std::recursive_mutex> lock(m_mutex);
    for (auto it = m_schedule.begin(); it != m_schedule.end(); ++it) {
        if (it->second.url != item.url() && it->second.issuedUrl != item.url()) continue;
        if (it->second.repeat) {
            it->second.due = now + *it->second.repeat;
        } else {
            m_schedule.erase(it);
        }
        return;
    }
}

void HLSManifestHandler::objectIngested(const std::shared_ptr<ObjectStore::Object> &object)
{
    if (!object) return;
    bool changed = false;
    {
        std::lock_guard<std::recursive_mutex> lock(m_mutex);
        std::string key;
        for (const std::string &url : {object->second.getOriginalUrl(), object->second.getFetchedUrl()}) {
            if (m_masterPlaylistUrls.contains(url)) { key = url; break; }
        }
        if (key.empty()) return; /* not a media playlist of the master playlist (the entry point has update()) */

        try {
            const auto playlist = HLSPlaylist::parse(std::string(reinterpret_cast<const char*>(object->first.data()), object->first.size()));
            if (playlist.isMaster()) {
                ogs_warn("The media playlist %s is a master playlist, it is not read", key.c_str());
                return;
            }
            readMediaPlaylist(key, playlist, Kind::PLAYLIST, std::chrono::system_clock::now());
            reconcile();
            changed = true;
        } catch (const std::invalid_argument &ex) {
            ogs_warn("The media playlist %s is not read: %s", key.c_str(), ex.what());
        }
    }
    if (changed) {
        ObjectManifestHandler::ObjectManifestChangeEvent evt;
        sendEventSynchronous(evt);
    }
}

std::string HLSManifestHandler::nextObjectId()
{
    return generateUUID();
}

std::string HLSManifestHandler::generateUUID()
{
    uuid_t uuid;
    uuid_generate_random(uuid);
    char uuid_str[37];
    uuid_unparse(uuid, uuid_str);
    return std::string(uuid_str);
}

std::optional<std::chrono::milliseconds> HLSManifestHandler::repetitionRate() const
{
    std::optional<std::chrono::milliseconds> streaming_rate;
    if (!g_config.playlistRepetitionRate) {
        auto &context = App::self().context();
        if (context && context->manifestGlobals.manifestRepetitionRate) {
            streaming_rate = context->manifestGlobals.manifestRepetitionRate;
        }
    }
    const auto rate = manifestRepetitionRate(g_config.playlistRepetitionRate, streaming_rate);
    if (rate.count() <= 0) return std::nullopt;
    return rate;
}

/* private: */

void HLSManifestHandler::readEntryPoint(const std::shared_ptr<ObjectStore::Object> &object, const time_type &now)
{
    /* Read before anything is changed, so that an object that is not a playlist leaves the handler as it was. */
    const auto playlist = HLSPlaylist::parse(std::string(reinterpret_cast<const char*>(object->first.data()), object->first.size()));
    m_entryUrl = object->second.getFetchedUrl();
    if (m_entryUrl.empty()) m_entryUrl = object->second.getOriginalUrl();
    const auto rate = repetitionRate();

    if (playlist.isMaster()) {
        m_entryIsMaster = true;
        std::set<std::string> media_playlists, data;
        for (const auto &uri : playlist.mediaPlaylistUris()) {
            const auto resolved = resolve_uri(m_entryUrl, uri);
            if (resolved) media_playlists.insert(*resolved);
        }
        for (const auto &uri : playlist.sessionDataUris()) {
            const auto resolved = resolve_uri(m_entryUrl, uri);
            if (resolved) data.insert(*resolved);
        }
        m_masterPlaylistUrls = media_playlists;
        m_masterDataUrls = data;
        /* The ancillary objects of the entry point are ingested and sent again at the repetition rate.
           Basis: 3GPP TS 26.502 V19.6.0, clause 6.1. */
        for (const auto &url : media_playlists) {
            if (!m_schedule.contains(url)) schedule(url, Kind::PLAYLIST, now, false, true, rate);
        }
        for (const auto &url : data) {
            if (!m_schedule.contains(url)) schedule(url, Kind::ANCILLARY, now, false, true, rate);
        }
        /* the entry point itself comes round again */
        if (rate) {
            schedule(m_entryUrl, Kind::ENTRY_POINT, now + *rate, false, true, rate);
            m_schedule[m_entryUrl].due = now + *rate;
        } else {
            m_schedule.erase(m_entryUrl);
        }
    } else {
        /* the entry point is a media playlist */
        m_entryIsMaster = false;
        m_masterPlaylistUrls.clear();
        m_masterDataUrls.clear();
        readMediaPlaylist(m_entryUrl, playlist, Kind::ENTRY_POINT, now);
    }
    reconcile();
}

void HLSManifestHandler::readMediaPlaylist(const std::string &url, const HLSPlaylist &playlist, Kind kind, const time_type &now)
{
    const auto rate = repetitionRate();
    PlaylistState &state = m_playlists[url];
    if (!state.read) {
        state.read = true;
        state.firstRead = now;
    }
    state.live = !playlist.ended();
    state.targetDuration = playlist.targetDuration();
    state.segmentUrls.clear();
    state.initUrls.clear();

    for (const auto &uri : playlist.initSegmentUris()) {
        const auto resolved = resolve_uri(url, uri);
        if (!resolved) continue;
        state.initUrls.push_back(*resolved);
        if (!m_schedule.contains(*resolved)) schedule(*resolved, Kind::ANCILLARY, now, false, true, rate);
    }

    /* A media segment is sent once, when it is due on the timeline of its playlist (a live playlist adds them as it grows).
       Basis: 3GPP TS 26.502 V19.6.0, clause B.2.1. */
    double elapsed = 0.0;
    for (const auto &segment : playlist.segments()) {
        const auto resolved = resolve_uri(url, segment.uri);
        if (resolved) {
            state.segmentUrls.push_back(*resolved);
            if (!m_knownSegments.contains(*resolved)) {
                const time_type due = state.live ? now : state.firstRead + std::chrono::duration_cast<time_type::duration>(milliseconds_of(elapsed));
                schedule(*resolved, Kind::SEGMENT, due, false, false, std::nullopt);
                m_knownSegments.insert(*resolved);
            }
        }
        elapsed += segment.duration;
    }

    /* the playlist itself: a live one is fetched again as it grows, and any one is sent again at the repetition rate */
    const auto interval = refreshInterval(state, rate);
    auto it = m_schedule.find(url);
    if (interval) {
        if (it == m_schedule.end()) {
            schedule(url, kind, now + *interval, state.live, true, interval);
        } else {
            it->second.repeat = interval;
            it->second.forceRecache = state.live;
            it->second.due = std::min(it->second.due, now + *interval);
        }
    } else if (it != m_schedule.end()) {
        it->second.repeat = std::nullopt;
    }
}

void HLSManifestHandler::schedule(const std::string &url, Kind kind, const time_type &due, bool force_recache, bool keep_after_send,
                                  const std::optional<std::chrono::milliseconds> &repeat)
{
    auto it = m_schedule.find(url);
    if (it == m_schedule.end()) {
        m_schedule.emplace(url, Entry{url, kind, due, force_recache, keep_after_send, repeat, std::string()});
    } else {
        it->second.kind = kind;
        it->second.forceRecache = force_recache;
        it->second.keepAfterSend = keep_after_send;
        it->second.repeat = repeat;
    }
}

void HLSManifestHandler::reconcile()
{
    /* Playlists and data that the master playlist no longer refers to are dropped, with what they brought. */
    for (auto it = m_playlists.begin(); it != m_playlists.end();) {
        if (!m_masterPlaylistUrls.contains(it->first) && it->first != m_entryUrl) {
            it = m_playlists.erase(it);
        } else {
            ++it;
        }
    }

    std::set<std::string> segments, ancillary;
    for (const auto &[url, state] : m_playlists) {
        segments.insert(state.segmentUrls.begin(), state.segmentUrls.end());
        ancillary.insert(state.initUrls.begin(), state.initUrls.end());
    }
    ancillary.insert(m_masterDataUrls.begin(), m_masterDataUrls.end());

    for (auto it = m_knownSegments.begin(); it != m_knownSegments.end();) {
        if (!segments.contains(*it)) {
            it = m_knownSegments.erase(it);
        } else {
            ++it;
        }
    }
    for (auto it = m_schedule.begin(); it != m_schedule.end();) {
        bool keep = true;
        switch (it->second.kind) {
        case Kind::SEGMENT:
            keep = segments.contains(it->first);
            break;
        case Kind::ANCILLARY:
            keep = ancillary.contains(it->first);
            break;
        case Kind::PLAYLIST:
            keep = m_masterPlaylistUrls.contains(it->first);
            break;
        case Kind::ENTRY_POINT:
            break;
        }
        if (keep) {
            ++it;
        } else {
            it = m_schedule.erase(it);
        }
    }
}

std::optional<std::chrono::milliseconds> HLSManifestHandler::refreshInterval(const PlaylistState &state,
                                                                             const std::optional<std::chrono::milliseconds> &rate) const
{
    if (!state.live) return rate;
    /* A live playlist is fetched about once per target duration (or per repetition, if shorter) to find the segments that it has added.
       Basis: 3GPP TS 26.517 V19.3.0, clause 6.2.3.5. */
    std::chrono::milliseconds interval = state.targetDuration ? milliseconds_of(*state.targetDuration) : kDefaultRefresh;
    if (rate && *rate < interval) interval = *rate;
    if (interval < kShortestRefresh) interval = kShortestRefresh;
    return interval;
}

/* ManifestHandler registration and configuration */

const char *HLSManifestHandler::manifestHandlerTypeName()
{
    static const char *const type = "HLS playlist";
    return type;
}

bool HLSManifestHandler::parseConfiguration(const std::string &section_name, Open5GSYamlIter &iter)
{
    if (section_name == "hlsManifestHandler") {
        Open5GSYamlIter hls_iter(iter);
        while (hls_iter.next()) {
            std::string hls_key(hls_iter.key());
            if (hls_key == "playlistRepetitionRate") {
                Open5GSYamlIter rep_rate_iter(hls_iter);
                if (rep_rate_iter.type() == YAML_SCALAR_NODE) {
                    try {
                        g_config.playlistRepetitionRate = Context::parseDuration(rep_rate_iter.value());
                    } catch (std::out_of_range &ex) {
                        throw std::out_of_range(std::format("Bad configuration data type for mbstf.hlsManifestHandler.playlistRepetitionRate: {}", ex.what()));
                    }
                } else {
                    throw std::out_of_range("Bad data type in configuration at mbstf.hlsManifestHandler.playlistRepetitionRate");
                }
            } else {
                ogs_warn("Unknown key `mbstf.hlsManifestHandler.%s` in configuration", hls_key.c_str());
            }
        }
        return true;
    }
    return false;
}

void HLSManifestHandler::playlistRepetitionRate(const std::optional<std::chrono::milliseconds> &rate)
{
    g_config.playlistRepetitionRate = rate;
}

void HLSManifestHandler::tidyConfiguration()
{
    g_config.playlistRepetitionRate = std::nullopt;
}

/* The media types that an HLS playlist is served with (RFC 8216 clause 4: application/vnd.apple.mpegurl, or audio/mpegurl as it was before). */
static bool g_registered1 = ManifestHandlerFactory::registerManifestHandler("application/vnd.apple.mpegurl", new ManifestHandlerConstructorClass<HLSManifestHandler>(), SUITABLE_FOR_STREAMING);
static bool g_registered2 = ManifestHandlerFactory::registerManifestHandler("application/x-mpegurl", new ManifestHandlerConstructorClass<HLSManifestHandler>(), SUITABLE_FOR_STREAMING);
static bool g_registered3 = ManifestHandlerFactory::registerManifestHandler("audio/mpegurl", new ManifestHandlerConstructorClass<HLSManifestHandler>(), SUITABLE_FOR_STREAMING);
static bool g_registered4 = ManifestHandlerFactory::registerManifestHandler("audio/x-mpegurl", new ManifestHandlerConstructorClass<HLSManifestHandler>(), SUITABLE_FOR_STREAMING);

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
