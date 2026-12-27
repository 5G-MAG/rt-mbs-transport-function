/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: DASH Manifest Handler class
 ******************************************************************************
 * Copyright: (C)2025 British Broadcasting Corporation
 * Author(s): Dev Audsin <dev.audsin@bbc.co.uk>
 * License: 5G-MAG Public License v1
 *
 * For full license terms please see the LICENSE file distributed with this
 * program. If this file is missing then the license can be retrieved from
 * https://drive.google.com/file/d/1cinCiA778IErENZ3JN52VFW-1ffHpx7Z/view
 */
#include <algorithm>
#include <chrono>
#include <cstring>
#include <exception>
#include <iostream>
#include <list>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <set>
#include <string>
#include <thread>
#include <utility>

#include <uuid/uuid.h>

#include <libmpd++/SegmentAvailability.hh>

#include "ogs-app.h"
#include "ogs-sbi.h" // include before "common.hh" to ensure correct logging domain

#include "common.hh"
#include "App.hh"
#include "Context.hh"
#include "DistributionSession.hh"
#include "ManifestHandler.hh"
#include "ManifestHandlerFactory.hh"
#include "MimeContentType.hh"
#include "ObjectController.hh"
#include "ObjectStore.hh"
#include "Open5GSYamlIter.hh"
#include "PullObjectIngester.hh"

#include "ManifestRepetition.hh"

#include "DASHManifestHandler.hh"

using namespace std::literals::chrono_literals;

LIBMPDPP_NAMESPACE_USING_ALL;

MBSTF_NAMESPACE_START

namespace {
static struct {
    std::optional<std::chrono::milliseconds> mpdRepetitionRate = std::nullopt;
    bool compressMpd = false;
} g_config;

static void __tidy_config() {
    g_config.mpdRepetitionRate = std::nullopt;
    g_config.compressMpd = false;
}

static std::chrono::milliseconds __get_repetition_rate() {
    std::optional<std::chrono::milliseconds> streaming_rate;
    try {
        auto &context = App::self().context();
        if (context && context->manifestGlobals.manifestRepetitionRate) {
            streaming_rate = context->manifestGlobals.manifestRepetitionRate;
        }
    } catch (const std::runtime_error &) {
        /* no application, so no streaming options either: the handler's own rate and then the default apply */
    }
    return manifestRepetitionRate(g_config.mpdRepetitionRate, streaming_rate);
}

static bool __set_repetition_rate(const std::string &value) {
    try {
        g_config.mpdRepetitionRate = Context::parseDuration(value);
    } catch (std::out_of_range &ex) {
        return false;
    }
    return true;
}

static bool __get_compress_mpd() {
    return g_config.compressMpd;
}

static bool __set_compress_mpd(bool compress_mpd) {
    g_config.compressMpd = compress_mpd;
    return true;
}
}

using time_type = std::chrono::system_clock::time_point;

static LIBMPDPP_NAMESPACE_CLASS(MPD) ingest_manifest(const std::shared_ptr<ObjectStore::Object> &new_manifest);

DASHManifestHandler::DASHManifestHandler(const std::shared_ptr<ObjectStore::Object> &object, ObjectController *controller, bool pull_distribution)
    :ManifestHandler(controller, pull_distribution)
    ,m_mpdMutex()
    ,m_mpd(ingest_manifest(object))
    ,m_manifest(object)
    ,m_refreshMpd(false)
    ,m_distributionOffset()
    ,m_cleanUpTime()
{
    addMPDRefreshToExtraPullObjects();

    ogs_debug("Extra Objects to pull: %zu", m_extraPullObjects.size());
    for (auto &is : m_extraPullObjects) {
      std::ostringstream oss;
      oss << is;
      ogs_debug("    %s", oss.str().c_str());
    }
}

DASHManifestHandler::~DASHManifestHandler()
{
    m_mpd.presentationType(MPD::STATIC);
    m_mpd.minimumUpdatePeriod(std::nullopt); // no more updates
}

void DASHManifestHandler::streamingTimes(const std::optional<std::chrono::milliseconds> &distribution_offset,
                                         const std::optional<std::chrono::milliseconds> &clean_up_time)
{
    std::lock_guard<std::recursive_mutex> guard(m_mpdMutex);
    m_distributionOffset = distribution_offset;
    m_cleanUpTime = clean_up_time;
}

std::pair<ManifestHandler::time_type, ManifestHandler::ingest_list> DASHManifestHandler::nextIngestItems()
{
    std::list<PullObjectIngester::IngestItem> ingest_items;
    static const std::string empty;
    auto current_time = std::chrono::system_clock::now();
    std::optional<std::chrono::system_clock::time_point> time_to_update;
    /* The manifest's own URL, so the two comparisons below can recognise the MPD-refresh entry
       addMPDRefreshToExtraPullObjects() adds to m_extraPullObjects from the same value. Left empty,
       both comparisons test against "" and m_refreshMpd is never set, so a re-fetched MPD is
       ingested without the handler being told its own manifest changed. */
    std::string manifest_url;
    std::optional<std::chrono::milliseconds> distribution_offset;
    std::optional<std::chrono::milliseconds> clean_up_time;
    {
        /* m_manifest is replaced by update() on another thread, under this mutex. */
        std::lock_guard<std::recursive_mutex> guard(m_mpdMutex);
        if (m_manifest) manifest_url = m_manifest->second.getFetchedUrl();
        distribution_offset = m_distributionOffset;
        clean_up_time = m_cleanUpTime;
    }
    time_type fetch_time;

    /* The times of the MPD are the base of the configured ones: an object is dated from its first byte, or from its time in the MPD if that is later,
       with the distribution offset, and a media segment, which is sent once, is given its end of availability by the clean-up time from its first byte.
       The MPD and the initialisation segments are sent again and again, so they are not to end. Unset settings leave the times of the MPD.
       Basis: 3GPP TS 26.517 V19.3.0, clause 6.2.3.5. */
    auto dateIngestItem = [&](PullObjectIngester::IngestItem &item, bool sent_again) {
        item.distributionOffset(distribution_offset);
        if (!sent_again) item.cleanUpTime(clean_up_time);
    };

    std::list<SegmentEntry> media_segments;
    {
        std::lock_guard<std::recursive_mutex> guard(m_mpdMutex);
        media_segments = std::move(augmentSegmentAvailabilityList(m_mpd.selectedSegmentAvailability(), false, false, false));
    }
    /* A live MPD lists a segment for the whole of its availability window, which tells a unicast client
       it may still fetch that segment. It does not mean the segment still needs transmitting. Without
       this filter the same segment is emitted on every pass until its window closes, and because
       OBJECT_STREAMING removes an object from the ObjectStore once sent, findMetadataByURL() below
       misses on each pass and builds a fresh object, which the packager then sends under a fresh TOI.
       A receiver cannot combine symbols across TOIs, so those copies are not redundancy: each is a
       separate incomplete object, and together they crowd out the bandwidth the first copy needed.
       Measured before this filter: 4.0 TOIs per object on average and up to 15. */
    pruneSentSegments(media_segments);
    media_segments.remove_if([this](const SegmentEntry &seg) {
            try {
                return m_sentSegmentUrls.find(seg.segmentURL()) != m_sentSegmentUrls.end();
            } catch (std::domain_error&) {
                return false; /* leave a malformed URL to the existing handling further down */
            }
        });

    /* Only segments the MPD itself advertises are suppressed on a later pass. The entries appended
       from m_extraPullObjects below -- the MPD refresh and the initialisation segments -- are meant to
       repeat, and are deliberately not recorded. */
    std::set<std::string> media_segment_urls;
    for (const auto &seg : media_segments) {
        try {
            media_segment_urls.insert(seg.segmentURL());
        } catch (std::domain_error&) {
        }
    }

    {
        /* addMPDRefreshToExtraPullObjects() replaces this list from the thread that ingests a new
           manifest; reading it unlocked here walked list nodes that thread had just freed. */
        std::lock_guard<std::recursive_mutex> guard(m_mpdMutex);
        media_segments.insert(media_segments.end(), m_extraPullObjects.begin(), m_extraPullObjects.end());
    }
    for (auto &ms: media_segments) {
        if(ms.availabilityStartTime() < current_time)
            ms.availabilityStartTime(current_time);
    }
    ogs_debug("MEDIA SEGS: %zu", media_segments.size());
    for (auto &sa : media_segments) {
      std::ostringstream oss;
      oss << sa;
      ogs_debug("    %s", oss.str().c_str());
    }

    if(!media_segments.empty()) {

        media_segments.sort();

        ogs_debug("AVAILABLE SEGS: SORTED  %zu", media_segments.size());
        for (auto &seg : media_segments) {
            std::ostringstream oss;
            oss << seg;
            ogs_debug("    %s", oss.str().c_str());
        }

        auto first_media_segment = media_segments.front();
        fetch_time = first_media_segment.availabilityStartTime();
        auto segment_url = first_media_segment.segmentURL();

        // Find existing object in the ObjectStore for same URL
        const auto &object_store = m_controller->objectStore();
        const auto &obj_ingest_base_url = m_controller->distributionSession().getObjectIngestBaseUrl();
        const auto &obj_dist_base_url = m_controller->distributionSession().objectDistributionBaseUrl();
        auto existing_obj = object_store->findMetadataByURL(segment_url);

        if (existing_obj) {
            ingest_items.emplace_back(*existing_obj, first_media_segment.availabilityEndTime(), first_media_segment.forceRecache(), first_media_segment.keepAfterSend(), first_media_segment.compressEntry());
        } else {
            ingest_items.emplace_back(nextObjectId(), first_media_segment.segmentURL(), empty, obj_ingest_base_url,
                                      obj_dist_base_url, first_media_segment.availabilityEndTime(), first_media_segment.forceRecache(), first_media_segment.keepAfterSend(), first_media_segment.compressEntry());
        }
        // TS 26.517 V18.6.0 clause 6.2.3.5 requires these two to be maintained per object. The
        // manifest is the only place they are known, and the availability end time is separately the
        // item's fetch deadline above, so it is passed twice for two different purposes.
        ingest_items.back().availabilityStartTime(first_media_segment.availabilityStartTime())
                           .availabilityEndTime(first_media_segment.availabilityEndTime());
        dateIngestItem(ingest_items.back(), first_media_segment.keepAfterSend());
        removeExtraPullObjectsEntry(first_media_segment);
        if (media_segment_urls.find(segment_url) != media_segment_urls.end()) m_sentSegmentUrls.insert(segment_url);

        try {
            if (first_media_segment.segmentURL() == manifest_url) m_refreshMpd = true;
        } catch (std::domain_error &err) {
            ogs_error("Invalid Segment URL: %s", err.what());
            throw;
        }
        auto it = media_segments.begin();
        // Iterate from second element to find ones with the same availabilityStartTime() as the first and add them to result.
        for ( ++it; it != media_segments.end(); ++it ) {
            if (it->availabilityStartTime() != fetch_time) break;
            segment_url = it->segmentURL();
            existing_obj = object_store->findMetadataByURL(segment_url);
            removeExtraPullObjectsEntry(*it);
            if (media_segment_urls.find(segment_url) != media_segment_urls.end()) m_sentSegmentUrls.insert(segment_url);
            if (existing_obj) {
                ingest_items.emplace_back(*existing_obj, it->availabilityEndTime(), it->forceRecache(), it->keepAfterSend(), it->compressEntry());
            } else {
                ingest_items.emplace_back(nextObjectId(), segment_url, empty, obj_ingest_base_url, obj_dist_base_url,
                                          it->availabilityEndTime(), it->forceRecache(), it->keepAfterSend(), it->compressEntry());
            }
            ingest_items.back().availabilityStartTime(it->availabilityStartTime())
                               .availabilityEndTime(it->availabilityEndTime());
            dateIngestItem(ingest_items.back(), it->keepAfterSend());
            if (it->segmentURL() == manifest_url) m_refreshMpd = true;
        }
    }

    return std::make_pair(fetch_time, ingest_items);
}

void DASHManifestHandler::pruneSentSegments(const std::list<SegmentEntry> &current_segments)
{
    /* Bounds m_sentSegmentUrls by the manifest itself: a segment the MPD no longer advertises can no
       longer be re-emitted by the filter above, so remembering it serves nothing. Without this the set
       grows for the lifetime of a live session. */
    if (m_sentSegmentUrls.empty()) return;
    std::set<std::string> still_listed;
    for (const auto &seg : current_segments) {
        try {
            still_listed.insert(seg.segmentURL());
        } catch (std::domain_error&) {
        }
    }
    for (auto it = m_sentSegmentUrls.begin(); it != m_sentSegmentUrls.end();) {
        if (still_listed.find(*it) == still_listed.end()) {
            it = m_sentSegmentUrls.erase(it);
        } else {
            ++it;
        }
    }
}

void DASHManifestHandler::addMPDRefreshToExtraPullObjects()
{
    std::lock_guard<std::recursive_mutex> guard(m_mpdMutex);

    m_mpd.selectAllRepresentations();
    //SelectedInitialistionSegments(): For everything init segments in the list schedule an ingester.
    m_extraPullObjects = std::move(augmentSegmentAvailabilityList(m_mpd.selectedInitializationSegments(), false, true, false));

    std::chrono::system_clock::time_point resend_at;
    bool force_recache = false;

    auto repetition_rate = __get_repetition_rate();
    if (repetition_rate.count() > 0) {
        auto resend_base_time = m_manifest->second.lastSent();
        if (resend_base_time.time_since_epoch().count() == 0) {
            // Use last received time if we don't have a record of the last send time
            resend_base_time = m_manifest->second.receivedTime();
        }
        resend_at = resend_base_time + repetition_rate;
    }
    if (m_pullDistribution && m_mpd.hasMinimumUpdatePeriod()) {
        auto min_update_time = m_manifest->second.receivedTime() + m_mpd.minimumUpdatePeriod().value();
        if (resend_at.time_since_epoch().count() == 0 || min_update_time < resend_at) {
            resend_at = min_update_time;
            force_recache = true; // always force update fetch at update period
        }
    }
    if (resend_at.time_since_epoch().count() != 0) {
        m_extraPullObjects.emplace_back(resend_at, 0s, m_manifest->second.getFetchedUrl(),
                                        m_mpd.availabilityEndTime(), force_recache, true, __get_compress_mpd());
    }
}

void DASHManifestHandler::removeExtraPullObjectsEntry(const DASHManifestHandler::SegmentEntry &segment)
{
    std::lock_guard<std::recursive_mutex> guard(m_mpdMutex);
    m_extraPullObjects.remove_if([&segment](const SegmentEntry &item){ return item.segmentURL() == segment.segmentURL(); });
}

std::string DASHManifestHandler::nextObjectId()
{
    return generateUUID();
}

std::string DASHManifestHandler::generateUUID() {
    uuid_t uuid;
    uuid_generate_random(uuid);
    char uuid_str[37];
    uuid_unparse(uuid, uuid_str);
    return std::string(uuid_str);
}

ManifestHandler::durn_type DASHManifestHandler::getDefaultDeadline()
{
    // TODO: get the segment length from the DASH MPD
    return 4s;
}

bool DASHManifestHandler::update(const std::shared_ptr<ObjectStore::Object> &new_manifest)
{
    // Process the new MPD and see what has changed, throw an exception of the Object is not understood or invalid

    auto new_mpd = ingest_manifest(new_manifest);
    {
        std::lock_guard<std::recursive_mutex> guard(m_mpdMutex);
        m_refreshMpd = false;
        if (m_mpd != new_mpd) {
            ogs_debug("New MPD update, changing MPD");
            m_mpd = new_mpd;
            m_manifest = new_manifest;
        }
    }
    addMPDRefreshToExtraPullObjects();

    return true; // update completed successfully
}

bool DASHManifestHandler::parseConfiguration(const std::string &section_name, Open5GSYamlIter &iter)
{
    if (section_name == "dashManifestHandler") {
        Open5GSYamlIter dash_iter(iter);
        while (dash_iter.next()) {
            std::string dash_key(dash_iter.key());
            if (dash_key == "compressMPDOnSend") {
                Open5GSYamlIter dash_compress_iter(dash_iter);
                if (dash_compress_iter.type() == YAML_SCALAR_NODE) {
                    __set_compress_mpd(dash_compress_iter.valueBool());
                } else {
                    throw std::out_of_range("Bad data type in configuration at mbstf.dashManifestHandler.compressMPDOnSend");
                }
            } else if (dash_key == "mpdRepetitionRate") {
                Open5GSYamlIter dash_rep_rate_iter(dash_iter);
                if (dash_rep_rate_iter.type() == YAML_SCALAR_NODE) {
                    __set_repetition_rate(dash_rep_rate_iter.value());
                } else {
                    throw std::out_of_range("Bad data type in configuration at mbstf.dashManifestHandler.mpdRepetitionRate");
                }
            } else {
                ogs_warn("Unknown key `mbstf.dashManifestHandler.%s` in configuration", dash_key.c_str());
            }
        }
        return true;
    }
    return false;
}

void DASHManifestHandler::tidyConfiguration()
{
    __tidy_config();
}

bool DASHManifestHandler::compressManifestOnSend() const
{
    return __get_compress_mpd();
}

std::list<DASHManifestHandler::SegmentEntry> DASHManifestHandler::augmentSegmentAvailabilityList(
                                                        std::list<LIBMPDPP_NAMESPACE_CLASS(SegmentAvailability)> &&segments,
                                                        bool force_recache, bool keep_after_send, bool compress_entry)
{
    std::list<SegmentEntry> result;
    while (!segments.empty()) {
        auto &seg = segments.front();
        result.emplace_back(std::move(seg), force_recache, keep_after_send, compress_entry);
        segments.pop_front();
    }
    return result;
}

/********** DASHManifestHandler::SegmentEntry ************/
DASHManifestHandler::SegmentEntry::SegmentEntry()
    :LIBMPDPP_NAMESPACE_CLASS(SegmentAvailability)()
    ,m_forceRecache(false)
    ,m_keepAfterSend(false)
    ,m_compressFile(false)
{
}

DASHManifestHandler::SegmentEntry::SegmentEntry(const DASHManifestHandler::SegmentEntry &other)
    :LIBMPDPP_NAMESPACE_CLASS(SegmentAvailability)(other)
    ,m_forceRecache(other.m_forceRecache)
    ,m_keepAfterSend(other.m_keepAfterSend)
    ,m_compressFile(other.m_compressFile)
{
}

DASHManifestHandler::SegmentEntry::SegmentEntry(DASHManifestHandler::SegmentEntry &&other)
    :LIBMPDPP_NAMESPACE_CLASS(SegmentAvailability)(std::move(other))
    ,m_forceRecache(other.m_forceRecache)
    ,m_keepAfterSend(other.m_keepAfterSend)
    ,m_compressFile(other.m_compressFile)
{
}

DASHManifestHandler::SegmentEntry::SegmentEntry(const LIBMPDPP_NAMESPACE_CLASS(SegmentAvailability) &seg_avail, bool force_recache,
                                                bool keep_after_send, bool compress_entry)
    :LIBMPDPP_NAMESPACE_CLASS(SegmentAvailability)(seg_avail)
    ,m_forceRecache(force_recache)
    ,m_keepAfterSend(keep_after_send)
    ,m_compressFile(compress_entry)
{
}

DASHManifestHandler::SegmentEntry::SegmentEntry(LIBMPDPP_NAMESPACE_CLASS(SegmentAvailability) &&seg_avail, bool force_recache,
                                                bool keep_after_send, bool compress_entry)
    :LIBMPDPP_NAMESPACE_CLASS(SegmentAvailability)(std::move(seg_avail))
    ,m_forceRecache(force_recache)
    ,m_keepAfterSend(keep_after_send)
    ,m_compressFile(compress_entry)
{
}

DASHManifestHandler::SegmentEntry::SegmentEntry(
                                const LIBMPDPP_NAMESPACE_CLASS(SegmentAvailability::time_type) &availability_start,
                                const LIBMPDPP_NAMESPACE_CLASS(SegmentAvailability::duration_type) &segment_length,
                                const LIBMPDPP_NAMESPACE_CLASS(URI) &segment_url,
                                const std::optional<LIBMPDPP_NAMESPACE_CLASS(SegmentAvailability::time_type)> &availability_end,
                                bool force_recache, bool keep_after_send, bool compress_entry)
    :LIBMPDPP_NAMESPACE_CLASS(SegmentAvailability)(availability_start, segment_length, segment_url, availability_end)
    ,m_forceRecache(force_recache)
    ,m_keepAfterSend(keep_after_send)
    ,m_compressFile(compress_entry)
{
}

DASHManifestHandler::SegmentEntry &DASHManifestHandler::SegmentEntry::operator=(const DASHManifestHandler::SegmentEntry &other) {
    LIBMPDPP_NAMESPACE_CLASS(SegmentAvailability::operator=)(other);
    m_forceRecache = other.m_forceRecache;
    m_keepAfterSend = other.m_keepAfterSend;
    m_compressFile = other.m_compressFile;
    return *this;
}

DASHManifestHandler::SegmentEntry &DASHManifestHandler::SegmentEntry::operator=(DASHManifestHandler::SegmentEntry &&other) {
    LIBMPDPP_NAMESPACE_CLASS(SegmentAvailability::operator=)(std::move(other));
    m_forceRecache = other.m_forceRecache;
    m_keepAfterSend = other.m_keepAfterSend;
    m_compressFile = other.m_compressFile;
    return *this;
}

const char *DASHManifestHandler::manifestHandlerTypeName()
{
    static const char *const type = "DASH MPD";
    return type;
}

static bool g_registered = ManifestHandlerFactory::registerManifestHandler("application/dash+xml", new ManifestHandlerConstructorClass<DASHManifestHandler>(), SUITABLE_FOR_STREAMING);

static LIBMPDPP_NAMESPACE_CLASS(MPD) ingest_manifest(const std::shared_ptr<ObjectStore::Object> &new_manifest)
{
    static const MimeContentType expected_type("application/dash+xml");
    if (expected_type != MimeContentType(new_manifest->second.mediaType())){
         throw std::invalid_argument("Does not look like a DASH Manifest as the media type is invalid. Expected media type: application/dash+xml");
    }
    return LIBMPDPP_NAMESPACE_CLASS(MPD) (new_manifest->first, new_manifest->second.getFetchedUrl());
}

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
