#ifndef _MBS_TF_HLS_MANIFEST_HANDLER_HH_
#define _MBS_TF_HLS_MANIFEST_HANDLER_HH_
/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: HLS Manifest Handler class
 ******************************************************************************
 * License: 5G-MAG Public License v1
 *
 * For full license terms please see the LICENSE file distributed with this
 * program. If this file is missing then the license can be retrieved from
 * https://drive.google.com/file/d/1cinCiA778IErENZ3JN52VFW-1ffHpx7Z/view
 */
#include <chrono>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <utility>

#include "common.hh"
#include "HLSPlaylist.hh"
#include "ManifestHandler.hh"
#include "ObjectStore.hh"
#include "Open5GSYamlIter.hh"
#include "PullObjectIngester.hh"

MBSTF_NAMESPACE_START

/** The manifest handler of a segment stream whose Application Service Entry Point is an HLS playlist (RFC 8216).
 *
 * The entry point is a master playlist or a media playlist. The handler schedules, for the ingest of the Distribution Session:
 *  - the media playlists, the media initialisation sections and the session data that the entry point refers to, which are ancillary
 *    objects: fetched at once and then sent again at the repetition rate (a live playlist at the rate or its target duration, whichever
 *    is shorter, so that a change reaches the session at the soonest opportunity);
 *  - the media segments of each media playlist, once each: a segment that is listed in a live playlist when it appears, a segment of a
 *    playlist that has ended at its place on the timeline of the playlist, counted from when the playlist was first read.
 *
 * Objects are given the distribution offset to work their availability start time from (and the media segments the clean-up time for
 * their end time): HLS gives no availability times. The ancillary objects are sent again and again and so have no end of availability.
 *
 * A playlist is read when it has been ingested (objectIngested()), so the segments a live playlist adds are found as it is refreshed.
 */
class HLSManifestHandler : public ManifestHandler {
public:
    HLSManifestHandler() = delete;
    HLSManifestHandler(const std::shared_ptr<ObjectStore::Object> &object, ObjectController *controller, bool pull_distribution);
    HLSManifestHandler(const HLSManifestHandler &) = delete;
    HLSManifestHandler(HLSManifestHandler &&) = delete;

    virtual ~HLSManifestHandler();

    HLSManifestHandler &operator=(const HLSManifestHandler &) = delete;
    HLSManifestHandler &operator=(HLSManifestHandler &&) = delete;

    virtual std::pair<ManifestHandler::time_type, ManifestHandler::ingest_list> nextIngestItems() override;
    virtual ManifestHandler::durn_type getDefaultDeadline() override;
    virtual bool update(const std::shared_ptr<ObjectStore::Object> &new_manifest) override;
    virtual void startedFetch(const PullObjectIngester::IngestItem &item) override;
    virtual void objectIngested(const std::shared_ptr<ObjectStore::Object> &object) override;

    /** The configured distribution offset and clean-up time that the objects are given (see the class description).
     *
     * @param distribution_offset An unset offset is an offset of zero.
     * @param clean_up_time An unset clean-up time gives the media segments no end of availability.
     */
    void streamingTimes(const std::optional<std::chrono::milliseconds> &distribution_offset,
                        const std::optional<std::chrono::milliseconds> &clean_up_time);

    virtual std::string nextObjectId();

    static unsigned int factoryPriority() { return 100; };
    static const char *manifestHandlerTypeName();
    virtual const char *manifestHandlerType() const override { return manifestHandlerTypeName(); };
    static bool parseConfiguration(const std::string &section_name, Open5GSYamlIter &iter);
    static void tidyConfiguration();

    /** Set the interval at which the playlists and the ancillary objects are sent again, as mbstf.hlsManifestHandler.playlistRepetitionRate
     *  does; unset leaves it to mbstf.manifestHandler.manifestRepetitionRate and then to the default, and zero is no repetition.
     */
    static void playlistRepetitionRate(const std::optional<std::chrono::milliseconds> &rate);

private:
    enum class Kind { ENTRY_POINT, PLAYLIST, ANCILLARY, SEGMENT };

    /** An object to be ingested: when it is due, and whether it comes round again. */
    struct Entry {
        std::string url;
        Kind kind;
        time_type due;
        bool forceRecache;
        bool keepAfterSend;
        std::optional<std::chrono::milliseconds> repeat;
        std::string issuedUrl; ///< the URL of the item that was last made for the entry, which the object store can give as that of the stored object
    };

    /** What is known of a media playlist that has been read. */
    struct PlaylistState {
        bool read = false;
        bool live = false;
        time_type firstRead;
        std::optional<double> targetDuration;
        std::vector<std::string> segmentUrls;
        std::vector<std::string> initUrls;
    };

    std::string generateUUID();
    /** The interval at which the playlists and the ancillary objects are sent again; none is no repetition. */
    std::optional<std::chrono::milliseconds> repetitionRate() const;
    /* The following are called with m_mutex held. */
    void readEntryPoint(const std::shared_ptr<ObjectStore::Object> &object, const time_type &now);
    void readMediaPlaylist(const std::string &url, const HLSPlaylist &playlist, Kind kind, const time_type &now);
    void schedule(const std::string &url, Kind kind, const time_type &due, bool force_recache, bool keep_after_send,
                  const std::optional<std::chrono::milliseconds> &repeat);
    void reconcile();
    std::optional<std::chrono::milliseconds> refreshInterval(const PlaylistState &state, const std::optional<std::chrono::milliseconds> &rate) const;

    mutable std::recursive_mutex m_mutex;
    std::string m_entryUrl;
    bool m_entryIsMaster;
    std::set<std::string> m_masterPlaylistUrls; ///< the media playlists that the master playlist refers to
    std::set<std::string> m_masterDataUrls;     ///< the session data objects that the master playlist refers to
    std::map<std::string, PlaylistState> m_playlists;
    std::map<std::string, Entry> m_schedule;
    std::set<std::string> m_knownSegments;      ///< the segments that are queued or have been handed to the ingest, while a playlist lists them
    std::optional<std::chrono::milliseconds> m_distributionOffset;
    std::optional<std::chrono::milliseconds> m_cleanUpTime;
};

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
#endif /* _MBS_TF_HLS_MANIFEST_HANDLER_HH_ */
