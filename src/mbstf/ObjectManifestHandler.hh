#ifndef _MBS_TF_OBJECT_MANIFEST_HANDLER_HH_
#define _MBS_TF_OBJECT_MANIFEST_HANDLER_HH_
/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: Object Manifest Handler class
 ******************************************************************************
 * Copyright: (C)2026 British Broadcasting Corporation
 * Author(s): David Waring <david.waring2@bbc.co.uk>
 * License: 5G-MAG Public License v1
 *
 * For full license terms please see the LICENSE file distributed with this
 * program. If this file is missing then the license can be retrieved from
 * https://drive.google.com/file/d/1cinCiA778IErENZ3JN52VFW-1ffHpx7Z/view
 */
#include <chrono>
#include <cstdint>
#include <list>
#include <optional>
#include <string>
#include <set>
#include <thread>
#include <utility>

#include "common.hh"
#include "Event.hh"
#include "ManifestHandler.hh"
#include "ObjectStore.hh"
#include "Open5GSYamlIter.hh"
#include "PullObjectIngester.hh"
#include "SubscriptionService.hh"
#include "openapi/model/ObjectManifest.h"

MBSTF_NAMESPACE_START

class ObjectManifestHandler : public ManifestHandler {
public:
    using datetime_type = std::chrono::system_clock::time_point;

    class ObjectManifestChangeEvent : public Event {
    public:
        static constexpr const char *event_name = "ObjectManifestChange";

        ObjectManifestChangeEvent() : Event(event_name) {};
        ObjectManifestChangeEvent(const ObjectManifestChangeEvent &other) : Event(other) {};
        ObjectManifestChangeEvent(ObjectManifestChangeEvent &&other) : Event(std::move(other)) {};

        virtual ~ObjectManifestChangeEvent() {};

        virtual Event clone() const { return ObjectManifestChangeEvent(); };
        virtual Event *newClone() const { return new ObjectManifestChangeEvent; };
        virtual std::string reprString() const { return "ObjectManifestChangeEvent()"; };
    };

    ObjectManifestHandler() = delete;
    ObjectManifestHandler(const std::shared_ptr<ObjectStore::Object> &object, ObjectController *controller, bool pull_distribution);
    ObjectManifestHandler(const ObjectManifestHandler &) = delete;
    ObjectManifestHandler(ObjectManifestHandler &&) = delete;

    virtual ~ObjectManifestHandler();

    ObjectManifestHandler &operator=(const ObjectManifestHandler &) = delete;
    ObjectManifestHandler &operator=(ObjectManifestHandler &&) = delete;

    virtual std::pair<ManifestHandler::time_type, ManifestHandler::ingest_list> nextIngestItems();
    virtual ManifestHandler::durn_type getDefaultDeadline();
    virtual bool update(const std::shared_ptr<ObjectStore::Object> &new_manifest);
    virtual void startedFetch(const PullObjectIngester::IngestItem &item);

    virtual std::string nextObjectId();

    static unsigned int factoryPriority() { return 100; };
    static const char *manifestHandlerTypeName();
    virtual const char *manifestHandlerType() const override { return manifestHandlerTypeName(); };
    const reftools::mbstf::ObjectManifest::ObjectsType &getObjects() const;
    std::list<std::shared_ptr<reftools::mbstf::Object> > getActiveObjects() const;

    /** Set whether this handler serves a Distribution Session in OBJECT_STREAMING operating mode, where the objects of the manifest are the
     *  object list of a segment stream. Not set by default.
     *
     *  In this mode the objects are distributed once and keepUpdatedInterval is ignored, an object that a replacement manifest no longer lists
     *  is not taken out of the object store (it may be waiting to be sent), and each object that is fetched is given the distribution offset
     *  and the clean-up time to work its availability start and end time out from the first byte received (an unset offset is an offset of
     *  zero, an unset clean-up time gives no end time).
     *
     * @param object_streaming_mode Whether the Distribution Session is in OBJECT_STREAMING operating mode.
     * @param distribution_offset The configured distribution offset.
     * @param clean_up_time The configured clean-up time.
     */
    void objectStreamingMode(bool object_streaming_mode,
                             const std::optional<std::chrono::milliseconds> &distribution_offset = std::nullopt,
                             const std::optional<std::chrono::milliseconds> &clean_up_time = std::nullopt);

    double getRepetitionIntervalForUrl(const std::string &url) const;
    bool isObjectURLActive(const std::string &url) const;
    void finishRequest(const std::string &url);

    /** Set whether this handler serves a Distribution Session in OBJECT_COLLECTION operating mode, where the objects are
     *  distributed only once and keepUpdatedInterval is ignored. Not set (OBJECT_CAROUSEL operating mode) by default.
     */
    void objectCollectionMode(bool object_collection_mode);

    /** When an object is next fetched to check it for updates at its origin, if it is fetched again at all.
     *
     * @param keep_updated_interval The keepUpdatedInterval of the object in the object manifest, in seconds, if it has one.
     * @param last_check When the object was last fetched, or scheduled to be.
     * @param origin_cache_expires When the HTTP cache lifetime that the origin gave the object in the object store ends,
     *                             if the object is stored and the origin gave one.
     */
    static std::optional<datetime_type> nextUpdateCheck(const std::optional<int32_t> &keep_updated_interval,
                                                        const datetime_type &last_check,
                                                        const std::optional<datetime_type> &origin_cache_expires);

    static bool parseConfiguration(const std::string &section_name, Open5GSYamlIter &iter) { return false; };
    static void tidyConfiguration() {};

private:
    struct ObjectMetadataCache {
        datetime_type nextFetchTime;
        bool beenRequested;
        bool updateCheck; ///< nextFetchTime is a check of an object that has been fetched for updates at its origin, not its first fetch
    };

    /** Bring the first fetch of an object that a replacement manifest keeps in line with the earliestFetchTime and latestFetchTime that the
     *  replacement gives it: an object that has not been fetched, nor is being fetched, is fetched when its entry now says, and an object
     *  that was left out of the schedule because its latestFetchTime had passed is put back into it when the replacement moves that time on.
     *  The caller holds m_objectManifestMutex.
     */
    void rescheduleFirstFetch(const std::shared_ptr<reftools::mbstf::Object> &object);

    std::string generateUUID();

    /** The keepUpdatedInterval of an object of the manifest that the MBSTF acts on, in seconds, if there is one. */
    std::optional<int32_t> keepUpdatedInterval(const reftools::mbstf::Object &object) const;

    /** Bring the check for updates of an object that has been fetched in line with its entry in the manifest now: schedule it, when
     *  the entry has a keepUpdatedInterval and no fetch is waiting, and drop it, when the entry has none. The first fetch of an
     *  object is not a check for updates and is kept. The caller holds m_objectManifestMutex.
     */
    void updateCheckOfFetchedObject(const std::shared_ptr<reftools::mbstf::Object> &object);

    std::unique_ptr<std::recursive_mutex> m_objectManifestMutex;
    reftools::mbstf::ObjectManifest  m_objectManifest;
    std::map<reftools::mbstf::Object*, ObjectMetadataCache> m_objectMetadataCache;
    /// The objects of the manifest that were left out of m_objectMetadataCache because their latestFetchTime had passed, and have not been fetched.
    std::set<const reftools::mbstf::Object*> m_notScheduled;
    std::shared_ptr<ObjectStore::Object> m_manifestFile;
    bool m_objectStreamingMode;
    std::optional<std::chrono::milliseconds> m_distributionOffset;
    std::optional<std::chrono::milliseconds> m_cleanUpTime;
    bool m_refreshManifest;
    bool m_objectCollectionMode;
};

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
#endif /* _MBS_TF_OBJECT_MANIFEST_HANDLER_HH_ */
