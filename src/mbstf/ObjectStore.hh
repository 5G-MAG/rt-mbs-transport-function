#ifndef _MBS_TF_OBJECT_STORE_HH_
#define _MBS_TF_OBJECT_STORE_HH_
/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: Object Store class
 ******************************************************************************
 * Copyright: (C)2025-2026 British Broadcasting Corporation
 * Author(s): Dev Audsin <dev.audsin@bbc.co.uk>
 *            David Waring <david.waring2@bbc.co.uk>
 * License: 5G-MAG Public License v1
 *
 * For full license terms please see the LICENSE file distributed with this
 * program. If this file is missing then the license can be retrieved from
 * https://drive.google.com/file/d/1cinCiA778IErENZ3JN52VFW-1ffHpx7Z/view
 */

#pragma once

#include <chrono>
#include <format>
#include <functional>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <thread>
#include <utility>
#include <vector>

#include <Transmitter.h>

#include "common.hh"
#include "Event.hh"
#include "SubscriptionService.hh"

MBSTF_NAMESPACE_START

class ObjectController;
class SubscriptionService;
class Event;

#define CACHE_EXPIRES 10
#define CHECK_EXPIRY_INTERVAL 10

class ObjectStore: public SubscriptionService {
public:
    using datetime_type = std::chrono::system_clock::time_point;

    class ObjectChangedEvent : public Event {
    public:
        ObjectChangedEvent(const char *event_name, const std::string& object_id) :Event(event_name), m_object_id(object_id) {};
        ObjectChangedEvent(const ObjectChangedEvent &other) :Event(other), m_object_id(other.m_object_id) {};
        ObjectChangedEvent(ObjectChangedEvent &&other) :Event(std::move(other)), m_object_id(std::move(other.m_object_id)) {};

        virtual ~ObjectChangedEvent() {};

        ObjectChangedEvent &operator=(const ObjectChangedEvent &other) {
            Event::operator=(other);
            m_object_id = other.m_object_id;
            return *this;
        };
        ObjectChangedEvent &operator=(ObjectChangedEvent &&other) {
            Event::operator=(std::move(other));
            m_object_id = std::move(other.m_object_id);
            return *this;
        };

        const std::string &objectId() const { return m_object_id; }

    private:
        std::string m_object_id;
    };

    class ObjectAddedEvent : public ObjectChangedEvent {
    public:
        constexpr static const char *event_name = "ObjectAdded";
        ObjectAddedEvent(const std::string& object_id) :ObjectChangedEvent(event_name, object_id) {};
        ObjectAddedEvent(const ObjectAddedEvent &other) :ObjectChangedEvent(other) {};
        ObjectAddedEvent(ObjectAddedEvent &&other) :ObjectChangedEvent(std::move(other)) {};

        virtual ~ObjectAddedEvent() {};

        ObjectAddedEvent &operator=(const ObjectAddedEvent &other) { ObjectChangedEvent::operator=(other); return *this; };
        ObjectAddedEvent &operator=(ObjectAddedEvent &&other) { ObjectChangedEvent::operator=(std::move(other)); return *this; };

        virtual Event clone() const { return ObjectAddedEvent(*this); };
        virtual Event *newClone() const { return new ObjectAddedEvent(*this); };
        virtual std::string reprString() const { return std::format("ObjectAddedEvent(\"{}\")", objectId()); };
    };

    class ObjectUpdatedEvent : public ObjectChangedEvent {
    public:
        constexpr static const char *event_name = "ObjectUpdated";
        ObjectUpdatedEvent(const std::string& object_id) :ObjectChangedEvent(event_name, object_id) {};
        ObjectUpdatedEvent(const ObjectUpdatedEvent &other) :ObjectChangedEvent(other) {};
        ObjectUpdatedEvent(ObjectUpdatedEvent &&other) :ObjectChangedEvent(std::move(other)) {};

        virtual ~ObjectUpdatedEvent() {};

        ObjectUpdatedEvent &operator=(const ObjectUpdatedEvent &other) { ObjectChangedEvent::operator=(other); return *this; };
        ObjectUpdatedEvent &operator=(ObjectUpdatedEvent &&other) { ObjectChangedEvent::operator=(std::move(other)); return *this; };

        virtual Event clone() const { return ObjectUpdatedEvent(*this); };
        virtual Event *newClone() const { return new ObjectUpdatedEvent(*this); };
        virtual std::string reprString() const { return std::format("ObjectUpdatedEvent(\"{}\")", objectId()); };
    };

    class ObjectDeletedEvent : public ObjectChangedEvent {
    public:
        constexpr static const char *event_name = "ObjectDeleted";
        ObjectDeletedEvent(const std::string& object_id) :ObjectChangedEvent(event_name, object_id) {};
        ObjectDeletedEvent(const ObjectDeletedEvent &other) :ObjectChangedEvent(other) {};
        ObjectDeletedEvent(ObjectDeletedEvent &&other) :ObjectChangedEvent(std::move(other)) {};

        virtual ~ObjectDeletedEvent() {};

        ObjectDeletedEvent &operator=(const ObjectDeletedEvent &other) { ObjectChangedEvent::operator=(other); return *this; };
        ObjectDeletedEvent &operator=(ObjectDeletedEvent &&other) { ObjectChangedEvent::operator=(std::move(other)); return *this; };

        virtual Event clone() const { return ObjectDeletedEvent(*this); };
        virtual Event *newClone() const { return new ObjectDeletedEvent(*this); };
        virtual std::string reprString() const { return std::format("ObjectDeletedEvent(\"{}\")", objectId()); };
    };

    class ObjectUpdateErrorEvent : public ObjectChangedEvent {
    public:
        constexpr static const char *event_name = "ObjectUpdateError";
        ObjectUpdateErrorEvent(const std::string& object_id, int response_code, const std::string &url) :ObjectChangedEvent(event_name, object_id), m_responseCode(response_code), m_url(url) {};
        ObjectUpdateErrorEvent(const ObjectUpdateErrorEvent &other) :ObjectChangedEvent(other), m_responseCode(other.m_responseCode), m_url(other.m_url) {};
        ObjectUpdateErrorEvent(ObjectUpdateErrorEvent &&other) :ObjectChangedEvent(std::move(other)), m_responseCode(other.m_responseCode), m_url(std::move(other.m_url)) {};

        virtual ~ObjectUpdateErrorEvent() {};

        ObjectUpdateErrorEvent &operator=(const ObjectUpdateErrorEvent &other) {
            ObjectChangedEvent::operator=(other);
            m_responseCode = other.m_responseCode;
            m_url = other.m_url;
            return *this;
        };
        ObjectUpdateErrorEvent &operator=(ObjectUpdateErrorEvent &&other) {
            ObjectChangedEvent::operator=(std::move(other));
            m_responseCode = other.m_responseCode;
            m_url = std::move(other.m_url);
            return *this;
        };

        int responseCode() const { return m_responseCode; };
        const std::string &url() const { return m_url; };

        virtual Event clone() const { return ObjectUpdateErrorEvent(*this); };
        virtual Event *newClone() const { return new ObjectUpdateErrorEvent(*this); };
        virtual std::string reprString() const { return std::format("ObjectUpdateErrorEvent(\"{}\", {}, \"{}\")", objectId(), m_responseCode, m_url); };

    private:
        int m_responseCode;
        std::string m_url;
    };

    class Metadata {
    public:
        using datetime_type = ObjectStore::datetime_type;

        Metadata();

        Metadata(const std::string &object_id,
                 const std::string &media_type,
                 const std::string &url,
                 const std::string &fetched_url,
                 const std::string &acquisition_id,
                 const datetime_type last_modified,
                 std::optional<std::string> objIngestBaseUrl = std::nullopt,
                 std::optional<std::string> objDistributionBaseUrl = std::nullopt,
                 const std::optional<datetime_type> &cache_expires = std::nullopt);

        Metadata(const Metadata &other);
        Metadata(Metadata &&other);

        Metadata& operator=(const Metadata& other);
        Metadata& operator=(Metadata&& other);

        bool operator==(const Metadata& other) const;
        bool operator!=(const Metadata& other) const {return !(*this == other);};

        virtual ~Metadata() {};

        std::string getOriginalUrl() const { std::lock_guard<std::recursive_mutex> guard(m_mutex); return m_originalUrl; };

        std::string getFetchedUrl() const { std::lock_guard<std::recursive_mutex> guard(m_mutex); return m_fetchedUrl; };

        std::string objectId() const { std::lock_guard<std::recursive_mutex> guard(m_mutex); return m_objectId; };
        Metadata &objectId(const std::string &object_id) { std::lock_guard<std::recursive_mutex> guard(m_mutex); m_objectId = object_id; return *this;};

        std::string acquisitionId() const { std::lock_guard<std::recursive_mutex> guard(m_mutex); return m_acquisitionId; };
        Metadata &acquisitionId(const std::string &acquistion_id) { std::lock_guard<std::recursive_mutex> guard(m_mutex); m_acquisitionId = acquistion_id; return *this;};

        std::string mediaType() const { std::lock_guard<std::recursive_mutex> guard(m_mutex); return m_mediaType; };
        Metadata &mediaType(const std::string &media_type) { std::lock_guard<std::recursive_mutex> guard(m_mutex);m_mediaType = media_type; return *this;};
        Metadata &mediaType(std::string &&media_type) { std::lock_guard<std::recursive_mutex> guard(m_mutex);m_mediaType = std::move(media_type); return *this;};



        /** Latest availability start time of this object at the MBS Client.
         *
         * TS 26.517 V18.6.0 clause 6.2.3.5 requires this to be maintained per object in the object
         * list: "The object's latest availability start time at the MBS Client. After this time,
         * the MBS-Aware Application may request the full object from the MBSTF Client by using the
         * URL of the object."
         *
         * Where the Application Service Entry Point document is a DASH MPD the clause takes it
         * from there: "When the Application Service Entry Point document is a DASH MPD, the
         * availability start time is signalled in this document." Otherwise it is the ingest time
         * plus a configured distribution offset.
         */
        std::optional<datetime_type> availabilityStartTime() const { std::lock_guard<std::recursive_mutex> guard(m_mutex); return m_availabilityStartTime; };
        Metadata &availabilityStartTime(const datetime_type &val) { std::lock_guard<std::recursive_mutex> guard(m_mutex); m_availabilityStartTime = val; return *this; };
        Metadata &availabilityStartTime(const std::optional<datetime_type> &val) { std::lock_guard<std::recursive_mutex> guard(m_mutex); m_availabilityStartTime = val; return *this; };


        /** Availability end time of this object from the MBSTF Client.
         *
         * TS 26.517 V18.6.0 clause 6.2.3.5: "The object's availability end time from the MBSTF
         * Client. After this time, the object may no longer be requested by the MBS-Aware
         * Application."
         *
         * Distinct from cacheExpires(), which carries the origin server's HTTP Cache-Control
         * max-age for the ingest fetch and is a property of the origin, not of this distribution
         * session.
         */
        std::optional<datetime_type> availabilityEndTime() const { std::lock_guard<std::recursive_mutex> guard(m_mutex); return m_availabilityEndTime; };
        Metadata &availabilityEndTime(const datetime_type &val) { std::lock_guard<std::recursive_mutex> guard(m_mutex); m_availabilityEndTime = val; return *this; };
        Metadata &availabilityEndTime(const std::optional<datetime_type> &val) { std::lock_guard<std::recursive_mutex> guard(m_mutex); m_availabilityEndTime = val; return *this; };
        bool hasExpiryTime() const { std::lock_guard<std::recursive_mutex> guard(m_mutex); return m_cacheExpires.has_value(); };
        datetime_type ExpiryTime() const { std::lock_guard<std::recursive_mutex> guard(m_mutex); return m_cacheExpires.value(); };
        std::optional<datetime_type> cacheExpires() const { std::lock_guard<std::recursive_mutex> guard(m_mutex); return m_cacheExpires; };
        Metadata &cacheExpires(const datetime_type &cacheExpires) {
            std::lock_guard<std::recursive_mutex> guard(m_mutex);
            m_cacheExpires = cacheExpires;
            return *this;
        };
        /** Whether the origin gave the cache lifetime in cacheExpires(), as a Cache-Control max-age, or the MBSTF assumed one for it.
         *
         * An object that the origin sent no max-age for is stored with a cache lifetime of cacheExpiry() seconds, which is not
         * cache control metadata of the origin. Set where the HTTP response of the object is read; false until then.
         */
        bool originCacheControl() const { std::lock_guard<std::recursive_mutex> guard(m_mutex); return m_originCacheControl; };
        Metadata &originCacheControl(bool origin_cache_control) { std::lock_guard<std::recursive_mutex> guard(m_mutex); m_originCacheControl = origin_cache_control; return *this; };
        static int cacheExpiry()  {return CACHE_EXPIRES;};
        static int cacheExpiryInterval()  {return CHECK_EXPIRY_INTERVAL;};

        std::optional<std::string> entityTag() const { std::lock_guard<std::recursive_mutex> guard(m_mutex); return m_entityTag; };

        bool hasEntityTag() const { std::lock_guard<std::recursive_mutex> guard(m_mutex); return m_entityTag.has_value(); };

        Metadata &entityTag(const std::optional<std::string>& entityTag) { std::lock_guard<std::recursive_mutex> guard(m_mutex);m_entityTag = entityTag; if (m_fileDescription && entityTag) m_fileDescription->set_etag(entityTag.value()); return *this;};

        Metadata &keepAfterSend(bool keep_after_send) { std::lock_guard<std::recursive_mutex> guard(m_mutex);m_keepAfterSend = keep_after_send; return *this;};
        bool keepAfterSend() const { std::lock_guard<std::recursive_mutex> guard(m_mutex); return m_keepAfterSend; };

        bool compressedSend() const { std::lock_guard<std::recursive_mutex> guard(m_mutex); return m_compressedSend; };
        Metadata &compressedSend(bool compress_send) { std::lock_guard<std::recursive_mutex> guard(m_mutex); m_compressedSend = compress_send; return *this; };

        std::optional<std::string> objIngestBaseUrl() const { std::lock_guard<std::recursive_mutex> guard(m_mutex); return m_objIngestBaseUrl; };
        Metadata &objIngestBaseUrl(const std::optional<std::string> &obj_ingest_base_url) { std::lock_guard<std::recursive_mutex> guard(m_mutex);
            m_objIngestBaseUrl = obj_ingest_base_url;
            return *this;
        };
        Metadata &objIngestBaseUrl(const std::string &obj_ingest_base_url) { std::lock_guard<std::recursive_mutex> guard(m_mutex);
            m_objIngestBaseUrl = obj_ingest_base_url;
            return *this;
        };
        Metadata &objIngestBaseUrl(std::nullopt_t) { std::lock_guard<std::recursive_mutex> guard(m_mutex);m_objIngestBaseUrl.reset(); return *this;};

        std::optional<std::string> objDistributionBaseUrl() const { std::lock_guard<std::recursive_mutex> guard(m_mutex); return m_objDistributionBaseUrl; };
        Metadata &objDistributionBaseUrl(const std::optional<std::string> &obj_distrib_base_url) { std::lock_guard<std::recursive_mutex> guard(m_mutex);
            m_objDistributionBaseUrl = obj_distrib_base_url;
            return *this;
        };
        Metadata &objDistributionBaseUrl(const std::string &obj_distrib_base_url) { std::lock_guard<std::recursive_mutex> guard(m_mutex);
            m_objDistributionBaseUrl = obj_distrib_base_url;
            return *this;
        };
        Metadata &objDistributionBaseUrl(std::nullopt_t) { std::lock_guard<std::recursive_mutex> guard(m_mutex);m_objDistributionBaseUrl.reset(); return *this;};

        datetime_type receivedTime() const { std::lock_guard<std::recursive_mutex> guard(m_mutex); return m_receivedTime; };
        Metadata &receivedTime(const datetime_type &val) { std::lock_guard<std::recursive_mutex> guard(m_mutex); m_receivedTime = val; return *this; };
        Metadata &receivedTime(datetime_type &&val) { std::lock_guard<std::recursive_mutex> guard(m_mutex); m_receivedTime = std::move(val); return *this; };

        datetime_type created() const { std::lock_guard<std::recursive_mutex> guard(m_mutex); return m_created; };
        Metadata &created(const datetime_type &val) { std::lock_guard<std::recursive_mutex> guard(m_mutex); m_created = val; return *this; };
        Metadata &created(datetime_type &&val) { std::lock_guard<std::recursive_mutex> guard(m_mutex); m_created = std::move(val); return *this; };

        datetime_type modified() const { std::lock_guard<std::recursive_mutex> guard(m_mutex); return m_modified; };
        Metadata &modified(const datetime_type &val) { std::lock_guard<std::recursive_mutex> guard(m_mutex); m_modified = val; return *this; };
        Metadata &modified(datetime_type &&val) { std::lock_guard<std::recursive_mutex> guard(m_mutex); m_modified = std::move(val); return *this; };

        std::shared_ptr<LibFlute::Transmitter::FileDescription> fluteFileDescription() const { std::lock_guard<std::recursive_mutex> guard(m_mutex); return m_fileDescription; };
        Metadata &fluteFileDescription(const std::shared_ptr<LibFlute::Transmitter::FileDescription> &fd_ptr) { std::lock_guard<std::recursive_mutex> guard(m_mutex);
            m_fileDescription = fd_ptr;
            return *this;
        };
        Metadata &fluteFileDescription(std::shared_ptr<LibFlute::Transmitter::FileDescription> &&fd_ptr) { std::lock_guard<std::recursive_mutex> guard(m_mutex);
            m_fileDescription = std::move(fd_ptr);
            return *this;
        };
        Metadata &fluteFileDescription(LibFlute::Transmitter::FileDescription *fd_ptr) { std::lock_guard<std::recursive_mutex> guard(m_mutex);
            m_fileDescription.reset(fd_ptr);
            return *this;
        };

        datetime_type lastSent() const { std::lock_guard<std::recursive_mutex> guard(m_mutex); return m_lastSentTime; };
        Metadata &lastSent(const datetime_type &val) { std::lock_guard<std::recursive_mutex> guard(m_mutex); m_lastSentTime = val; return *this; };
        Metadata &lastSent(datetime_type &&val) { std::lock_guard<std::recursive_mutex> guard(m_mutex); m_lastSentTime = std::move(val); return *this; };
        Metadata &lastSentNow() { std::lock_guard<std::recursive_mutex> guard(m_mutex); m_lastSentTime = datetime_type::clock::now(); return *this; };

    private:
        /* Every accessor takes this. A stored object is shared by the ingesters, the store and the
           packagers, and ObjectStore::updateMetadata() replaces it in place; without a lock a reader
           walked strings the replacement had just freed. Accessors return copies for the same reason. */
        mutable std::recursive_mutex m_mutex;
        std::string m_objectId;
        std::string m_mediaType;
        std::string m_originalUrl;
        std::string m_fetchedUrl;
        std::string m_acquisitionId;
        bool m_keepAfterSend;
        bool m_compressedSend;
        std::optional<std::string> m_objIngestBaseUrl;
        std::optional<std::string> m_objDistributionBaseUrl;
        std::optional<std::string> m_entityTag;
        std::optional<datetime_type> m_cacheExpires;
        bool m_originCacheControl;
        std::optional<datetime_type> m_availabilityStartTime;
        std::optional<datetime_type> m_availabilityEndTime;
        datetime_type m_receivedTime;
        datetime_type m_created;
        datetime_type m_modified;
        datetime_type m_lastSentTime;
        std::shared_ptr<LibFlute::Transmitter::FileDescription> m_fileDescription;
    };

    using ObjectData = std::vector<unsigned char>;
    using Object = std::pair<ObjectData, Metadata>;

    ObjectStore() = delete;
    ObjectStore(ObjectController &controller);
    ObjectStore(const ObjectStore&) = delete;
    ObjectStore(ObjectStore&&) = delete;
    ~ObjectStore();
    ObjectStore &operator=(const ObjectStore&) = delete;
    ObjectStore &operator=(ObjectStore&&) = delete;

    void addObject(const std::string& object_id, ObjectData &&object, Metadata &&metadata, bool synchronous_event = false);
    void updateMetadata(const std::string& object_id, Metadata &&metadata, bool synchronous_event = false);
    void updateError(const std::string& object_id, int response_code, const std::string &url, bool synchronous_event = false);
    const ObjectData& getObjectData(const std::string& object_id) const;
    ObjectData& getObjectData(const std::string& object_id);
    /** Take a copy of an object's metadata, and mark it, without releasing the store lock in between.
     *
     * getMetadata() returns a reference and drops the lock as it returns, so anything the caller then
     * reads through that reference races with any thread updating the same entry. Metadata holds
     * std::strings, and ObjectStore::updateMetadata() move-assigns them: a reader copying a string while
     * its data pointer and length are being reassigned gets a string built from two different states of
     * the same object. ThreadSanitizer reports exactly that between updateMetadata() and
     * PullObjectIngester::IngestItem's constructor.
     *
     * The keep-after-send and compressed-send marks are applied here rather than by the caller for the
     * same reason: chaining setters onto a reference returned by getMetadata() mutates the live entry
     * with no lock held.
     */
    Metadata takeMetadataForIngest(const std::string& object_id, bool keep_after_send, bool compress_send);

    /** Take a copy of an object's metadata, or nothing if the store has no such object.
     *
     * The copy is made while the store lock is held, so unlike getMetadata() below the caller is not
     * reading a live entry another thread may be move-assigning. Use this wherever a caller would
     * otherwise hold a reference or pointer from getMetadata() beyond the call, and especially
     * across anything that blocks: a store entry can be replaced or erased while a fetch is in
     * flight, which leaves such a pointer dangling.
     */
    std::optional<Metadata> tryGetMetadata(const std::string& object_id) const;

    /** Apply the marks an ingest is about to make, without releasing the store lock in between.
     *
     * keepAfterSend is only ever set, never cleared, so a mark already applied by another ingest of
     * the same object survives. Throws std::out_of_range if the store has no such object, matching
     * getMetadata() so a caller distinguishing "no previous version" keeps working.
     */
    void markForFetch(const std::string& object_id, bool keep_after_send, bool compress_send);

    /** Delete an object unless it is marked to be kept after sending, deciding and acting under one
     * lock. Returns true if it was deleted, false if it was kept or the store has no such object.
     */
    bool deleteUnlessKeptAfterSend(const std::string& object_id);

    const Metadata& getMetadata(const std::string& object_id) const;
    Metadata& getMetadata(const std::string& object_id);
    void deleteObject(const std::string& object_id);
    bool removeObject(const std::string& objectId);
    bool removeObjects(const std::list<std::string>& objectIds);
    std::list<std::pair<const std::string*, std::shared_ptr<Object> > > getExpired();
    /* A copy of the pointer, not a reference to the map's own: another thread removing the object
       frees the map node, and a reference held across that is a use after free. */
    std::shared_ptr<Object> operator[](const std::string& object_id);
    std::shared_ptr<const Object> operator[](const std::string& object_id) const;
    bool isStale(const std::string& object_id) const;
    std::map<std::string, std::shared_ptr<Object>> getStale() const;
    const std::map<std::string, std::shared_ptr<Object> > &getObjects() const { return m_store; };

    /** Find an object's metadata by one of its URLs, as a copy taken under the store lock.
     *
     * Returns a copy rather than a pointer into the store, for the reason given on
     * takeMetadataForIngest() above and one more: the search walks m_store, which another thread may
     * be adding to or erasing from at the same time. A returned pointer would also outlive the lock,
     * so every read through it would race with updateMetadata() move-assigning that same entry.
     */
    std::optional<Metadata> findMetadataByURL(const std::string &url) const;

    const ObjectController &objectController() const { return m_controller; };

    void reconfigureMetadatas(const std::optional<std::string> &ingest_base_url,
                              const std::optional<std::string> &distribution_base_url);
private:
    void checkExpiredObjects();
    mutable std::recursive_mutex m_mutex;
    ObjectController &m_controller;
    std::map<std::string, std::shared_ptr<Object> > m_store;
};

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
#endif /* _MBS_TF_OBJECT_STORE_HH_ */
