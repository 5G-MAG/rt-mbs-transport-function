#ifndef _MBS_TF_PULL_OBJECT_INGESTER_HH_
#define _MBS_TF_PULL_OBJECT_INGESTER_HH_
/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: Pull Object Ingester class
 ******************************************************************************
 * Copyright: (C)2025 British Broadcasting Corporation
 * Author(s): Dev Audsin <dev.audsin@bbc.co.uk>
 * License: 5G-MAG Public License v1
 *
 * For full license terms please see the LICENSE file distributed with this
 * program. If this file is missing then the license can be retrieved from
 * https://drive.google.com/file/d/1cinCiA778IErENZ3JN52VFW-1ffHpx7Z/view
 */
#include <chrono>
#include <condition_variable>
#include <list>
#include <mutex>
#include <optional>
#include <string>
#include <utility>

#include "common.hh"
#include "Event.hh"
#include "ObjectIngester.hh"
#include "ObjectStore.hh"

MBSTF_NAMESPACE_START

class ObjectController;
class Curl;

class PullObjectIngester : public ObjectIngester {
public:

    using time_type = std::chrono::system_clock::time_point;

    class ObjectPullQueueExhaustedEvent : public Event {
    public:
        static constexpr const char *event_name = "ObjectPullQueueExhausted";
        ObjectPullQueueExhaustedEvent() :Event(event_name) {};
        virtual Event clone() const { return ObjectPullQueueExhaustedEvent(); };
        virtual Event *newClone() const { return new ObjectPullQueueExhaustedEvent; };
        virtual std::string reprString() const { return "ObjectPullQueueExhaustedEvent()"; };
    };

    class IngestItem {
    public:

        IngestItem() = delete;
        IngestItem(const ObjectStore::Metadata &object_meta, const std::optional<time_type> &download_deadline = std::nullopt,
                   bool force_recache = false, bool keep_after_send = false, bool compress_send = false);
        IngestItem(const std::string &object_id, const std::string &url, const std::string &acquisition_id,
                   const std::optional<std::string> &obj_ingest_base_url = std::nullopt,
                   const std::optional<std::string> &obj_distribution_base_url = std::nullopt,
                   const std::optional<time_type> &download_deadline = std::nullopt,
                   bool force_recache = false, bool keep_after_send = false, bool compressed_send = false,
                   const std::optional<time_type> &availability_start_time = std::nullopt,
                   const std::optional<time_type> &availability_end_time = std::nullopt);
        IngestItem(const IngestItem &other);
        IngestItem(IngestItem &&other);
        virtual ~IngestItem() {};

        const std::string &objectId() const { return m_objectId; };
        IngestItem &objectId(const std::string &object_id) { m_objectId = object_id; return *this; };
        IngestItem &objectId(std::string &&object_id) { m_objectId = std::move(object_id); return *this; };

        const std::string &url() const { return m_url; };
        IngestItem &url(const std::string &url) { m_url = url; return *this; };
        IngestItem &url(std::string &&url) { m_url = std::move(url); return *this; };

        const std::string &acquisitionId() const { return m_acquisitionId; };
        IngestItem &acquisitionId(const std::string &acquisition_id) { m_acquisitionId = acquisition_id; return *this; };
        IngestItem &acquisitionId(std::string &&acquisition_id) { m_acquisitionId = std::move(acquisition_id); return *this; };

        const std::optional<std::string> &objIngestBaseUrl() const { return m_objIngestBaseUrl; };
        const std::optional<std::string> &objDistributionBaseUrl() const { return m_objDistributionBaseUrl; };

        bool hasDeadline() const { return m_deadline.has_value(); };
        const std::optional<time_type> &deadline() const { return m_deadline; };
        const time_type &getDeadline() const { return m_deadline.value(); };

        time_type deadline(const time_type &default_deadline) const { return m_deadline.value_or(default_deadline); };
        IngestItem &deadline(std::nullopt_t) { m_deadline.reset(); return *this; };
        IngestItem &deadline(const time_type &dl_deadline) { m_deadline = time_type(dl_deadline); return *this; };
        IngestItem &deadline(time_type &&dl_deadline) { m_deadline = std::move(dl_deadline); return *this; };

        bool forceRecache() const { return m_forceRecache; };
        IngestItem &forceRecache(bool force_recache) { m_forceRecache = force_recache; return *this; };

        bool markAsKeepAfterSend() const { return m_markAsKeepAfterSend; };
        IngestItem &markAsKeepAfterSend(bool keep_after_send) { m_markAsKeepAfterSend = keep_after_send; return *this; };

        bool markAsCompressedSend() const { return m_markAsCompressedSend; };
        IngestItem &markAsCompressedSend(bool compress_send) { m_markAsCompressedSend = compress_send; return *this; };

        /** Availability start/end time for this ingest item (TS 26.517 clause 6.2.3.5).
         * Carried through to ObjectStore::Metadata when the object is stored.
         */
        const std::optional<time_type> &availabilityStartTime() const { return m_availabilityStartTime; };
        IngestItem &availabilityStartTime(const std::optional<time_type> &val) { m_availabilityStartTime = val; return *this; };
        const std::optional<time_type> &availabilityEndTime() const { return m_availabilityEndTime; };
        IngestItem &availabilityEndTime(const std::optional<time_type> &val) { m_availabilityEndTime = val; return *this; };

        /** How long after the reception of the first byte of the object it becomes available to the MBS Client; when the item has an availability
         * start time of its own (a DASH MPD gives one) the offset is counted from that time if it is later. None leaves the availability start time
         * that the item has, or none.
         * Basis: 3GPP TS 26.517 V19.3.0, clause 6.2.3.5. */
        const std::optional<std::chrono::milliseconds> &distributionOffset() const { return m_distributionOffset; };
        IngestItem &distributionOffset(const std::optional<std::chrono::milliseconds> &val) { m_distributionOffset = val; return *this; };
        /** How long after the reception of the first byte of the object it is no longer available to the MBS Client, in place of an availability
         * end time of the item's own. None leaves the availability end time that the item has, or none. */
        const std::optional<std::chrono::milliseconds> &cleanUpTime() const { return m_cleanUpTime; };
        IngestItem &cleanUpTime(const std::optional<std::chrono::milliseconds> &val) { m_cleanUpTime = val; return *this; };

        /** Consecutive failed fetch attempts for this object.
         *
         * Held per item, not per Distribution Session: a session that is ingesting many objects sees
         * a successful fetch of any one of them, which is what resets the session-wide counter in
         * ObjectController. A single object that can never be fetched therefore never accumulates a
         * session-wide run of failures, and would be retried without limit.
         */
        unsigned fetchFailures() const { return m_fetchFailures; };
        IngestItem &fetchFailures(unsigned n) { m_fetchFailures = n; return *this; };
        unsigned recordFetchFailure() { return ++m_fetchFailures; };
    private:
        std::string m_objectId;
        std::string m_url;
        std::string m_acquisitionId;
        std::optional<std::string> m_objIngestBaseUrl;
        std::optional<std::string> m_objDistributionBaseUrl;
        std::optional<time_type> m_deadline;
        std::optional<time_type> m_availabilityStartTime;
        std::optional<time_type> m_availabilityEndTime;
        std::optional<std::chrono::milliseconds> m_distributionOffset;
        std::optional<std::chrono::milliseconds> m_cleanUpTime;
        unsigned m_fetchFailures;
        bool m_forceRecache;
        bool m_markAsKeepAfterSend;
        bool m_markAsCompressedSend;
    };

    /** The availability start and end time that an object that has been ingested gets: those of its ingest item where it has them, else
     * the time that its first byte was received plus the distribution offset, and plus the clean-up time, of the item.
     *
     * The end time is counted from the first byte as well, and not from the start time.
     * Basis: 3GPP TS 26.517 V19.3.0, clause 6.2.3.5. */
    static std::pair<std::optional<time_type>, std::optional<time_type>>
    availabilityTimesAtIngest(const IngestItem &item, const time_type &first_byte_received);

    class PullIngestFailedEvent : public ObjectIngester::IngestFailedEvent {
    public:
        PullIngestFailedEvent(const PullObjectIngester::IngestItem &item, const std::string &url, ObjectIngester::IngestFailedEvent::FailureType fail_type) : ObjectIngester::IngestFailedEvent(url, fail_type), m_item(item) {};
        PullIngestFailedEvent(const PullIngestFailedEvent &other) : ObjectIngester::IngestFailedEvent(other), m_item(other.m_item) {};
        PullIngestFailedEvent(PullIngestFailedEvent &&other) : ObjectIngester::IngestFailedEvent(std::move(other)), m_item(std::move(other.m_item)) {};

        virtual ~PullIngestFailedEvent() {};

        PullIngestFailedEvent &operator=(const PullIngestFailedEvent &other) = delete;
        PullIngestFailedEvent &operator=(PullIngestFailedEvent &&other) = delete;

        PullObjectIngester::IngestItem &item() { return m_item; };
        const PullObjectIngester::IngestItem &item() const { return m_item; };

        virtual Event clone() const { return PullIngestFailedEvent(*this); };
        virtual Event *newClone() const { return new PullIngestFailedEvent(*this); };
        virtual std::string reprString() const;

    private:
        PullObjectIngester::IngestItem m_item;
    };

    PullObjectIngester() = delete;
    PullObjectIngester(const std::shared_ptr<ObjectStore>& object_store, ObjectController &controller,
                       const std::list<IngestItem> &id_to_url_map)
        :ObjectIngester(object_store, controller)
        ,m_fetchList(id_to_url_map)
        ,m_ingestItemsMutex (new std::recursive_mutex)
    {
        sortListByPolicy();
        startWorker();
    };

    PullObjectIngester(const std::shared_ptr<ObjectStore>& object_store, ObjectController &controller, std::list<IngestItem> &&id_to_url_map)
        :ObjectIngester(object_store, controller)
        ,m_fetchList(std::move(id_to_url_map))
        ,m_ingestItemsMutex (new std::recursive_mutex)
    {
        sortListByPolicy();
        startWorker();
    };

    virtual ~PullObjectIngester();

    /** Whether an item is waiting to be fetched or is being fetched now. A fetch in flight is no longer in the
     *  list, so the list alone says the queue is empty while a retry is still under way. */
    bool hasPendingFetches() const;
    bool fetch(const IngestItem &item);
    bool fetch(IngestItem &&item);
    bool fetch(const std::string &object_id, const std::optional<time_type> &download_deadline, bool force_recache,
               bool keep_after_send, bool send_compressed, unsigned fetch_failures = 0);

    std::shared_ptr<Curl> curl() {return m_curl;};
    //static int client_notify_cb(int status, ogs_sbi_response_t *response, void *data);

protected:
    virtual void doObjectIngest();
    /* Ends the transfer that the worker has in flight (it waits for the origin for as long as the download timeout otherwise) and wakes the worker. */
    virtual void cancelWorker();
    void emitObjectPullIngestFailedEvent(const IngestItem &item, const std::string &fetch_url, IngestFailedEvent::FailureType fail_type);

private:
    void sortListByPolicy();
    std::list<IngestItem> m_fetchList;
    bool m_fetchInProgress = false; //< an item taken from m_fetchList is being fetched; guarded by m_ingestItemsMutex
    std::unique_ptr<std::recursive_mutex> m_ingestItemsMutex;
    std::condition_variable_any m_ingestItemsCondVar;
    std::shared_ptr<Curl> m_curl;

};

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
#endif /* _MBS_TF_MBSTF_PULL_OBJECT_INGESTER_HH_ */
