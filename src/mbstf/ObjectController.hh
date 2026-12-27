#ifndef _MBS_TF_OBJECT_CONTROLLER_HH_
#define _MBS_TF_OBJECT_CONTROLLER_HH_
/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: Object Controller base class
 ******************************************************************************
 * Copyright: (C)2025 British Broadcasting Corporation
 * Author(s): David Waring <david.waring2@bbc.co.uk>
 * License: 5G-MAG Public License v1
 *
 * For full license terms please see the LICENSE file distributed with this
 * program. If this file is missing then the license can be retrieved from
 * https://drive.google.com/file/d/1cinCiA778IErENZ3JN52VFW-1ffHpx7Z/view
 */

#include <memory>
#include <mutex>
#include <list>

#include "common.hh"
#include "Controller.hh"
#include "ObjectStore.hh"
#include "ObjectPackager.hh"
#include "RepairForwarder.hh"
#include "Subscriber.hh"

MBSTF_NAMESPACE_START

class DistributionSession;
class PullObjectIngester;
class PushObjectIngester;
class Controller;
class ObjectStore;

class ObjectController : public Controller, public Subscriber {
public:
    ObjectController() = delete;
    ObjectController(DistributionSession &distributionSession)
        :Controller(distributionSession)
        ,Subscriber()
        ,m_objectStore(new ObjectStore(*this))
        ,m_pullIngesters()
        ,m_pushIngester()
        ,m_packager()
        ,m_nextId(1)
        ,m_consecutiveIngestFailures(0)
        ,m_initialObjectPending(false)
    { subscribeTo({"ObjectAdded"}, *objectStore()); };
    ObjectController(const ObjectController &) = delete;
    ObjectController(ObjectController &&) = delete;

    /** Stop every ingest worker this controller owns.
     *
     * The workers are owned by this base, so destruction alone stops them last, after every
     * derived destructor has run. ObjectManifestController::abort() joins a scheduled pull that
     * can take tens of seconds, and the workers keep ingesting throughout, using objects the
     * teardown is already dismantling. Calling this first in a most-derived destructor stops
     * them before anything they depend on goes away. Idempotent: ObjectIngester::abort() leaves
     * the worker cancelled and no longer joinable, so the later reset and clear repeat nothing.
     */
    virtual void abortIngest();
    virtual void abortOutput() override { if (m_packager) m_packager->abortOutput(); };

    virtual ~ObjectController() {
        m_pushIngester.reset();
        std::lock_guard<decltype(m_pullObjectIngestersMutex)> lock(m_pullObjectIngestersMutex);
        m_pullIngesters.clear();
        m_packager.reset();
        m_objectStore.reset();
    };

    ObjectController &operator=(const ObjectController &) = delete;
    ObjectController &operator=(ObjectController &&) = delete;

    const std::shared_ptr<ObjectStore> &objectStore() const { return m_objectStore; };
    std::shared_ptr<ObjectStore> &objectStore() { return m_objectStore; };

    const std::list<std::shared_ptr<PullObjectIngester>> &getPullObjectIngesters() const {return m_pullIngesters;};

    virtual void processEvent(Event &event, SubscriptionService &event_service);

    /** Keep an object that has been sent for the co-located MBS AS, which hosts it for unicast Object Repair (TS 26.517 V19.2.0 clause 10.2.3), and
     *  publish it to the ingest endpoint of the MBS AS that the Distribution Session names (objRepairIngestBaseUrl).
     *  Does nothing for an MBS AS that is not running or not named, or for an object that the MBS AS does not host. */
    void retainForRepair(const std::string &object_id);

    virtual std::string nextObjectId();

    /** Sends an object in the FLUTE session of the Distribution Session, in-band with the objects that the session distributes and apart from its object list or
     *  manifest: the carrier of the metadata units that TS 26.346 has sent in-band (an updated Session Description, an updated Associated Delivery Procedure
     *  Description). The object is not kept in the object store. A newer version of the same Content-Location is sent as a new transmission object.
     *  Basis: 3GPP TS 26.346 V19.3.0, clause 9.3.7.3.
     *  @return false when this controller has no FLUTE transmitter running (the session is not ACTIVE) or its operating mode has none for such an object. */
    virtual bool sendInBandObject(const std::shared_ptr<ObjectStore::Object> &object) { (void)object; return false; }

    const std::optional<std::string> &getObjectDistributionBaseUrl() const;

    virtual void reconfigure() {
        this->reconfigureObjectStore();
        this->reconfigurePushObjectIngester();
        this->reconfigurePullObjectIngesters();
        this->reconfigureObjectPackager();
    };
    virtual void reconfigureOutput() override { reconfigureObjectPackager(); };
    virtual void reconfigureObjectStore();
    virtual void reconfigurePushObjectIngester() = 0;
    virtual void reconfigurePullObjectIngesters() = 0;
    virtual void reconfigureObjectPackager() = 0;

    virtual void establishInactiveInputs(); /* Inactive state for DistSession */
    virtual void establishActiveInputs();   /* Established state for DistSession */
    /** Whether the session is held back from ESTABLISHED until the first object it pulls has been ingested.
     *
     * True for the PULL acquisition method with objects to pull, when mbstf.objectSessionRequiresInitialObject is set. */
    virtual bool requiresInitialData() const override;
    virtual void activateOutput();          /* Active state for DistSession */
    virtual void deactivateOutput();        /* Deactivating state for DistSession */
    virtual void flushPackagerQueue();      /* Ensure there are no objects queued for packaging */

    static void validateDistributionSession(DistributionSession &distribution_session);

protected:
    const std::shared_ptr<PullObjectIngester> &addPullObjectIngester(const std::shared_ptr<PullObjectIngester> &pull_obj_ingester);
    const std::shared_ptr<PullObjectIngester> &addPullObjectIngester(PullObjectIngester *pull_obj_ingester);
    bool removePullObjectIngester(std::shared_ptr<PullObjectIngester> &);
    bool removeAllPullObjectIngesters();
    const std::shared_ptr<PushObjectIngester> &pushObjectIngester() const { return m_pushIngester; };
    /* The push ingest server reports a failed start while the controller is still waiting for its
       ingest URL, which is before the controller or the Distribution Session subscribe to it. */
    virtual bool ingestFailedDuringSetUp() const;
    /** Fetch a failed pull again, a failed item going to the back of the ingester's list so the others are
     *  fetched first, until the item's own failures reach consecutiveIngestFailuresBeforeDeactivate or its
     *  latest fetch time has passed. */
    void refetchFailedPull(Event &event);
    const std::shared_ptr<PushObjectIngester> &pushObjectIngester(PushObjectIngester* pushIngester);
    bool removePushObjectIngester();
    const std::shared_ptr<ObjectPackager> &packager() const { return m_packager; };
    const std::shared_ptr<ObjectPackager> &packager(ObjectPackager*);

    virtual void initPushObjectIngester() = 0;
    virtual void initPullObjectIngesters() = 0;
    virtual void setObjectPackager() = 0;
    virtual void unsetObjectPackager() { m_packager.reset(); };
    virtual void activateObjectPackager() = 0;
    virtual void deactivateObjectPackager() = 0;

    std::recursive_mutex m_pullObjectIngestersMutex;

private:
    std::shared_ptr<ObjectStore> m_objectStore;
    std::list<std::shared_ptr<PullObjectIngester>> m_pullIngesters;
    std::shared_ptr<PushObjectIngester> m_pushIngester;
    std::shared_ptr<ObjectPackager> m_packager;
    std::atomic_int m_nextId;
    int m_consecutiveIngestFailures;
    std::atomic_bool m_initialObjectPending; //< the first object of the pull is still to be ingested (see requiresInitialData())
    RepairForwarder m_repairForwarder; //< publishes the ingested objects to the MBS AS of objRepairIngestBaseUrl; its thread starts with the first one
};

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
#endif /* _MBS_TF_OBJECT_CONTROLLER_HH_ */
