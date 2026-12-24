/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: ObjectListController class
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

#include <exception>
#include <iostream>
#include <list>
#include <memory>
#include <optional>
#include <string>

#include <netinet/in.h>

#include <uuid/uuid.h>

#include "ogs-app.h"
#include "ogs-sbi.h" // include before "common.hh" to ensure correct logging domain

#include "common.hh"
#include "ControllerFactory.hh"
#include "DistributionSession.hh"
#include "Event.hh"
#include "ObjectController.hh"
#include "ObjectListPackager.hh"
#include "ObjectStore.hh"
#include "PullObjectIngester.hh"
#include "PushObjectIngester.hh"
#include "SsmPort.hh"
#include "SubscriptionService.hh"
#include "utilities.hh"
#include "openapi/model/DistSessionState.h"
#include "openapi/model/ProblemCause.hh"

#include "ObjectListController.hh"

using reftools::mbstf::DistSessionState;
using fiveg_mag_reftools::ModelException;
using fiveg_mag_reftools::ProblemCause;

MBSTF_NAMESPACE_START

static int validate_distribution_session(DistributionSession &distributionSession);
static bool validate_push_url(DistributionSession &distributionSession, const std::string &url);

ObjectListController::ObjectListController(DistributionSession &distributionSession)
    :ObjectController(distributionSession)
{
    if (distributionSession.getObjectDistributionOperatingMode() != "SINGLE") {
        throw std::logic_error("Expected objDistributionOperatingMode to be set to SINGLE.");
    }

   if(!validate_distribution_session(distributionSession)) {
        throw std::runtime_error("Invalid Distribution Session");
    }

    subscribeToService(*objectStore());
    subscribeTo({PullObjectIngester::ObjectPullQueueExhaustedEvent::event_name}, *this);
}

ObjectListController::~ObjectListController()
{
    /* Dropped before anything else: this object is still subscribed to the object store, and an
       event delivered once the derived part is gone reaches ObjectManifestController::processEvent
       through a vtable that no longer has sendToPackager(), which ends the process with "pure
       virtual method called". ~Subscriber() unsubscribes too, but it runs after every derived
       destructor, which is exactly too late. */
    /* Stopped before anything else: the ingest workers this controller owns are held by its
       ObjectController base, so destruction alone stops them last, after every derived destructor
       has run. abort() below joins a scheduled pull that can take tens of seconds, and the workers
       keep ingesting throughout, using objects the teardown is already dismantling. */
    abortIngest();
    unsubscribeFromAll();
}

void ObjectListController::setObjectPackager() {
    auto object_store = objectStore();
    if (object_store) {
        auto ssm_port = distributionSession().getSsmPort();
        std::optional<std::string> tunnel_addr = distributionSession().getTunnelAddr();
        uint32_t rate_limit = distributionSession().getRateLimit();
        in_port_t tunnel_port = distributionSession().getTunnelPortNumber();
        bool mtu_via_loopback = false;
        /* Sequenced, not nested: the order arguments are evaluated in is unspecified, so reading
           mtu_via_loopback in the same call that fills it would read it before it is set. */
        const int discovered_mtu = get_tunnelled_path_mtu(ssm_port, tunnel_addr, tunnel_port,
                                                         GET_MTU_ETHERNET_PAYLOAD, &mtu_via_loopback);
        unsigned short mtu = flute_path_mtu(discovered_mtu, mtu_via_loopback) - GTP_HEADER_SIZE;
        const auto &obj_list = object_store->getObjects();
        packager(new ObjectListPackager(object_store, *this, ssm_port, rate_limit, mtu, tunnel_addr, tunnel_port,
                                        distributionSession().getFecInformation()));
        // Send all objects that are in the ObjectStore
        for (const auto &[obj_id, object] : obj_list) {
            sendToPackager(object);
        }
    }
}

void ObjectListController::sendToPackager(const std::shared_ptr<ObjectStore::Object> &object)
{
    auto packager = getObjectListPackager();
    if (packager) {
        ObjectListPackager::PackageItem item(object);
        packager->add(item);
    }
}

bool ObjectListController::sendInBandObject(const std::shared_ptr<ObjectStore::Object> &object)
{
    if (!getObjectListPackager()) return false;
    sendToPackager(object);
    return true;
}

void ObjectListController::activateObjectPackager() {
    packager()->activate();
}

void ObjectListController::deactivateObjectPackager() {
    if (packager()->deactivate()) {
        distributionSession().haveEmptyQueue();
    }
}

std::shared_ptr<ObjectListPackager> ObjectListController::getObjectListPackager() const
{
    return std::dynamic_pointer_cast<ObjectListPackager>(packager());
}

void ObjectListController::processEvent(Event &event, SubscriptionService &event_service) {
    if (event.eventName() == ObjectStore::ObjectAddedEvent::event_name ||
        event.eventName() == ObjectStore::ObjectUpdatedEvent::event_name) {

        ObjectStore::ObjectChangedEvent &obj_changed_event = dynamic_cast<ObjectStore::ObjectChangedEvent&>(event);
        std::string object_id = obj_changed_event.objectId();
        ogs_info("%s with ID: %s", event.eventName().c_str(), object_id.c_str());

        sendToPackager((*objectStore())[object_id]);
    } else if (event.eventName() == "ObjectPushStart") {
        PushObjectIngester::ObjectPushEvent &obj_push_event = dynamic_cast<PushObjectIngester::ObjectPushEvent&>(event);
        const PushObjectIngester::Request &request(obj_push_event.request());
        const std::optional<std::string> &content_type(request.contentType());
        const std::string &url(request.urlPath());
        ogs_debug("Check mime_type [%s] is ok?", content_type?content_type.value().c_str():"<none>");
        if(!validate_push_url(distributionSession(), url)) {
            const_cast<PushObjectIngester::Request&>(request).setError(400, "Bad Request");
            event.preventDefault();
        }
        // event.preventDefault() if checks fail
    } else if (event.eventName() == PullObjectIngester::ObjectPullQueueExhaustedEvent::event_name) {
        /* this is a PULL list and we've finished it, so go INACTIVE */
        try {
            dynamic_cast<ObjectListController&>(event_service);
            /* A failed object is fetched again (refetchFailedPull() below), so an empty list can be followed by
               a retry that is queued or already under way: the list is finished only when no ingester has one. */
            bool retry_pending = false;
            {
                std::lock_guard<std::recursive_mutex> lock(m_pullObjectIngestersMutex);
                for (const auto &ingester : getPullObjectIngesters()) {
                    if (ingester && ingester->hasPendingFetches()) retry_pending = true;
                }
            }
            if (!retry_pending) {
                DistSessionState inactive_state;
                inactive_state = DistSessionState::VAL_INACTIVE;
                distributionSession().setState(inactive_state);
            }
        } catch (std::bad_cast &ex) {
            /* event came from one of my PullObjectIngesters, so resend to ourselves to avoid deleting active PullObjectIngester */
            sendEventAsynchronous(event.newClone());
        }
        event.preventDefault();
    } else if (event.eventName() == ObjectIngester::IngestFailedEvent::event_name) {
        /* Consistent with the manifest modes: a failed pull is retried, up to the configured number of
           consecutive failures, the failed object going to the back of the list so the others are fetched
           first. TS 26.502 does not say the objects must be sent in the order of the acquisition
           identifiers. The retry is not specified by 3GPP; it is an MBSTF feature. */
        refetchFailedPull(event);
    }
    ObjectController::processEvent(event, event_service);

    // TODO: Forward ingest and packager events for DistributionSessionSubscriptions notifications
    // else if (event.eventName() == "ObjectIngestFailed") { emitDataIngestFailedEvent(); }
    // else if (event.eventName() == "FluteSessionStarted") { emitSessionActivatedEvent(); }
    // else if (event.eventName() == "FluteSessionFailed") { emitServiceManagementFailureEvent(); }
    // else if (event.eventName() == "ObjectPushListening") { emitDataIngestSessionEstablished(); }
    // else if (event.eventName() == "ObjectPushClosed") { emitDataIngestSessionTerminated(); }
}

std::string ObjectListController::generateUUID() {
    uuid_t uuid;
    uuid_generate_random(uuid);
    char uuid_str[37];
    uuid_unparse(uuid, uuid_str);
    return std::string(uuid_str);
}

void ObjectListController::initPullObjectIngesters()
{
    std::optional<std::string> object_ingest_base_url = distributionSession().getObjectIngestBaseUrl();
    std::optional<std::string> object_distribution_base_url = distributionSession().objectDistributionBaseUrl();

    auto &pull_urls = distributionSession().getObjectAcquisitionPullUrls();
    if (pull_urls.has_value()) {
        std::list<PullObjectIngester::IngestItem> urls;

        for (auto &url : pull_urls.value()) {
            std::string obj_ingest_url;

            if (url.has_value()) {
                const std::string &url_str = url.value();
                if (object_ingest_base_url.has_value()) {
                    if (url_str.starts_with("https:") || url_str.starts_with("http:") || url_str.starts_with("//")) {
                        ogs_error("Invalid objectAcquisitionPullUrl when objectIngestBaseUrl is set: %s", url.value().c_str());
                        continue;
                    } else {
                        obj_ingest_url = object_ingest_base_url.value();
                        if (!obj_ingest_url.ends_with("/")) obj_ingest_url += "/";
                        obj_ingest_url += trim_slashes(url_str);
                    }

                }

                const auto metadata = objectStore()->findMetadataByURL(obj_ingest_url);
                if (metadata) {
                    /* refetch existing object */
                    urls.emplace_back(*metadata);
                } else {
                    /* fetch new URL */
                    urls.emplace_back(nextObjectId(), obj_ingest_url, url_str, object_ingest_base_url, object_distribution_base_url);
                }
            }
        }

        std::shared_ptr<PullObjectIngester> pull_obj_ingest(new PullObjectIngester(objectStore(), *this, urls));
        subscribeTo({PullObjectIngester::ObjectPullQueueExhaustedEvent::event_name}, *pull_obj_ingest);
        addPullObjectIngester(pull_obj_ingest);
    }
}


void ObjectListController::initPushObjectIngester()
{
    const std::string objIngestBaseUrl;

    PushObjectIngester *pushIngester = new PushObjectIngester(objectStore(), *this);

    {
        /* Empty when the push ingest server could not start; that failure has been reported as an
           ingest failure, and an empty base URL would be handed on as if it were one. */
        const std::string &ingest_base_url = pushIngester->getIngestServerPrefix();
        if (!ingest_base_url.empty()) distributionSession().setObjectIngestBaseUrl(ingest_base_url);
    }
    subscribeTo({"ObjectPushStart"}, *pushIngester);
    pushObjectIngester(pushIngester);
}

std::string ObjectListController::nextObjectId()
{
    return generateUUID();
}

void ObjectListController::reconfigurePushObjectIngester()
{
    auto &push_obj_ingester = pushObjectIngester();
    if (push_obj_ingester) {
        if (distributionSession().getObjectAcquisitionMethod() != "PUSH") {
            /* remove push_obj_ingester */
            pushObjectIngester(nullptr);
        } /* else the existing PushObjectIngester will just pick up the changes from the DistSession object */
    } else if (distributionSession().getObjectAcquisitionMethod() == "PUSH") {
        /* change from PULL to PUSH, so create PushObjectIngester */
        initPushObjectIngester();
    }
}

void ObjectListController::reconfigurePullObjectIngesters()
{
    removeAllPullObjectIngesters();
    /* create the ingesters if DistSession is not INACTIVE */
    if (distributionSession().getObjectAcquisitionMethod() == "PULL" &&
        distributionSession().getState() != DistSessionState::VAL_INACTIVE) {
        initPullObjectIngesters();
    }
}

void ObjectListController::reconfigureObjectPackager()
{
    /* only set the packager in the ACTIVE state */
    if (distributionSession().getState() == DistSessionState::VAL_ACTIVE) {
        // BUG FIX: this used to unconditionally call setObjectPackager(), which destroys and
        // fully recreates the FLUTE transmitter (re-reading a fresh TSI from the DistSession) on
        // every ACTIVE-state PATCH -- unlike ObjectStreamingController/ObjectCarouselController,
        // which live-patch an already-running transmitter's endpoint/rate/tunnel via
        // updateFluteInfo() and never touch TSI. Mirror that here: only fall back to a full
        // recreate if no packager exists yet.
        auto packager = getObjectListPackager();
        if (packager) {
            auto ssm_port = distributionSession().getSsmPort();
            const std::optional<std::string> &tunnel_addr = distributionSession().getTunnelAddr();
            uint32_t rate_limit = distributionSession().getRateLimit();
            in_port_t tunnel_port = distributionSession().getTunnelPortNumber();
            if (ssm_port) {
                packager->updateFluteInfo(ssm_port, rate_limit, tunnel_addr, tunnel_port);
            }
        } else {
            setObjectPackager();
        }
    }
}

namespace {
static const struct init { init() {ControllerFactory::registerController(new ControllerConstructor<ObjectListController>);};} g_init;
}

static bool validate_push_url(DistributionSession &distribution_session, const std::string &url)
{
    std::optional<std::string> object_acquisition_push_id = distribution_session.getObjectAcquisitionPushId();
    if (object_acquisition_push_id.has_value()) {
        std::string push_id = object_acquisition_push_id.value();
        std::string url_path(url);
        if ((push_id.front() == '/' && url_path.front() != '/')) {
            url_path = '/' + url_path;
        } else if ((url_path.front() == '/' && push_id.front() != '/')) {
            push_id = '/' + push_id;
        }
        if(push_id == url_path) {
            return true;
        } else {
            return false;
        }
    }

    return true;
}

static int validate_distribution_session(DistributionSession &distribution_session)
{
    if (distribution_session.getObjectAcquisitionMethod() == "PUSH" && distribution_session.getObjectDistributionOperatingMode() == "SINGLE") {
        std::optional<std::string> object_acquisition_push_id = distribution_session.getObjectAcquisitionPushId();
        if (object_acquisition_push_id.has_value()) {
            return 0;
        }
    }
    /* TS 26.502 V18.6.0 table 6.1-1, row OBJECT_SINGLE, for the pull-based object acquisition method:
       "shall cite a set of one or more object URLs as Object acquisition identifiers." Without one,
       nothing is ever pulled. */
    if (distribution_session.getObjectAcquisitionMethod() == "PULL") {
        const auto &pull_urls = distribution_session.getObjectAcquisitionPullUrls();
        if (!pull_urls.has_value() || pull_urls->empty()) {
            throw ModelException("must cite one or more object URLs for objDistributionOperatingMode SINGLE with PULL",
                                 "ObjDistributionData", "distSession.objDistributionData.objAcquisitionIdsPull",
                                 ProblemCause::MANDATORY_IE_MISSING);
        }
    }
    ObjectController::validateDistributionSession(distribution_session);

    return 1;
}

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
