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
#include <algorithm>
#include <chrono>
#include <cstring>
#include <exception>
#include <iostream>
#include <list>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>

#include <uuid/uuid.h>

#include "ogs-app.h"
#include "ogs-sbi.h" // include before "common.hh" to ensure correct logging domain

#include <libmpd++/BaseURL.hh>
#include <libmpd++/URI.hh>

#include "common.hh"
#include "DistributionSession.hh"
#include "ManifestHandler.hh"
#include "ManifestHandlerFactory.hh"
#include "MimeContentType.hh"
#include "ObjectController.hh"
#include "ObjectStore.hh"
#include "PullObjectIngester.hh"
#include "utilities.hh"
#include "openapi/model/ObjectManifest.h"

#include "ObjectManifestHandler.hh"

using namespace std::literals::chrono_literals;
using fiveg_mag_reftools::ModelException;
using reftools::mbstf::ObjectManifest;
using reftools::mbstf::Object;

LIBMPDPP_NAMESPACE_USING(BaseURL);
LIBMPDPP_NAMESPACE_USING(URI);

MBSTF_NAMESPACE_START

using time_type = std::chrono::system_clock::time_point;

static ObjectManifest ingest_manifest(const std::shared_ptr<ObjectStore::Object> &new_manifest);

ObjectManifestHandler::ObjectManifestHandler(const std::shared_ptr<ObjectStore::Object> &object, ObjectController *controller,
                                             bool pull_distribution)
    :ManifestHandler(controller, pull_distribution)
    ,m_objectManifestMutex(new decltype(m_objectManifestMutex)::element_type())
    ,m_objectManifest(ingest_manifest(object))
    ,m_objectMetadataCache()
    ,m_manifestFile(object)
    ,m_objectStreamingMode(false)
    ,m_distributionOffset()
    ,m_cleanUpTime()
    ,m_refreshManifest(false)
    ,m_objectCollectionMode(false)
{
    std::lock_guard<decltype(m_objectManifestMutex)::element_type> lock(*m_objectManifestMutex);
    auto now = datetime_type::clock::now();
    for (auto &obj : m_objectManifest.getObjects()) {
        if (!obj || !obj.value()) continue;
        auto fetch_time = now;
        auto &lft = obj.value()->getLatestFetchTime();
        if (lft && fetch_time >= iso8601_utc_str_to_time_point(lft.value())) {
            /* kept apart, so that a replacement manifest that moves the latestFetchTime on can have the object fetched */
            m_notScheduled.insert(obj.value().get());
            continue;
        }
        auto &eft = obj.value()->getEarliestFetchTime();
        if (eft) {
            auto eft_dt = iso8601_utc_str_to_time_point(eft.value());
            if (fetch_time < eft_dt) fetch_time = eft_dt;
        }
        m_objectMetadataCache.insert(std::make_pair(obj.value().get(), ObjectMetadataCache{fetch_time, false, false}));
    }
}

ObjectManifestHandler::~ObjectManifestHandler()
{
}

std::pair<ManifestHandler::time_type, ManifestHandler::ingest_list> ObjectManifestHandler::nextIngestItems()
{
    if (!m_manifestFile) {
        ogs_debug("No ObjectManifest file");
        return std::make_pair(ManifestHandler::time_type(), ManifestHandler::ingest_list());
    }

    ManifestHandler::time_type ingest_time;
    ManifestHandler::ingest_list ingest_items;

    auto current_time = std::chrono::system_clock::now();

    std::lock_guard<decltype(m_objectManifestMutex)::element_type> lock(*m_objectManifestMutex);

    if (m_pullDistribution) {
        auto &manifest_update_interval = m_objectManifest.getUpdateInterval();
        if (manifest_update_interval && !m_refreshManifest) {
            /* update manifest at last received time + update interval.
               The poll goes to the origin whatever lifetime the stored copy has left: the copy of an origin that sent no max-age is
               assumed fresh for ObjectStore::Metadata::cacheExpiry() seconds, and with that, a poll that reused the copy took no new
               receivedTime, so the same time came up again at once, and the manifest was never acquired again. The poll is still
               conditional on the entity tag and the date of the copy, so an unchanged manifest costs a 304.
               Basis: 3GPP TS 26.502 V19.6.0, clause 5.3A, and 3GPP TS 26.517 V19.3.0, clause 6.1.2, table 6.1.2-1 (updateInterval). */
            ingest_time = m_manifestFile->second.receivedTime() + std::chrono::seconds(manifest_update_interval.value());
            ingest_items.push_back(PullObjectIngester::IngestItem(m_manifestFile->second, std::nullopt, true));
            ogs_debug("%s", std::format("Added manifest refresh at {}", ingest_time).c_str());
        }
    }

    for (auto &obj : m_objectManifest.getObjects()) {
        /* No object, then skip this entry */
        if (!obj || !obj.value()) continue;

        /* If we've past the latest fetch time then skip this entry */
        auto &latest_fetch_time = obj.value()->getLatestFetchTime();
        datetime_type latest_fetch_dt;
        if (latest_fetch_time) {
            latest_fetch_dt = iso8601_utc_str_to_time_point(latest_fetch_time.value());
            if (latest_fetch_dt <= current_time) continue;
        }

        /* find the metadata entry for this object in the ObjectStore */
        auto &object_store = m_controller->objectStore();
        auto obj_locator = obj.value()->getLocator();
        auto obj_metadata_ptr = object_store->findMetadataByURL(obj_locator);

        auto it = m_objectMetadataCache.find(obj.value().get());
        if (it != m_objectMetadataCache.end() && !it->second.beenRequested) {
            ObjectStore::Metadata fetch_object_metadata;
            ManifestHandler::time_type obj_fetch_time = it->second.nextFetchTime;

            if (obj_metadata_ptr) {
                fetch_object_metadata = *obj_metadata_ptr;
                ogs_debug("%s", std::format("Object {} at {} to be refetched at {}", fetch_object_metadata.objectId(), obj_locator, obj_fetch_time).c_str());
            } else {
                fetch_object_metadata = ObjectStore::Metadata(nextObjectId(), std::string(), obj_locator, obj_locator, obj_locator, ObjectStore::Metadata::datetime_type());
                ogs_debug("%s", std::format("Object at {} to be fetched at {}", obj_locator, obj_fetch_time).c_str());
            }

            if (obj_fetch_time < current_time) obj_fetch_time = current_time;
            if (ingest_items.empty()) {
                ingest_time = obj_fetch_time;
            } else if (obj_fetch_time < ingest_time) {
                ogs_debug("Reset ingest list to contain the object");
                ingest_items.clear();
                ingest_time = obj_fetch_time;
            }
            if (ingest_time == obj_fetch_time) {
                ogs_debug("Adding object to ingest list");
                // The cache lifetime assumed for an object whose origin gave none is not cache control of the origin, so it must not hold back a check that is due.
                // Basis: 3GPP TS 26.517 V19.3.0, clause 6.1.2.
                const bool force_recache = obj_metadata_ptr && !obj_metadata_ptr->originCacheControl();
                ingest_items.push_back(PullObjectIngester::IngestItem(fetch_object_metadata, std::nullopt, force_recache));
            }
        }
    }

    if (m_objectStreamingMode) {
        for (auto &item : ingest_items) {
            // The availability of an object of a segment stream is worked out when its first byte arrives, not kept from an earlier fetch.
            // Basis: 3GPP TS 26.517 V19.3.0, clause 6.2.3.5.
            item.availabilityStartTime(std::nullopt).availabilityEndTime(std::nullopt);
            item.distributionOffset(m_distributionOffset.value_or(std::chrono::milliseconds(0))).cleanUpTime(m_cleanUpTime);
        }
    }

    ogs_debug("%s", std::format("Return {} items to be fetched at {}", ingest_items.size(), ingest_time).c_str());

    return std::make_pair(ingest_time, ingest_items);
}

ManifestHandler::durn_type ObjectManifestHandler::getDefaultDeadline()
{
    return 10s; /* wait up to 10 seconds for objects in the manifest to arrive */
}

bool ObjectManifestHandler::update(const std::shared_ptr<ObjectStore::Object> &new_manifest_obj)
{
    // Process the new ObjectManifest and see what has changed, throw an exception of the Object is not understood or invalid

    std::lock_guard<decltype(m_objectManifestMutex)::element_type> lock(*m_objectManifestMutex);
    auto new_manifest = ingest_manifest(new_manifest_obj);
    m_manifestFile = new_manifest_obj;

    m_objectManifest.setUpdateInterval(new_manifest.getUpdateInterval());

    const auto &new_objects = new_manifest.getObjects();
    const auto &old_objects = m_objectManifest.getObjects();
    ObjectManifest::ObjectsType to_del;
    for (auto old_it = old_objects.begin(); old_it != old_objects.end(); old_it++) {
        if (!*old_it || !old_it->value()) continue;
        auto new_it = std::find_if(new_objects.begin(), new_objects.end(), [&old_it](const auto &new_obj) -> bool {
                                    if (!new_obj || !new_obj.value()) return false;
                                    return (old_it->value()->getLocator() == new_obj.value()->getLocator());
                                });
        if (new_it == new_objects.end()) {
            /* object removed from carousel */
            auto &object_store = m_controller->objectStore();
            auto metadata = object_store->findMetadataByURL(old_it->value()->getLocator());
            /* An object of a segment stream that has left the list may still be waiting to be sent, and is dropped by the store once it is. */
            if (metadata && !m_objectStreamingMode) {
                object_store->removeObject(metadata->objectId());
            }
            m_objectMetadataCache.erase(old_it->value().get());
            m_notScheduled.erase(old_it->value().get());
            to_del.push_back(*old_it);
        } else {
            /* object same or update */
            (*old_it->value()) = std::move(*new_it->value());
            rescheduleFirstFetch(old_it->value());
            new_manifest.removeObjects(*new_it);
            updateCheckOfFetchedObject(old_it->value());
        }
    }

    for (const auto &obj : to_del) {
        m_objectManifest.removeObjects(obj);
    }

    auto now = datetime_type::clock::now();
    for (const auto &obj : new_objects) {
        if (!obj || !obj.value()) continue;
        auto fetch_time = now;
        auto &lft = obj.value()->getLatestFetchTime();
        if (lft && fetch_time >= iso8601_utc_str_to_time_point(lft.value())) continue;
        auto &eft = obj.value()->getEarliestFetchTime();
        if (eft) {
            auto eft_dt = iso8601_utc_str_to_time_point(eft.value());
            if (fetch_time < eft_dt) fetch_time = eft_dt;
        }
        m_objectMetadataCache.insert(std::make_pair(obj.value().get(), ObjectMetadataCache{fetch_time, false, false}));
        m_objectManifest.addObjects(obj);
    }

    m_refreshManifest = false;

    ObjectManifestChangeEvent evt;
    sendEventSynchronous(evt);

    return true; // update completed successfully
}

void ObjectManifestHandler::startedFetch(const PullObjectIngester::IngestItem &ingest_item)
{
    auto &api_objects = m_objectManifest.getObjects();
    auto api_obj_it = std::find_if(api_objects.begin(), api_objects.end(), [&ingest_item](const auto &obj) -> bool {
                            if (!obj || !obj.value()) return false;
                            if (ingest_item.acquisitionId() == obj.value()->getLocator()) return true;
                            return false;
                        });
    if (api_obj_it == api_objects.end()) {
        /* if the ingest item is the manifest, set the refreshing flag */
        if (ingest_item.objectId() == m_manifestFile->second.objectId()) {
            m_refreshManifest = true;
        }
    } else if (*api_obj_it && api_obj_it->value()) {
        auto obj_cache_it = m_objectMetadataCache.find(api_obj_it->value().get());
        if (obj_cache_it != m_objectMetadataCache.end()) {
            obj_cache_it->second.beenRequested = true;
        }
    }
}

void ObjectManifestHandler::rescheduleFirstFetch(const std::shared_ptr<Object> &object)
{
    // A replacement manifest holds for the objects it keeps: the first fetch of an object is no sooner than the earliestFetchTime that it gives now,
    // and an object left out of the schedule because its latestFetchTime had passed is fetched when the replacement moves that time on.
    // Basis: 3GPP TS 26.517 V19.3.0, clause 6.1.2.
    auto first_fetch = datetime_type::clock::now();
    const auto &lft = object->getLatestFetchTime();
    if (lft && first_fetch >= iso8601_utc_str_to_time_point(lft.value())) return; /* no first fetch is left */
    const auto &eft = object->getEarliestFetchTime();
    if (eft) {
        auto eft_dt = iso8601_utc_str_to_time_point(eft.value());
        if (first_fetch < eft_dt) first_fetch = eft_dt;
    }

    auto cache_it = m_objectMetadataCache.find(object.get());
    if (cache_it != m_objectMetadataCache.end()) {
        /* an object that is being fetched, or has been fetched and is checked for updates, is not given a first fetch again */
        if (!cache_it->second.beenRequested && !cache_it->second.updateCheck) cache_it->second.nextFetchTime = first_fetch;
    } else if (m_notScheduled.erase(object.get()) > 0) {
        m_objectMetadataCache.insert(std::make_pair(object.get(), ObjectMetadataCache{first_fetch, false, false}));
    }
}

std::string ObjectManifestHandler::nextObjectId()
{
    return generateUUID();
}

void ObjectManifestHandler::objectStreamingMode(bool object_streaming_mode, const std::optional<std::chrono::milliseconds> &distribution_offset,
                                                const std::optional<std::chrono::milliseconds> &clean_up_time)
{
    std::lock_guard<decltype(m_objectManifestMutex)::element_type> lock(*m_objectManifestMutex);
    m_objectStreamingMode = object_streaming_mode;
    /* The objects of a segment stream are distributed once, as those of a collection are, so keepUpdatedInterval is not acted on (see objectCollectionMode()). */
    if (object_streaming_mode) m_objectCollectionMode = true;
    m_distributionOffset = distribution_offset;
    m_cleanUpTime = clean_up_time;
}

const ObjectManifest::ObjectsType &ObjectManifestHandler::getObjects() const
{
    std::lock_guard<decltype(m_objectManifestMutex)::element_type> lock(*m_objectManifestMutex);
    return m_objectManifest.getObjects();
}

std::list<std::shared_ptr<Object> > ObjectManifestHandler::getActiveObjects() const
{
    std::lock_guard<decltype(m_objectManifestMutex)::element_type> lock(*m_objectManifestMutex);
    std::list<std::shared_ptr<Object> > retval;

    auto now = std::chrono::system_clock::now();

    for (const auto &obj : m_objectManifest.getObjects()) {
        if (!obj || !obj.value()) continue;
        const auto &eft = obj.value()->getEarliestFetchTime();
        if (eft && iso8601_utc_str_to_time_point(eft.value()) > now) continue;
        const auto &lft = obj.value()->getLatestFetchTime();
        if (lft && iso8601_utc_str_to_time_point(lft.value()) < now) continue;
        retval.push_back(obj.value());
    }

    return retval;
}

double ObjectManifestHandler::getRepetitionIntervalForUrl(const std::string &url) const
{
    std::lock_guard<decltype(m_objectManifestMutex)::element_type> lock(*m_objectManifestMutex);
    for (const auto &obj : m_objectManifest.getObjects()) {
        if (!obj || !obj.value()) continue;
        const auto &rep_interval = obj.value()->getRepetitionInterval();
        auto locator = obj.value()->getLocator();
        if (locator == url) {
            if (rep_interval) {
                ogs_debug("Object %s has %lfs repetition interval", url.c_str(), static_cast<double>(rep_interval.value())/1000.0);
                return static_cast<double>(rep_interval.value())/1000.0;
            }
            return NAN;
        }
    }
    return NAN;
}

bool ObjectManifestHandler::isObjectURLActive(const std::string &url) const
{
    std::lock_guard<decltype(m_objectManifestMutex)::element_type> lock(*m_objectManifestMutex);
    auto now = std::chrono::system_clock::now();
    for (const auto &obj : m_objectManifest.getObjects()) {
        if (!obj || !obj.value()) continue;
        const auto &locator = obj.value()->getLocator();
        if (locator == url) {
            const auto &eft = obj.value()->getEarliestFetchTime();
            if (eft && iso8601_utc_str_to_time_point(eft.value()) > now) return false;
            const auto &lft = obj.value()->getLatestFetchTime();
            if (lft && iso8601_utc_str_to_time_point(lft.value()) < now) return false;
            return true;
        }
    }
    return false;
}

std::optional<ObjectManifestHandler::datetime_type>
ObjectManifestHandler::nextUpdateCheck(const std::optional<int32_t> &keep_updated_interval, const datetime_type &last_check,
                                       const std::optional<datetime_type> &origin_cache_expires)
{
    // An object whose manifest entry has no keepUpdatedInterval is not fetched again to check it for updates, whatever its HTTP cache lifetime.
    // Basis: 3GPP TS 26.517 V19.3.0, clause 6.1.2.
    if (!keep_updated_interval) return std::nullopt;

    // Where the origin gave cache control, that and not the keepUpdatedInterval of the manifest says when the object is checked next.
    // Basis: 3GPP TS 26.517 V19.3.0, clause 6.1.2.
    if (origin_cache_expires) return origin_cache_expires;

    return last_check + std::chrono::seconds(keep_updated_interval.value());
}

void ObjectManifestHandler::objectCollectionMode(bool object_collection_mode)
{
    std::lock_guard<decltype(m_objectManifestMutex)::element_type> lock(*m_objectManifestMutex);
    m_objectCollectionMode = object_collection_mode;
}

void ObjectManifestHandler::finishRequest(const std::string &url)
{
    std::lock_guard<decltype(m_objectManifestMutex)::element_type> lock(*m_objectManifestMutex);
    auto &object_store = m_controller->objectStore();
    for (const auto &obj : m_objectManifest.getObjects()) {
        if (!obj || !obj.value()) continue;
        std::string obj_locator = obj.value()->getLocator();
        if (obj_locator == url) {
            auto obj_meta_it = m_objectMetadataCache.find(obj.value().get());
            if (obj_meta_it != m_objectMetadataCache.end()) {
                obj_meta_it->second.beenRequested = false;
                auto obj_metadata_ptr = object_store->findMetadataByURL(obj_locator);
                auto keep_updated_interval = keepUpdatedInterval(*obj.value());
                /* if we have the object, and its origin gave cache control, then the cache expiry that the origin gave is known */
                std::optional<datetime_type> origin_cache_expires;
                if (obj_metadata_ptr && obj_metadata_ptr->originCacheControl()) origin_cache_expires = obj_metadata_ptr->cacheExpires();
                std::optional<datetime_type> next_fetch_time =
                        nextUpdateCheck(keep_updated_interval, obj_meta_it->second.nextFetchTime, origin_cache_expires);

                if (next_fetch_time) {
                    obj_meta_it->second.nextFetchTime = next_fetch_time.value();
                    obj_meta_it->second.updateCheck = true;
                } else {
                    /* no next fetch time, so remove from updates */
                    m_objectMetadataCache.erase(obj_meta_it);
                }
                ObjectManifestChangeEvent evt;
                sendEventSynchronous(evt);
            }
        }
    }
}

/* private: */

std::optional<int32_t> ObjectManifestHandler::keepUpdatedInterval(const Object &object) const
{
    // The objects of an Object Collection are distributed only once, so their keepUpdatedInterval is not acted on.
    // Basis: 3GPP TS 26.517 V19.3.0, clause 6.1.2.
    if (m_objectCollectionMode) return std::nullopt;

    return object.getKeepUpdatedInterval();
}

void ObjectManifestHandler::updateCheckOfFetchedObject(const std::shared_ptr<Object> &object)
{
    auto keep_updated_interval = keepUpdatedInterval(*object);

    auto cache_it = m_objectMetadataCache.find(object.get());
    if (cache_it != m_objectMetadataCache.end()) {
        // A replacement manifest that takes the keepUpdatedInterval away from an object ends the check that was pending for it.
        // Basis: 3GPP TS 26.517 V19.3.0, clause 6.1.2.
        if (!keep_updated_interval && cache_it->second.updateCheck && !cache_it->second.beenRequested) m_objectMetadataCache.erase(cache_it);
        return;
    }

    // A replacement manifest can give an object with no check pending a keepUpdatedInterval, and it is then checked from when it was received.
    // Basis: 3GPP TS 26.517 V19.3.0, clause 6.1.2.
    if (!keep_updated_interval) return;

    auto &latest_fetch_time = object->getLatestFetchTime();
    if (latest_fetch_time && datetime_type::clock::now() >= iso8601_utc_str_to_time_point(latest_fetch_time.value())) return;

    auto obj_metadata_ptr = m_controller->objectStore()->findMetadataByURL(object->getLocator());
    if (!obj_metadata_ptr) return; /* not fetched yet, nothing to check */

    std::optional<datetime_type> origin_cache_expires;
    if (obj_metadata_ptr->originCacheControl()) origin_cache_expires = obj_metadata_ptr->cacheExpires();
    auto next_fetch_time = nextUpdateCheck(keep_updated_interval, obj_metadata_ptr->receivedTime(), origin_cache_expires);
    if (next_fetch_time) m_objectMetadataCache.insert(std::make_pair(object.get(), ObjectMetadataCache{next_fetch_time.value(), false, true}));
}

std::string ObjectManifestHandler::generateUUID() {
    uuid_t uuid;
    uuid_generate_random(uuid);
    char uuid_str[37];
    uuid_unparse(uuid, uuid_str);
    return std::string(uuid_str);
}

/* ManifestHandler registration */

const char *ObjectManifestHandler::manifestHandlerTypeName()
{
    static const char *const type = "3GPP MBS object manifest";
    return type;
}

static bool g_registered1 = ManifestHandlerFactory::registerManifestHandler("application/3gpp-mbs-object-manifest+json", new ManifestHandlerConstructorClass<ObjectManifestHandler>(), SUITABLE_FOR_CAROUSEL | SUITABLE_FOR_STREAMING);
static bool g_registered2 = ManifestHandlerFactory::registerManifestHandler("application/3gpp-mbs-object-manifest+json;version=Rel17", new ManifestHandlerConstructorClass<ObjectManifestHandler>(), SUITABLE_FOR_CAROUSEL | SUITABLE_FOR_STREAMING);
static bool g_registered3 = ManifestHandlerFactory::registerManifestHandler("application/3gpp-mbs-object-manifest+json;version=\"Rel17\"", new ManifestHandlerConstructorClass<ObjectManifestHandler>(), SUITABLE_FOR_CAROUSEL | SUITABLE_FOR_STREAMING);

/* local functions */

static ObjectManifest ingest_manifest(const std::shared_ptr<ObjectStore::Object> &new_manifest)
{
    auto &new_metadata = new_manifest->second;
    static const MimeContentType mime_type_obj_manifest("application/3gpp-mbs-object-manifest+json");
    MimeContentType new_mime_type(new_metadata.mediaType());
    ogs_debug("%s", std::format("ingest_manifest: mediaType() = {}", new_mime_type).c_str());
    if (mime_type_obj_manifest != new_mime_type ||
        (new_mime_type.hasParameter("version") && new_mime_type.parameter("version") != "Rel17")) {
        throw std::invalid_argument("Does not look like an ObjectManifest as the media type is invalid. Expected media type: application/3gpp-mbs-object-manifest+json;version=\"Rel17\"");
    }

    try {
        auto json = CJson::parse(std::string(reinterpret_cast<const char*>(new_manifest->first.data()), new_manifest->first.size()));
        return ObjectManifest(json, true);
    } catch (ModelException &ex) {
        ogs_debug("%s", std::format("Does not look like an ObjectManifest: {}", ex.what()).c_str());
        throw std::invalid_argument(std::format("Does not look like an ObjectManifest: {}", ex.what()));
    }
}

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
