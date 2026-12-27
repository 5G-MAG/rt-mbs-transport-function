/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: ObjectListPackager class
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

#include <chrono>
#include <cmath>
#include <exception>
#include <iostream>
#include <list>
#include <memory>
#include <optional>
#include <string>

#include <netinet/in.h>

#include "ogs-app.h" // ogs_error(), ogs_info()

#include "FecOtiHelper.hh"
#include "ogs-sbi.h"
#include "Transmitter.h" // LibFlute

#include "common.hh"
#include "App.hh"
#include "Context.hh"
#include "ObjectController.hh"
#include "ObjectListController.hh"
#include "ObjectPackager.hh"
#include "ObjectProtection.hh"
#include "ObjectStore.hh"
#include "SsmPort.hh"

#include "ObjectListPackager.hh"

using namespace std::literals::chrono_literals;

MBSTF_NAMESPACE_START

// ObjectListPackager::PackageItem

ObjectListPackager::PackageItem::PackageItem()
    :m_object()
    ,m_deadline()
{
}

ObjectListPackager::PackageItem::PackageItem(const std::shared_ptr<ObjectStore::Object> &object, const std::optional<time_type> &deadline)
    :m_object(object)
    ,m_deadline(deadline)
{
}

ObjectListPackager::PackageItem::PackageItem(const PackageItem &other)
    :m_object(other.m_object)
    ,m_deadline(other.m_deadline)
{
}

ObjectListPackager::PackageItem::PackageItem(PackageItem &&other)
    :m_object(std::move(other.m_object))
    ,m_deadline(std::move(other.m_deadline))
{
}

ObjectListPackager::PackageItem &ObjectListPackager::PackageItem::operator=(const PackageItem &other)
{
    m_object = other.m_object;
    m_deadline = other.m_deadline;
    return *this;
}

ObjectListPackager::PackageItem &ObjectListPackager::PackageItem::operator=(PackageItem &&other)
{
    m_object = std::move(other.m_object);
    m_deadline = std::move(other.m_deadline);
    return *this;
}

// ObjectListPackager

ObjectListPackager::ObjectListPackager(const std::shared_ptr<ObjectStore> &object_store, ObjectController &controller,
                                       const std::list<PackageItem> &object_to_package, const SsmPort &ssm_port,
                                       uint32_t rateLimit, unsigned short mtu, const std::optional<std::string> &tunnel_address,
                                       in_port_t tunnel_port)
    :ObjectPackager(object_store, controller, ssm_port, rateLimit, mtu, tunnel_address, tunnel_port)
    ,m_packageItemsMutex (new decltype(m_packageItemsMutex)::element_type)
    ,m_packageItems(object_to_package)
    ,m_tunnelEndpoint()
{
    sortListByPolicy();
    if (tunnel_address) {
        m_tunnelEndpoint = boost::asio::ip::udp::endpoint(boost::asio::ip::make_address(tunnel_address.value()), tunnel_port);
    }
    startWorker();
}

ObjectListPackager::ObjectListPackager(const std::shared_ptr<ObjectStore> &object_store, ObjectController &controller,
                                       std::list<PackageItem> &&object_to_package, const SsmPort &ssm_port, uint32_t rateLimit,
                                       unsigned short mtu, const std::optional<std::string> &tunnel_address, in_port_t tunnel_port)
    :ObjectPackager(object_store, controller, ssm_port, rateLimit, mtu, tunnel_address, tunnel_port)
    ,m_packageItemsMutex (new decltype(m_packageItemsMutex)::element_type)
    ,m_packageItems(std::move(object_to_package))
    ,m_tunnelEndpoint()
{
    sortListByPolicy();
    if (tunnel_address) {
        m_tunnelEndpoint = boost::asio::ip::udp::endpoint(boost::asio::ip::make_address(tunnel_address.value()), tunnel_port);
    }
    startWorker();
}

ObjectListPackager::ObjectListPackager(const std::shared_ptr<ObjectStore> &object_store, ObjectController &controller,
                                       const SsmPort &ssm_port, uint32_t rateLimit, unsigned short mtu,
                                       const std::optional<std::string> &tunnel_address, in_port_t tunnel_port,
                                       const std::optional<std::shared_ptr<reftools::mbstf::FECConfig>> &fec_information)
    :ObjectPackager(object_store, controller, ssm_port, rateLimit, mtu, tunnel_address, tunnel_port, fec_information)
    ,m_packageItemsMutex (new decltype(m_packageItemsMutex)::element_type)
    ,m_packageItems()
    ,m_tunnelEndpoint()
{
    if (tunnel_address) {
        m_tunnelEndpoint = boost::asio::ip::udp::endpoint(boost::asio::ip::make_address(tunnel_address.value()), tunnel_port);
    }
    startWorker();
}

ObjectListPackager::~ObjectListPackager() {
    abort();
}

bool ObjectListPackager::add(const PackageItem &item) {
    ogs_debug("ObjectListPackager::add(): deactivating=%s", m_deactivating?"true":"false");
    if (m_deactivating) return false;
    std::lock_guard<std::recursive_mutex> lock(*m_packageItemsMutex);
    m_packageItems.remove_if([&item](const PackageItem &pkg_item) -> bool { return item.object()->second.objectId() == pkg_item.object()->second.objectId(); });
    m_packageItems.push_back(item);
    sortListByPolicy();
    return true;
}

bool ObjectListPackager::add(PackageItem &&item) {
    ogs_debug("ObjectListPackager::add(): deactivating=%s", m_deactivating?"true":"false");
    if (m_deactivating) return false;
    std::lock_guard<std::recursive_mutex> lock(*m_packageItemsMutex);
    m_packageItems.remove_if([&item](const PackageItem &pkg_item) -> bool { return item.object()->second.objectId() == pkg_item.object()->second.objectId(); });
    m_packageItems.push_back(std::move(item));
    sortListByPolicy();
    return true;
}

bool ObjectListPackager::updateFluteInfo(const SsmPort &ssm_port, uint32_t rateLimit,
                                         const std::optional<std::string> &tunnel_address, in_port_t tunnel_port)
{
    std::lock_guard<decltype(m_transmitterMutex)::element_type> lock(*m_transmitterMutex);

    /* Do nothing if we don't have a Transmitter */
    if (!m_transmitter) return false;

    /* set SSM address if it has changed */
    boost::asio::ip::udp::endpoint dest_addr(boost::asio::ip::make_address(ssm_port.destinationAddress()), ssm_port.port());
    if (dest_addr != m_transmitter->endpoint()) {
        m_transmitter->endpoint(dest_addr);
    }
    const auto &source_addr = ssm_port.sourceAddress();
    std::optional<boost::asio::ip::address> src_addr;
    if (source_addr) {
        src_addr = boost::asio::ip::make_address(source_addr.value());
    }
    if (src_addr != m_transmitter->source_address()) {
        m_transmitter->source_address(src_addr);
    }

    /* set new MBR if it has changed */
    if (rateLimit != m_transmitter->rate_limit()) {
        m_transmitter->rate_limit(rateLimit);
    }

    /* set new tunnel address if it has changed */
    auto curr_tun_addr = m_transmitter->udp_tunnel_address();
    if (tunnel_address) {
        m_tunnelEndpoint = boost::asio::ip::udp::endpoint(boost::asio::ip::make_address(tunnel_address.value()), tunnel_port);
    } else {
        m_tunnelEndpoint = std::nullopt;
    }
    if (curr_tun_addr != m_tunnelEndpoint) {
        m_transmitter->udp_tunnel_address(m_tunnelEndpoint);
    }

    /* the dscpMarking of the session may have changed */
    applyTrafficClass();

    return true;
}

void ObjectListPackager::doObjectPackage() {
    const SsmPort &ssm_port = ssmPort();

    if (!ssm_port) return;

    {
        std::lock_guard<decltype(m_transmitterMutex)::element_type> lock(*m_transmitterMutex);

        if (!m_transmitter) {
            /* The Distribution Session's own requested AL-FEC configuration, converted to the
               Transmitter-level FEC OTI. Without this the session is sent unprotected however it
               was provisioned. fecOtiFromFecConfig() rejects a scheme the MBMS Download Profile
               does not admit, which is a packaging failure for this session rather than a reason
               to send it without the protection it asked for. */
            std::optional<LibFlute::FecOti> content_fec_oti;
            uint32_t fec_redundancy_level = LibFlute::kDefaultFecRedundancyLevel;
            try {
                std::tie(content_fec_oti, fec_redundancy_level) = fecOtiFromFecConfig(fecInformation());
            } catch (const std::runtime_error &err) {
                ogs_error("Cannot apply the Distribution Session's FEC configuration, not transmitting: %s",
                          err.what());
                /* Nothing about this failure will resolve itself on a later pass -- the session's own
                   FEC configuration is what was rejected, so this same exception fires again on the
                   worker's very next iteration with no Transmitter ever coming into existence. Report
                   it as the packaging failure it is, synchronously so ObjectController's own handler
                   (which marks the Distribution Session INACTIVE for any PackagingFailedEvent) has
                   done so before the worker stops, then abort() rather than leave the worker spinning
                   this catch block forever. */
                ObjectPackager::PackagingFailedEvent packaging_failed(
                        err.what(), ObjectPackager::PackagingFailedEvent::FEC_CONFIGURATION_REJECTED);
                sendEventSynchronous(packaging_failed);
                abort();
                return;
            }
            /* Opening the Transmitter's socket and event loop throws when descriptors or memory run out.
               Uncaught on this worker thread, that ended the process. Reported like the FEC rejection
               above, so the Distribution Session is marked INACTIVE, and the worker stops. */
            try {
            m_fecRepairPercent = content_fec_oti ? fec_redundancy_level : 0;
            m_transmitter.reset(new LibFlute::Transmitter(
                    ssm_port.destinationAddress(),
                    static_cast<short>(ssm_port.port()),
                    tsi(),
                    mtu(),
                    rateLimit(),
                    m_io,
                    m_tunnelEndpoint,
                    LibFlute::FileDeliveryTable::FDT_NS_DRAFT_2005,
                    true,
                    ssm_port.sourceAddress(),
                    content_fec_oti,
                    LibFlute::Profile::MBS,
                    fec_redundancy_level));
            configureNewTransmitter();
            } catch (const std::exception &err) {
                ogs_error("Cannot create the FLUTE Transmitter, not transmitting: %s", err.what());
                ObjectPackager::PackagingFailedEvent packaging_failed(
                        err.what(), ObjectPackager::PackagingFailedEvent::RESOURCE_NOT_AVAILABLE);
                sendEventSynchronous(packaging_failed);
                abort();
                return;
            }
            m_transmitter->register_completion_callback(
                    [this](uint32_t toi) {
                        ogs_debug("FLUTE Transmitter has %zu files left, packager has %zu files left", m_transmitter->number_of_files(), m_packageItems.size());
                        bool queue_empty;
                        {
                            std::lock_guard<decltype(m_transmitterMutex)::element_type> lock(*m_transmitterMutex);
                            queue_empty = (m_transmitter->number_of_files() + m_packageItems.size() == 0);
                        }
                        if (m_queuedToi == toi) {
                            m_queued = false;
                            m_currentObject->second.lastSentNow();
                            m_currentObject.reset();
                            objectSendCompletion(m_queuedObjectId, queue_empty);
                            ogs_info("Transmitted: Object with TOI: %d", toi);
                        } else {
                            ogs_error("Unscheduled completion of Object with TOI: %d", toi);
                        }
                        if (m_deactivating && queue_empty) {
                            /* The Transmitter was already told to defer-deactivate, in
                               doObjectPackage() above, once m_packageItems went empty; it has
                               done so itself by the time this fires for the last file, so only
                               this packager's own bookkeeping (worker thread, m_deactivating)
                               remains to close out here. */
                            ogs_debug("Deactivating FLUTE stream on last file");
                            abort();
                            m_deactivating = false;
                        }
                    });

            // emitFluteSessionStartedEvent();
        }
    }

    PackageItem item;
    bool items_empty = false;

    {
        std::lock_guard<std::recursive_mutex> lock(*m_packageItemsMutex);

        if (!m_packageItems.empty() && !m_queued) {
            item = m_packageItems.front();
            m_packageItems.pop_front();
        }
        items_empty = m_packageItems.empty();
    }

    if (item) {
        std::string location;
        m_currentObject = item.object();
        m_queuedObjectId = m_currentObject->second.objectId();
        /* What the FLUTE file holds: the object, or its DCF when the objects of the session are protected. */
        const objectprotection::Form sendForm(objectprotection::sendForm(m_currentObject));
        const std::vector<unsigned char> &objData = *sendForm.data;
        ObjectStore::Metadata &metadata = m_currentObject->second;
        std::string obj_ingest_base_url = metadata.objIngestBaseUrl().value_or(std::string());
        std::string obj_distribution_base_url = metadata.objDistributionBaseUrl().value_or(std::string());

        // If we need to substitute objIngestBaseUrl for objDistributionBaseUrl then do so
        if (!obj_ingest_base_url.empty() && !obj_distribution_base_url.empty() &&
            metadata.getFetchedUrl().starts_with(obj_ingest_base_url)) {
            location = obj_distribution_base_url + metadata.getFetchedUrl().substr(obj_ingest_base_url.size());
        } else {
            // Just use the fetched URL
            location = metadata.getFetchedUrl();
        }
        std::shared_ptr<LibFlute::Transmitter::FileDescription> file_desc(metadata.fluteFileDescription());
        {
            std::lock_guard<decltype(m_transmitterMutex)::element_type> lock(*m_transmitterMutex);
            if (!file_desc) {
                ogs_debug("New FileDescription(%s, ...)", location.c_str());
                file_desc.reset(new LibFlute::Transmitter::FileDescription(location, objData));
                metadata.fluteFileDescription(file_desc);
            } else {
                ogs_debug("Existing FileDescription(%s, ...)", file_desc->file_entry().content_location.c_str());
                if (file_desc->file_entry().content_location != location) {
                    file_desc->set_content_location(location);
                    ogs_debug("Set FileDescription location to %s", location.c_str());
                }
                if (file_desc->data() != reinterpret_cast<const char*>(objData.data())) {
                    file_desc->set_content(objData);
                    ogs_debug("Set FileDescription object data");
                }
            }

            if (m_transmitter->can_compress_objects() && metadata.compressedSend()) {
                file_desc->set_compression(LibFlute::Transmitter::FileDescription::CompressionAlgorithm::COMPRESSION_GZIP);
            } else {
                file_desc->set_compression(LibFlute::Transmitter::FileDescription::CompressionAlgorithm::COMPRESSION_NONE);
            }

            m_queued = true;

            // File@Expires is no later than the object's availability start time, and no later than its end time.
            // Basis: 3GPP TS 26.517 V19.3.0, clause 6.2.3.5.
            // The 60s fallback is the pre-existing behaviour for an object whose ingest response carried no expiry, and rests on no clause.
            const auto now = time_type::clock::now();
            const auto min_expiry = minimumObjectExpiry();
            const auto expires_at = fileExpiryTime(metadata.cacheExpires(), metadata.availabilityEndTime(),
                                                   now + 60s,
                                                   min_expiry ? std::optional<time_type>(now + *min_expiry)
                                                              : std::nullopt,
                                                   metadata.availabilityStartTime());
            file_desc->set_expiry_time(expires_at);

            // TS 26.517 V18.6.0 clause 6.2.3.5: "-The Cache-Control@Expires attribute shall be used to
            // indicate the availability end time of the object." Left unset when the object has no
            // availability end time, which emits no Cache-Control element at all; the profiled schema
            // makes the element minOccurs="0", so its absence is valid and says nothing false.
            const auto &availability_end = metadata.availabilityEndTime();
            if (availability_end) {
                file_desc->set_cache_expiry_time(*availability_end);
            }

            file_desc->set_content_type(sendForm.mediaType);

            const auto &entity_tag = metadata.entityTag();
            if (entity_tag) {
                file_desc->set_etag(entity_tag.value());
            }

            // The sending cannot be sped up, so an object that cannot reach the client by its availability start time is reported.
            // Basis: 3GPP TS 26.517 V19.3.0, clause 6.2.3.5.
            const auto &availability_start = metadata.availabilityStartTime();
            const bool sent_before = metadata.lastSent().time_since_epoch().count() != 0; /* a repeat of an object is not late for its first availability */
            if (availability_start && !sent_before && !canBeDeliveredByAvailabilityStart(now, objData.size(), rateLimit(), m_fecRepairPercent, *availability_start)) {
                ogs_warn("The object %s (%zu octets) cannot be sent at %u kbit/s by its availability start time, which is %lld ms away: raise the bit rate or the distribution offset",
                         location.c_str(), objData.size(), rateLimit(),
                         static_cast<long long>(std::chrono::duration_cast<std::chrono::milliseconds>(*availability_start - now).count()));
            }

            m_queuedToi = m_transmitter->send(file_desc);
        }
    }

    /* After the send above: when items_empty is set the item just popped is the last one, and a
       Transmitter told to defer-deactivate while it holds no file deactivates at once, which
       would drop that object. */
    if (m_deactivating && items_empty) {
        /* Once m_packageItems is empty and m_deactivating is set, add() above refuses every new
           item (see add(), which checks m_deactivating first), so nothing else will ever reach
           the Transmitter for this session. That makes it safe to hand the rest of the wait to
           the Transmitter itself: it already knows exactly what it still has queued and when the
           last of it goes out, which is what finish_file_transmissions exists for -- "This allows
           applications to request deactivation without waiting for completion callbacks and
           checking number_of_files()" (Transmitter.h). Calling this again on every loop iteration
           until the completion callback below clears m_deactivating is harmless: deactivate() is a
           no-op once the Transmitter is already inactive. */
        std::lock_guard<decltype(m_transmitterMutex)::element_type> lock(*m_transmitterMutex);
        if (m_transmitter) m_transmitter->deactivate(true);
    }

    m_io.run_one();
}

std::chrono::milliseconds ObjectListPackager::transmissionTime(size_t object_octets, uint32_t rate_limit_kbps, uint32_t fec_repair_percent)
{
    if (rate_limit_kbps == 0) return std::chrono::milliseconds(0);
    const double bits = static_cast<double>(object_octets) * 8.0 * (1.0 + static_cast<double>(fec_repair_percent) / 100.0);
    return std::chrono::milliseconds(static_cast<long long>(std::ceil(bits / static_cast<double>(rate_limit_kbps))));
}

bool ObjectListPackager::canBeDeliveredByAvailabilityStart(const time_type &start_of_transmission, size_t object_octets, uint32_t rate_limit_kbps,
                                                           uint32_t fec_repair_percent, const time_type &availability_start_time)
{
    return start_of_transmission + std::chrono::duration_cast<time_type::duration>(transmissionTime(object_octets, rate_limit_kbps, fec_repair_percent))
                <= availability_start_time;
}

std::optional<std::chrono::milliseconds> ObjectListPackager::minimumObjectExpiry() const
{
    const auto &ctx = App::self().context();
    if (ctx) return ctx->minimumObjectExpiry;
    return std::nullopt;
}

void ObjectListPackager::sortListByPolicy() {
    m_packageItems.sort([](const PackageItem &a, const PackageItem &b) {
        if (a.deadline().has_value() && b.deadline().has_value()) {
            return a.deadline() < b.deadline();
        }
        return a.deadline().has_value();
    });
}

void ObjectListPackager::objectSendCompletion(std::string &object_id, bool queue_empty)
{
    std::shared_ptr<Event> event(new ObjectListPackager::ObjectSendCompleted(object_id, queue_empty));
    sendEventAsynchronous(event);
}

void ObjectListPackager::flushQueue()
{
    std::lock_guard<std::recursive_mutex> lock(*m_packageItemsMutex);
    m_packageItems.clear();
    /* A collection kept described after it was sent is no longer described once it is flushed. */
    if (retainTransmittedInFdt()) withdrawAllFromFdt();
}

bool ObjectListPackager::deactivate()
{
    m_deactivating = true;
    bool queue_empty;
    {
        std::lock_guard<decltype(m_transmitterMutex)::element_type> lock(*m_transmitterMutex);
        /* No Transmitter when it could not be created or the FEC configuration was rejected; both
           report a packaging failure, which deactivates the session and so reaches here. */
        const size_t transmitter_files = m_transmitter ? m_transmitter->number_of_files() : 0;
        ogs_debug("FLUTE Transmitter has %zu files left, packager has %zu files left", transmitter_files, m_packageItems.size());
        queue_empty = (transmitter_files + m_packageItems.size() == 0);
    }
    if (queue_empty) {
        ogs_debug("Deactivating FLUTE stream, no files to purge");
        abort();
        {
            std::lock_guard<decltype(m_transmitterMutex)::element_type> lock(*m_transmitterMutex);
            if (m_transmitter) m_transmitter->deactivate();
        }
        m_deactivating = false;
        return true;
    }
    return false;
}

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
