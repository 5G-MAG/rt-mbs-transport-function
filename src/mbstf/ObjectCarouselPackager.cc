/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: ObjectCarouselPackager class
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
#include <cmath>
#include <chrono>
#include <exception>
#include <iostream>
#include <list>
#include <memory>
#include <optional>
#include <string>
#include <utility>

#include <netinet/in.h>

#include "ogs-app.h" // ogs_error(), ogs_info()
#include "ogs-sbi.h"
#include "Transmitter.h" // LibFlute

#include "common.hh"
#include "DistributionSession.hh"
#include "App.hh"
#include "Context.hh"
#include "ObjectController.hh"
#include "ObjectCarouselController.hh"
#include "ObjectListPackager.hh"
#include "ObjectManifestHandler.hh"
#include "ObjectPackager.hh"
#include "ObjectProtection.hh"
#include "ObjectStore.hh"
#include "openapi/model/Object.h"

#include "FecOtiHelper.hh"
#include "ObjectCarouselPackager.hh"

using namespace std::literals::chrono_literals;
using ApiObject = reftools::mbstf::Object;

MBSTF_NAMESPACE_START

// ObjectCarouselPackager::PackageItem

ObjectCarouselPackager::PackageItem::PackageItem(const std::shared_ptr<ObjectStore::Object> &object,
                                                 const std::shared_ptr<const ObjectManifestHandler> &manifest_handler)
    :m_object(object)
    ,m_repetitionInterval(manifest_handler->getRepetitionIntervalForUrl(object->second.getOriginalUrl()))
    ,m_nextTransmissionStart(ObjectCarouselPackager::time_type::clock::now())
{
}

ObjectCarouselPackager::PackageItem::PackageItem(const std::shared_ptr<ObjectStore::Object> &object,
                                                 const ObjectCarouselPackager::duration_type &repetition_interval)
    :m_object(object)
    ,m_repetitionInterval(repetition_interval)
    ,m_nextTransmissionStart(time_type::clock::now())
{
}

ObjectCarouselPackager::PackageItem::PackageItem(const PackageItem &other)
    :m_object(other.m_object)
    ,m_repetitionInterval(other.m_repetitionInterval)
    ,m_nextTransmissionStart(other.m_nextTransmissionStart)
{
}

ObjectCarouselPackager::PackageItem::PackageItem(PackageItem &&other)
    :m_object(std::move(other.m_object))
    ,m_repetitionInterval(std::move(other.m_repetitionInterval))
    ,m_nextTransmissionStart(std::move(other.m_nextTransmissionStart))
{
}

bool ObjectCarouselPackager::PackageItem::operator==(const std::shared_ptr<ApiObject> &obj) const
{
    if (!obj && !m_object) return true;
    if (!obj || !m_object) return false;
    const auto &locator = obj->getLocator();
    return locator == m_object->second.getFetchedUrl() ||
           locator == m_object->second.getOriginalUrl() ||
           locator == m_object->second.acquisitionId();
}

std::pair<ObjectCarouselPackager::time_type, ObjectCarouselPackager::time_type> ObjectCarouselPackager::PackageItem::nextTransmitStartWindow(double available_bit_rate) const
{
    auto obj_bit_size = m_object->first.size() * sizeof(ObjectStore::ObjectData::value_type) * 8;
    auto window_start = m_nextTransmissionStart;
    auto window_end = window_start;
    if (!std::isnan(m_repetitionInterval.count())) {
        window_end += std::chrono::duration_cast<time_type::duration>(m_repetitionInterval - duration_type(obj_bit_size/available_bit_rate));
    }
    return std::make_pair(window_start, window_end);
}

void ObjectCarouselPackager::PackageItem::startedTransmission(const ObjectCarouselPackager::duration_type &repetition_interval)
{
    auto now = time_type::clock::now();
    /* skip the transmission window start forward by m_repeatIntervals until we find the next start after now */
    while (m_nextTransmissionStart < now) {
        m_nextTransmissionStart += std::chrono::duration_cast<time_type::duration>(repetition_interval);
    }
}

// ObjectCarouselPackager

ObjectCarouselPackager::ObjectCarouselPackager(const std::shared_ptr<ObjectStore> &object_store, ObjectController &controller,
                                       const std::list<ObjectCarouselPackager::PackageItem> &objects_to_package,
                                       const SsmPort &ssm_port, uint32_t rate_limit, unsigned short mtu,
                                       const std::optional<std::string> &tunnel_address, in_port_t tunnel_port)
    :ObjectPackager(object_store, controller, ssm_port, rate_limit, mtu, tunnel_address, tunnel_port)
    ,m_packageItemsMutex(new decltype(m_packageItemsMutex)::element_type)
    ,m_packageItems(objects_to_package)
    ,m_packagingUpdateCondVar()
    ,m_tunnelEndpoint()
    ,m_streamsMutex(new decltype(m_streamsMutex)::element_type)
    ,m_streams()
    ,m_schedulingThread()
    ,m_schedulingRunning(false)
    ,m_schedulingCancel(false)
    ,m_maxStreams(0)
{
    if (tunnel_address) {
        m_tunnelEndpoint = boost::asio::ip::udp::endpoint(boost::asio::ip::make_address(tunnel_address.value()), tunnel_port);
    }
    /* An object waiting for its next repetition stays described in the FDT, and leaves it only when it leaves the carousel
       (remove(), flushQueue()). Basis: 3GPP TS 26.517 V19.3.0, clause 6.2.3.4. */
    retainTransmittedInFdt(true);
    startWorker();
    startScheduler();
}

ObjectCarouselPackager::ObjectCarouselPackager(const std::shared_ptr<ObjectStore> &object_store, ObjectController &controller,
                                       std::list<PackageItem> &&objects_to_package, const SsmPort &ssm_port,
                                       uint32_t rate_limit, unsigned short mtu, const std::optional<std::string> &tunnel_address, in_port_t tunnel_port)
    :ObjectPackager(object_store, controller, ssm_port, rate_limit, mtu, tunnel_address, tunnel_port)
    ,m_packageItemsMutex(new decltype(m_packageItemsMutex)::element_type)
    ,m_packageItems(std::move(objects_to_package))
    ,m_packagingUpdateCondVar()
    ,m_tunnelEndpoint()
    ,m_streamsMutex(new decltype(m_streamsMutex)::element_type)
    ,m_streams()
    ,m_schedulingThread()
    ,m_schedulingRunning(false)
    ,m_schedulingCancel(false)
    ,m_maxStreams(0)
{
    if (tunnel_address) {
        m_tunnelEndpoint = boost::asio::ip::udp::endpoint(boost::asio::ip::make_address(tunnel_address.value()), tunnel_port);
    }
    retainTransmittedInFdt(true);
    startWorker();
    startScheduler();
}

ObjectCarouselPackager::ObjectCarouselPackager(const std::shared_ptr<ObjectStore> &object_store, ObjectController &controller,
                                       const SsmPort &ssm_port, uint32_t rate_limit, unsigned short mtu,
                                       const std::optional<std::string> &tunnel_address, in_port_t tunnel_port,
                                       const std::optional<std::shared_ptr<reftools::mbstf::FECConfig>> &fec_information)
    :ObjectPackager(object_store, controller, ssm_port, rate_limit, mtu, tunnel_address, tunnel_port, fec_information)
    ,m_packageItemsMutex(new decltype(m_packageItemsMutex)::element_type)
    ,m_packageItems()
    ,m_packagingUpdateCondVar()
    ,m_tunnelEndpoint()
    ,m_streamsMutex(new decltype(m_streamsMutex)::element_type)
    ,m_streams()
    ,m_schedulingThread()
    ,m_schedulingRunning(false)
    ,m_schedulingCancel(false)
    ,m_maxStreams(0)
{
    if (tunnel_address) {
        m_tunnelEndpoint = boost::asio::ip::udp::endpoint(boost::asio::ip::make_address(tunnel_address.value()), tunnel_port);
    }
    retainTransmittedInFdt(true);
    startWorker();
    startScheduler();
}

ObjectCarouselPackager::~ObjectCarouselPackager() {
    abort();
    abortScheduler();
}

bool ObjectCarouselPackager::add(const PackageItem &item) {
    ogs_debug("ObjectCarouselPackager::add(): deactivating=%s", m_deactivating?"true":"false");
    if (m_deactivating) return false;
    std::lock_guard<decltype(m_packageItemsMutex)::element_type> lock(*m_packageItemsMutex);
    m_packageItems.remove_if([&item](const PackageItem &pkg_item) -> bool { return item.object()->second.objectId() == pkg_item.object()->second.objectId(); });
    m_packageItems.push_back(item);
    m_packagingUpdateCondVar.notify_all();
    return true;
}

bool ObjectCarouselPackager::add(PackageItem &&item) {
    ogs_debug("ObjectCarouselPackager::add(): deactivating=%s", m_deactivating?"true":"false");
    if (m_deactivating) return false;
    std::lock_guard<decltype(m_packageItemsMutex)::element_type> lock(*m_packageItemsMutex);
    m_packageItems.remove_if([&item](const PackageItem &pkg_item) -> bool { return item.object()->second.objectId() == pkg_item.object()->second.objectId(); });
    m_packageItems.push_back(std::move(item));
    m_packagingUpdateCondVar.notify_all();
    return true;
}

bool ObjectCarouselPackager::remove(const PackageItem &item) {
    std::lock_guard<decltype(m_packageItemsMutex)::element_type> lock(*m_packageItemsMutex);
    m_packageItems.remove_if([&item](const PackageItem &pkg_item) -> bool { return item.object()->second.objectId() == pkg_item.object()->second.objectId(); });
    /* An object that has left the carousel is no longer described, and is not sent on if its transmission is under way. */
    const uint32_t toi = item.toi();
    streamsDropToi(toi);
    withdrawFromFdt(toi);
    m_packagingUpdateCondVar.notify_all();
    return true;
}

bool ObjectCarouselPackager::updateFluteInfo(const SsmPort &ssm_port, uint32_t rate_limit,
                                             const std::optional<std::string> &tunnel_address, in_port_t tunnel_port)
{
    /* The scheduler sizes the carousel from rateLimit(), not from the Transmitter, so a new rate is
       set there too and the scheduler woken to re-check it: a carousel refused for exceeding its rate
       is scheduled again once the rate allows. Done before the Transmitter lock is taken, since the
       scheduler takes the package items lock first and the Transmitter lock inside it. */
    if (rate_limit != rateLimit()) {
        ogs_debug("Carousel rate changed from %u to %u kbps; re-checking the schedule", rateLimit(), rate_limit);
        {
            std::lock_guard<decltype(m_packageItemsMutex)::element_type> pkg_lock(*m_packageItemsMutex);
            setRateLimit(rate_limit);
        }
        m_packagingUpdateCondVar.notify_all();
    }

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
    if (rate_limit != m_transmitter->rate_limit()) {
        m_transmitter->rate_limit(rate_limit);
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

void ObjectCarouselPackager::doObjectPackage() {
    ensureTransmitter();
    std::optional<std::string> failure;
    {
        std::lock_guard<decltype(m_transmitterMutex)::element_type> lock(*m_transmitterMutex);
        failure = m_transmitterFailure;
    }
    if (failure) {
        /* Reported here and not where it happened: ensureTransmitter() runs under the transmitter
           lock, sometimes taken by its caller, and the report deactivates the session, which joins
           the threads that wait on that lock. */
        abort(); // on the worker thread this stops the loop without joining
        if (!m_transmitterFailureReported.exchange(true)) {
            errorInCarousel(failure.value(), m_transmitterFailureType);
        }
        return;
    }
    m_io.run_one();
}

void ObjectCarouselPackager::ensureTransmitter()
{
    std::lock_guard<decltype(m_transmitterMutex)::element_type> lock(*m_transmitterMutex);
    if (!m_transmitter && !m_transmitterFailure) {
        const auto &ssm_port = ssmPort();
        if (!ssm_port) return;
        /* The Distribution Session's own requested AL-FEC configuration, converted to the
           Transmitter-level FEC OTI. Without this the session is sent unprotected however it was
           provisioned. fecOtiFromFecConfig() rejects a scheme the MBMS Download Profile does not
           admit, which is a packaging failure for this session rather than a reason to send it
           without the protection it asked for. */
        std::optional<LibFlute::FecOti> content_fec_oti;
        uint32_t fec_redundancy_level = LibFlute::kDefaultFecRedundancyLevel;
        try {
            std::tie(content_fec_oti, fec_redundancy_level) = fecOtiFromFecConfig(fecInformation());
        } catch (const std::runtime_error &err) {
            ogs_error("Cannot apply the Distribution Session's FEC configuration, not transmitting: %s",
                      err.what());
            /* The session's own configuration was rejected, which no later pass resolves, so it is recorded as
               the failure it is and reported by doObjectPackage(), which marks the Distribution Session
               INACTIVE, as for a Transmitter that cannot be created. Returning with nothing recorded left the
               scheduler trying again on every cycle for ever. */
            m_transmitterFailure = std::string("Cannot apply the Distribution Session's FEC configuration, not transmitting: ") + err.what();
            m_transmitterFailureType = ObjectPackager::PackagingFailedEvent::FEC_CONFIGURATION_REJECTED;
            m_schedulingCancel = true;
            m_packagingUpdateCondVar.notify_all();
            return;
        }
        /* Opening the Transmitter's socket and event loop throws when descriptors or memory run out.
           Uncaught, that ended the process. Recorded here and reported by doObjectPackage(), which
           marks the Distribution Session INACTIVE; the scheduler stops now. */
        try {
        m_transmitter.reset(new LibFlute::Transmitter(ssm_port.destinationAddress(), static_cast<short>(ssm_port.port()), tsi(), mtu(),
                                                      rateLimit(), m_io, m_tunnelEndpoint,
                                                      LibFlute::FileDeliveryTable::FDT_NS_DRAFT_2005, true,
                                                      ssm_port.sourceAddress(),
                                                      content_fec_oti,
                                                      LibFlute::Profile::MBS,
                                                      fec_redundancy_level));
        configureNewTransmitter();
        } catch (const std::exception &err) {
            m_transmitterFailure = std::string("Cannot create the FLUTE Transmitter, not transmitting: ") + err.what();
            m_schedulingCancel = true;
            m_packagingUpdateCondVar.notify_all();
            return;
        }
        m_transmitter->register_completion_callback(
            [this](uint32_t toi) {
                ogs_debug("Object with TOI %d completed", toi);
                std::string toi_str(std::to_string(toi));
                try {
                    /* find stream containing current object with toi */
                    streamsRemoveToi(toi);
                } catch (std::out_of_range &ex) {
                    errorInCarousel(ex.what(), ObjectPackager::PackagingFailedEvent::RESOURCE_NOT_AVAILABLE);
                }
                bool queue_empty;
                {
                    std::lock_guard<decltype(m_transmitterMutex)::element_type> lock(*m_transmitterMutex);
                    queue_empty = (m_transmitter->number_of_files() + m_packageItems.size() == 0);
                }
                /* objectSendCompletion() was declared on this class (see the header) since it was
                   first written from ObjectListPackager's template for issue #51, but nothing here
                   ever called it: this completion callback only removed the finished stream and
                   returned. Established from git blame and left unfixed until now, per rule 14 --
                   without it, DistributionSession::haveEmptyQueue() is never called for a carousel,
                   so deactivate() below returning false (queue not yet empty at the moment it was
                   called) left nothing to ever finish the job; the Distribution Session would sit
                   in DEACTIVATING forever. */
                objectSendCompletion(toi_str, queue_empty);
                if (m_deactivating && queue_empty) {
                    ogs_debug("Deactivating FLUTE stream on last file");
                    {
                        std::lock_guard<decltype(m_transmitterMutex)::element_type> lock(*m_transmitterMutex);
                        m_transmitter->deactivate();
                    }
                    abort();
                    m_deactivating = false;
                }
            }
        );
    }
}

void ObjectCarouselPackager::objectSendCompletion(std::string &object_id, bool queue_empty)
{
    std::shared_ptr<Event> event(new ObjectPackager::ObjectSendCompleted(object_id, queue_empty));
    sendEventAsynchronous(event);
}

void ObjectCarouselPackager::flushQueue()
{
    std::lock_guard<std::recursive_mutex> lock(*m_packageItemsMutex);
    m_packageItems.clear();
    /* The carousel is empty, so nothing is described (refilled when the session is activated again). */
    {
        std::lock_guard<decltype(m_streamsMutex)::element_type> streams_lock(*m_streamsMutex);
        m_streams.clear();
    }
    withdrawAllFromFdt();
    m_packagingUpdateCondVar.notify_all();
}

bool ObjectCarouselPackager::deactivate()
{
    /* A carousel repeats until it is stopped, so its queue never drains and waiting for it left the
       session DEACTIVATING, still sending, with new items refused ever after. It is halted now.
       TS 26.502 V18.6.0 clause 4.6.1, step 4b: "As a result, the MBSTF shall cease sending MBS data packets to the MBUPF at reference point Nmb9" */
    abort();
    {
        std::lock_guard<decltype(m_transmitterMutex)::element_type> lock(*m_transmitterMutex);
        if (m_transmitter) m_transmitter->deactivate();
    }
    m_deactivating = false;
    return true;
}

bool ObjectCarouselPackager::streamsAllocateToi(const std::function<std::pair<uint32_t, std::shared_ptr<ObjectStore::Object> >()> &get_toi_fn)
{
    std::lock_guard<decltype(m_streamsMutex)::element_type> lock(*m_streamsMutex);
    if (m_streams.size() < m_maxStreams) {
        try {
            m_streams.insert(get_toi_fn());
        } catch (std::runtime_error &ex) {
            ogs_error("Unable to schedule carousel stream: %s", ex.what());
        }
        return true;
    }
    return false;
}

void ObjectCarouselPackager::streamsRemoveToi(uint32_t toi)
{
    std::lock_guard<decltype(m_streamsMutex)::element_type> lock(*m_streamsMutex);
    auto it = m_streams.find(toi);
    if (it != m_streams.end()) {
        it->second->second.lastSentNow();
        m_streams.erase(it);
        m_packagingUpdateCondVar.notify_all();
    }
}

void ObjectCarouselPackager::streamsDropToi(uint32_t toi)
{
    std::lock_guard<decltype(m_streamsMutex)::element_type> lock(*m_streamsMutex);
    if (m_streams.erase(toi)) m_packagingUpdateCondVar.notify_all();
}

void ObjectCarouselPackager::scheduleCarousel()
{
    /* copy list of package items */
    std::lock_guard<decltype(m_packageItemsMutex)::element_type> pkg_lock(*m_packageItemsMutex);
    if (m_packageItems.empty()) {
        ogs_debug("Empty schedule, wait for change");
        m_packagingUpdateCondVar.wait(*m_packageItemsMutex);
        return;
    }

    /* copy the package items list to filter for items to schedule */
    std::list<PackageItem> package_items(m_packageItems);

    /* fix repetition rates where unknown by allocating unknown items to the remaining bit rate */
    double known_bit_rate = 0.0;
    size_t unknown_rate_bits = 0;
    for (const auto &pkg_item : package_items) {
        double rep_interval = pkg_item.repetitionInterval().count();
        size_t obj_bit_size = pkg_item.object()->first.size()*sizeof(*pkg_item.object()->first.data())*8;
        if (!std::isnan(rep_interval)) {
            known_bit_rate += obj_bit_size / rep_interval;
        } else {
            unknown_rate_bits += obj_bit_size;
        }
    }
    double unknown_rep_interval = 0.0;
    double mbr = rateLimit()*1000.0;
    if (unknown_rate_bits) {
        unknown_rep_interval = unknown_rate_bits / (mbr - known_bit_rate);
    }
    for (auto &pkg_item : package_items) {
        double rep_interval = pkg_item.repetitionInterval().count();
        if (std::isnan(rep_interval)) {
            pkg_item.repetitionInterval(duration_type(unknown_rep_interval));
        }
    }

    /* find largest bitrate item and check total bit rate requirement */
    double max_obj_bit_rate = 0.0;
    double total_bit_rate = 0.0;
    for (const auto &pkg_item : package_items) {
        const auto &object = pkg_item.object();
        size_t obj_bit_size = object->first.size()*sizeof(*object->first.data())*8;
        double obj_bit_rate = obj_bit_size / pkg_item.repetitionInterval().count();
        //ogs_debug("%s", std::format("Object {} of {} bits repeats every {}s: bitrate = {}", object.second.getFetchedUrl(), obj_bit_size, pkg_item.repetitionInterval().count(), obj_bit_rate).c_str());
        if (obj_bit_rate > max_obj_bit_rate) max_obj_bit_rate = obj_bit_rate;
        total_bit_rate += obj_bit_rate;
    }
    if (total_bit_rate > mbr) {
        errorInCarousel(std::format("Carousel maximum bit rate exceeded: allocated {} bps, requires {} bps", mbr, total_bit_rate), ObjectPackager::PackagingFailedEvent::BIT_RATE_OVERFLOW);
        /* Waits for a change, as for an empty schedule: nothing will fit until the carousel's content or
           rate changes. Returning at once re-reported the same overflow on every pass of the scheduler,
           each report a notification queued for the event thread, until the queue filled and that
           thread blocked pushing into it: the MBSTF stopped answering and did not exit on SIGTERM. */
        m_packagingUpdateCondVar.wait(*m_packageItemsMutex);
        return;
    }

    /* calculate the maximum number of concurrently transmitted objects the maximim bit rate object will allow */
    m_maxStreams = static_cast<size_t>(mbr / max_obj_bit_rate);
    double avail_bitrate = mbr / m_maxStreams;

    //ogs_debug("%s", std::format("Highest Object bit rate = {}, Max concurrent objects = {}, Available bitrate per concurrent stream = {}", max_obj_bit_rate, m_maxStreams, avail_bitrate).c_str());

    /* remove any items currently being transmitted or not due for send until after now */
    auto now = time_type::clock::now();
    std::optional<time_type> next_start;
    std::erase_if(package_items, [this, &now, &next_start, avail_bitrate](const auto &item) -> bool {
            auto [start_min, start_deadline] = item.nextTransmitStartWindow(avail_bitrate);
            //ogs_debug("%s", std::format("Item {} to start transmission between {} and {}", item.object()->second.getFetchedUrl(), start_min, start_deadline).c_str());
            {
                std::lock_guard<decltype(m_streamsMutex)::element_type> lock(*m_streamsMutex);
                if (m_streams.find(item.toi()) != m_streams.end()) {
                    //ogs_debug("Item already being sent");
                    return true;
                }
            }
            if (start_min > now) {
                //ogs_debug("Item not due for transmission yet");
                if (!next_start || start_min < next_start.value()) {
                    next_start = start_min;
                }
                return true;
            }
            return false;
        });

    //ogs_debug("%s", std::format("There remains {} items awaiting scheduling", package_items.size()).c_str());

    /* If there are no items in the remaining list end scheduling now */
    if (package_items.empty()) {
        if (next_start) {
            //ogs_debug("%s", std::format("Nothing to schedule, sleeping until {} or scheduling change", next_start.value()).c_str());
            m_packagingUpdateCondVar.wait_until(*m_packageItemsMutex, next_start.value());
        } else {
            //ogs_debug("Nothing to schedule, waiting for scheduling change");
            m_packagingUpdateCondVar.wait(*m_packageItemsMutex);
        }
        return;
    }

    /* sort list of package items into order from earliest deadline to latest */
    package_items.sort([avail_bitrate](const auto &a, const auto &b) -> bool {
                     return a.nextTransmitStartWindow(avail_bitrate).second < b.nextTransmitStartWindow(avail_bitrate).second;
              });

    /* iterate through list allocating package items to streams until no streams left or no package items left */
    for (auto &pkg_item : package_items) {
        //ogs_debug("%s", std::format("Attempting to schedule {}", pkg_item.object()->second.getFetchedUrl()).c_str());
        if (streamsAllocateToi([this,&pkg_item]() -> std::pair<uint32_t, std::shared_ptr<ObjectStore::Object> > {
                std::lock_guard<decltype(m_transmitterMutex)::element_type> lock(*m_transmitterMutex);
                ensureTransmitter();
                /* ensureTransmitter() leaves m_transmitter unset when the session's own FEC
                   configuration was rejected (see its own comment above), logging the reason
                   there. Throwing here, rather than falling through to m_transmitter->send()
                   below, hands this attempt to streamsAllocateToi()'s existing catch, which
                   already treats a failed get_toi_fn() as "try this item again next cycle"
                   rather than crashing the scheduler. */
                if (!m_transmitter) {
                    throw std::runtime_error("no FLUTE Transmitter available for this session");
                }
                auto &metadata = pkg_item.object()->second;
                auto file_desc = metadata.fluteFileDescription();
                std::string location;
                std::string obj_ingest_base_url = metadata.objIngestBaseUrl().value_or(std::string());
                std::string obj_distribution_base_url = metadata.objDistributionBaseUrl().value_or(std::string());
                if (!obj_ingest_base_url.empty() && !obj_distribution_base_url.empty() &&
                    metadata.getFetchedUrl().starts_with(obj_ingest_base_url)) {
                    location = obj_distribution_base_url + metadata.getFetchedUrl().substr(obj_ingest_base_url.size());
                } else {
                    // Just use the fetched URL
                    location = metadata.getFetchedUrl();
                }
                /* What the FLUTE file holds: the object, or its DCF when the objects of the session are protected. */
                const objectprotection::Form send_form(objectprotection::sendForm(pkg_item.object()));
                const std::vector<unsigned char> &send_data = *send_form.data;
                if (!file_desc) {
                    metadata.fluteFileDescription(new LibFlute::Transmitter::FileDescription(location, send_data));
                    /* The accessor returns a copy of the pointer, so read the new one back. */
                    file_desc = metadata.fluteFileDescription();
                } else {
                    /* reset file description information if it's changed */
                    if (file_desc->file_entry().content_location != location) {
                        file_desc->set_content_location(location);
                    }
                    if (file_desc->data() != reinterpret_cast<const char*>(send_data.data())) {
                        file_desc->set_content(send_data);
                    }
                }

                /* set compression according to the object metadata */
                if (m_transmitter->can_compress_objects() && metadata.compressedSend()) {
                    file_desc->set_compression(LibFlute::Transmitter::FileDescription::CompressionAlgorithm::COMPRESSION_GZIP);
                } else {
                    file_desc->set_compression(LibFlute::Transmitter::FileDescription::CompressionAlgorithm::COMPRESSION_NONE);
                }

                /* update Cache expiry time */
                /* An object the origin sent already expired must not be announced expired: the MBS Client would not
                   cache it. It stays announced until it has been sent again in full, taken as twice its repetition
                   interval (the transmission being spread over one interval), and never less than the configured
                   minimum. */
                using fdt_time_type = LibFlute::Transmitter::FileDescription::date_time_type;
                const auto now = fdt_time_type::clock::now();
                auto earliest_expiry_after = std::chrono::duration_cast<fdt_time_type::duration>(
                        minimumObjectExpiry());
                if (!std::isnan(pkg_item.repetitionInterval().count())) {
                    earliest_expiry_after = std::max(earliest_expiry_after,
                            std::chrono::duration_cast<fdt_time_type::duration>(2 * pkg_item.repetitionInterval()));
                }
                file_desc->set_expiry_time(ObjectListPackager::fileExpiryTime(
                            pkg_item.object()->second.cacheExpires(), std::nullopt, now + 60s, now + earliest_expiry_after));

                /* update Content-Type */
                file_desc->set_content_type(send_form.mediaType);

                /* update ETag */
                file_desc->set_etag(pkg_item.object()->second.entityTag().value_or(std::string{}));

                /* add PackageItem to the FLUTE Transmitter as a current file */
                m_transmitter->send(file_desc);

                /* Return TOI to set in stream */
                return std::make_pair(pkg_item.toi(), pkg_item.object());
            })) {
            /* mark as transmission started to shift to next repeat window */
            ogs_debug("%s", std::format("Item {} scheduled at {} to be repeated after {}s", pkg_item.object()->second.getFetchedUrl(), time_type::clock::now(), pkg_item.repetitionInterval().count()).c_str());
            for (auto &item : m_packageItems) {
                if (item.object()->second.objectId() == pkg_item.object()->second.objectId()) {
                    item.startedTransmission(pkg_item.repetitionInterval());
                    break;
                }
            }
        } else {
            /* no more free streams, stop scheduling */
            //ogs_debug("No more streams available, waiting for scheduling change");
            m_packagingUpdateCondVar.wait(*m_packageItemsMutex);
            break;
        }
    }
}

std::chrono::milliseconds ObjectCarouselPackager::minimumObjectExpiry() const
{
    return App::self().context()->minimumObjectExpiry;
}

void ObjectCarouselPackager::errorInCarousel(const std::string &reason, ObjectPackager::PackagingFailedEvent::FailureType fail_type)
{
    /* log error */
    ogs_error("Error in Carousel: (%i) %s", fail_type, reason.c_str());

    ObjectPackager::PackagingFailedEvent packaging_failed(reason, fail_type);
    sendEventSynchronous(packaging_failed);
}

void ObjectCarouselPackager::startScheduler()
{
    if (!!m_schedulingRunning) return;
    if (!!m_schedulingCancel) return;
    if (m_schedulingThread.joinable()) m_schedulingThread.detach();
    m_schedulingThread = std::thread([this](void *dummy) -> void {
            m_schedulingRunning = true;
            ensureTransmitter();
            while (!m_schedulingCancel) {
                try {
                    scheduleCarousel();
                } catch (std::overflow_error &ex) {
                    errorInCarousel(ex.what(), ObjectPackager::PackagingFailedEvent::BIT_RATE_OVERFLOW);
                }
            }
            m_schedulingRunning = false;
        }, nullptr);
}

void ObjectCarouselPackager::abortScheduler()
{
    m_schedulingCancel = true;
    m_packagingUpdateCondVar.notify_all();
    if (m_schedulingThread.get_id() != std::this_thread::get_id() && m_schedulingThread.joinable()) {
        m_schedulingThread.join();
    }
}

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
