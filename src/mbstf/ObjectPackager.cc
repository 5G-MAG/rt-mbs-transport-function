/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: Object packager base class
 ******************************************************************************
 * Copyright: (C)2024-2026 British Broadcasting Corporation
 * Author(s): Dev Audsin <dev.audsin@bbc.co.uk>
 *            David Waring <david.waring2@bbc.co.uk>
 * License: 5G-MAG Public License v1
 *
 * For full license terms please see the LICENSE file distributed with this
 * program. If this file is missing then the license can be retrieved from
 * https://drive.google.com/file/d/1cinCiA778IErENZ3JN52VFW-1ffHpx7Z/view
 */
// Open5GS includes
#include "ogs-sbi.h" // include before "common.hh" to get correct logging domain

// STL includes
#include <sstream>
#include <string>

// spdlog includes
#include "spdlog/spdlog.h"

// boost includes
#include <boost/system/system_error.hpp>

// rt-libflute includes
#include "Transmitter.h"

// local includes
#include "common.hh"
#include "ObjectController.hh"
#include "ObjectProtection.hh"
#include "DistributionSession.hh"
#include "TrafficClass.hh"
#include "openapi/model/CreateReqData.h"
#include "openapi/model/DistSession.h"

// this class include
#include "ObjectPackager.hh"

MBSTF_NAMESPACE_START

std::string ObjectPackager::PackagingFailedEvent::reprString() const
{
    std::ostringstream oss;
    oss << "ObjectPackager::" << event_name << "(reason=\"" << m_reason << "\", type=" << m_failureType << ")";
    return oss.str();
}

// Prevent spdlog default logger being deleted too early on exit.
auto spdlog_logger = spdlog::default_logger();

ObjectPackager::~ObjectPackager()
{
    abort();
    std::lock_guard<decltype(m_transmitterMutex)::element_type> lock(*m_transmitterMutex);
    m_transmitter.reset();
}

void ObjectPackager::workerLoop(ObjectPackager *packager)
{
    packager->m_workerRunning = true;
    while(!packager->m_workerCancel){
       packager->doObjectPackage();
    }
    packager->m_workerRunning = false;
}

ObjectPackager& ObjectPackager::setSsmPort(const SsmPort &ssm_port) {
    m_ssmPort = ssm_port;
    return *this;
}

ObjectPackager& ObjectPackager::setMtu(unsigned short mtu) {
    m_mtu = mtu;
    return *this;
}

ObjectPackager& ObjectPackager::setRateLimit(uint32_t rateLimit) {
    m_rateLimit = rateLimit;
    return *this;
}

void ObjectPackager::activate()
{
    if (m_transmitter) {
        ogs_debug("Activating FLUTE stream");
        m_transmitter->activate();
    }
    m_workerCancel = false;
    startWorker();
}

bool ObjectPackager::deactivate()
{
    m_deactivating = true;
    std::lock_guard<decltype(m_transmitterMutex)::element_type> lock(*m_transmitterMutex);
    ogs_debug("FLUTE Transmitter has %zu files left", m_transmitter?m_transmitter->number_of_files():0);
    if (m_transmitter && m_transmitter->number_of_files() == 0) {
        ogs_debug("Deactivating FLUTE stream, no files to purge");
        m_workerCancel = true;
        m_transmitter->deactivate();
        m_deactivating = false;
        return true;
    }
    return false;
}

ObjectPackager &ObjectPackager::retainTransmittedInFdt(bool retain)
{
    std::lock_guard<decltype(m_transmitterMutex)::element_type> lock(*m_transmitterMutex);
    m_retainTransmittedInFdt = retain;
    if (m_transmitter) m_transmitter->retain_transmitted_in_fdt(retain);
    return *this;
}

void ObjectPackager::configureNewTransmitter()
{
    if (m_transmitter) m_transmitter->retain_transmitted_in_fdt(m_retainTransmittedInFdt);
    /* The FDT Instance of a session whose objects are protected goes out in a DCF of its own.
       Basis: 3GPP TS 33.246 V19.0.0, clause 6.6.3.2. */
    if (m_transmitter && objectprotection::protection()) m_transmitter->fdt_wrapper(objectprotection::wrapFdt);
    applyTrafficClass();
}

void ObjectPackager::applyTrafficClass()
{
    if (!m_transmitter) return;

    /* The octet is the first one of the dscpMarking under its mask, as for a packet session; a session without the attribute is not marked.
       Basis: 3GPP TS 29.581 V19.3.0, Table 6.1.6.2.4-1. */
    std::optional<uint8_t> marking;
    const auto &create_req_data = m_controller.distributionSession().distributionSessionReqData();
    if (create_req_data && create_req_data->getDistSession()) {
        marking = traffic_class_of_dscp_marking(create_req_data->getDistSession()->getDscpMarking());
    }
    /* The Transmitter keeps the octet under 0xFC (the mask of the attribute), which is what is compared. */
    const uint8_t wanted = static_cast<uint8_t>(marking.value_or(0) & 0xFC);
    if (wanted == m_transmitter->traffic_class()) return;

    try {
        m_transmitter->traffic_class(wanted);
    } catch (const boost::system::system_error &err) {
        ogs_error("Cannot mark the FLUTE packets of the Distribution Session with traffic class 0x%02x, sending them as they are: %s", wanted, err.what());
    }
}

std::set<uint32_t> ObjectPackager::fdtDescribedTois() const
{
    std::set<uint32_t> tois;
    std::lock_guard<decltype(m_transmitterMutex)::element_type> lock(*m_transmitterMutex);
    if (m_transmitter) {
        for (const auto &entry : m_transmitter->fdt().file_entries()) tois.insert(entry.toi);
    }
    return tois;
}

std::string ObjectPackager::fdtText() const
{
    std::lock_guard<decltype(m_transmitterMutex)::element_type> lock(*m_transmitterMutex);
    return m_transmitter ? m_transmitter->fdt().to_string() : std::string();
}

bool ObjectPackager::fdtIsMbsProfile() const
{
    std::lock_guard<decltype(m_transmitterMutex)::element_type> lock(*m_transmitterMutex);
    return m_transmitter && m_transmitter->fdt().profile() == LibFlute::Profile::MBS;
}

void ObjectPackager::withdrawFromFdt(uint32_t toi)
{
    if (toi == 0) return;
    std::lock_guard<decltype(m_transmitterMutex)::element_type> lock(*m_transmitterMutex);
    if (m_transmitter) m_transmitter->withdraw_file(toi);
}

void ObjectPackager::withdrawAllFromFdt()
{
    std::lock_guard<decltype(m_transmitterMutex)::element_type> lock(*m_transmitterMutex);
    if (!m_transmitter) return;
    std::set<uint32_t> tois;
    for (const auto &entry : m_transmitter->fdt().file_entries()) tois.insert(entry.toi);
    for (uint32_t toi : tois) m_transmitter->withdraw_file(toi);
}

uint64_t ObjectPackager::tsi() const
{
    return m_controller.distributionSession().getTSI();
}

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
