/**************************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: Proxy Packet Controller class
 **************************************************************************************
 * Copyright: (C)2026 British Broadcasting Corporation
 * Author(s): David Waring <david.waring2@bbc.co.uk>
 * License: 5G-MAG Public License v1
 *
 * For full license terms please see the LICENSE file distributed with this
 * program. If this file is missing then the license can be retrieved from
 * https://drive.google.com/file/d/1cinCiA778IErENZ3JN52VFW-1ffHpx7Z/view
 */
#include <netinet/udp.h>

#include <memory>
#include <mutex>
#include <list>

#include "ogs-core.h"
#include "ogs-sbi.h"

#include "common.hh"
#include "ControllerFactory.hh"
#include "DistributionSession.hh"
#include "PacketController.hh"
#include "PacketProxyPacketisation.hh"
#include "PacketIngester.hh"
#include "PacketMbmsFec.hh"
#include "PacketScheduler.hh"
#include "utilities.hh"
#include "openapi/model/CreateReqData.h"
#include "openapi/model/PktDistributionOperatingMode.h"

#include "PacketProxyController.hh"

using fiveg_mag_reftools::ModelException;
using fiveg_mag_reftools::ProblemCause;
using reftools::mbstf::PktDistributionOperatingMode;

MBSTF_NAMESPACE_START

// public:

PacketProxyController::PacketProxyController(DistributionSession &distributionSession)
    :PacketController(distributionSession)
{
    validateProxyDistributionSession(distributionSession);
}

PacketProxyController::~PacketProxyController()
{
}

// protected:
void PacketProxyController::setPacketFEC()
{
    try {
        if (const auto settings = fecSettings()) packetFEC(std::make_shared<PacketMbmsFec>(*settings));
    } catch (const std::exception &ex) {
        ogs_error("The FEC of the Distribution Session cannot be set up, the session would send no protection: %s", ex.what());
    }
}

void PacketProxyController::unsetPacketFEC()
{
    packetFEC(std::shared_ptr<PacketFEC>());
}

void PacketProxyController::reconfigurePacketFEC()
{
    try {
        const auto settings = fecSettings();
        auto fec = std::dynamic_pointer_cast<PacketMbmsFec>(packetFEC());
        if (!settings) {
            if (fec) unsetPacketFEC();
        } else if (fec) {
            fec->reconfigure(*settings);
        } else if (packetPacketiser()) {
            setPacketFEC(); // the session is past its set-up and has been given the FEC by an update
        }
    } catch (const std::exception &ex) {
        ogs_error("The FEC of the Distribution Session cannot be changed: %s", ex.what());
    }
}

std::optional<PacketMbmsFec::Settings> PacketProxyController::fecSettings() const
{
    const auto &dist_session = distributionSession();
    const SsmPort ssm = dist_session.getSsmPort();
    const auto &tun_endpoint = dist_session.getTunnelAddr();
    const in_port_t tun_port = dist_session.getTunnelPortNumber();
    const size_t mtu = static_cast<size_t>(tunnelled_inner_packet_mtu(ssm, tun_endpoint, tun_port));
    return PacketMbmsFec::settingsOf(dist_session, false, mtu);
}

void PacketProxyController::setPacketPacketisation()
{
    const auto &dist_session = distributionSession();
    SsmPort ssm = dist_session.getSsmPort();
    const auto &tun_endpoint = dist_session.getTunnelAddr();
    in_port_t tun_port = dist_session.getTunnelPortNumber();
    uint16_t mtu = static_cast<uint16_t>(tunnelled_inner_packet_mtu(ssm, tun_endpoint, tun_port));
    auto packetiser = new PacketProxyPacketisation(mtu, ssm);
    packetiser->trafficClass(trafficClass());
    packetPacketiser(packetiser);
}

void PacketProxyController::unsetPacketPacketisation()
{
    packetPacketiser(nullptr);
}

void PacketProxyController::reconfigurePacketPacketisation()
{
    auto packetiser = std::dynamic_pointer_cast<PacketProxyPacketisation>(packetPacketiser());
    if (packetiser) {
        SsmPort ssm;
        const auto &dist_session = distributionSession();
        const auto &tun_endpoint = dist_session.getTunnelAddr();
        in_port_t tun_port = dist_session.getTunnelPortNumber();
        uint16_t mtu = static_cast<uint16_t>(tunnelled_inner_packet_mtu(ssm, tun_endpoint, tun_port));
        packetiser->mtu(mtu);
        packetiser->trafficClass(trafficClass());
        packetiser->reconfigure();
    }
}

// private:

void PacketProxyController::validateProxyDistributionSession(const DistributionSession &dist_session)
{
    const auto &create_req_data = dist_session.distributionSessionReqData();
    const auto &dist_sess = create_req_data->getDistSession();
    const auto &pkt_distr_data = dist_sess->getPktDistributionData();

    const auto &pkt_dist_oper_mode = pkt_distr_data.value()->getPktDistributionOperatingMode();
    if (pkt_dist_oper_mode->getValue() != PktDistributionOperatingMode::VAL_PACKET_PROXY) {
        throw std::logic_error("Expected pktDistributionOperatingMode to be PACKET_PROXY");
    }

    // Controller match found, now check the DistSession for Proxy mode irregularities

    const auto &up_traf_flow_info = dist_sess->getUpTrafficFlowInfo();
    if (!up_traf_flow_info) {
        throw ModelException("upTrafficFlowInfo missing in Packet Proxy mode", "PacketProxyController", "distSession.upTrafficFlowInfo", ProblemCause::MANDATORY_IE_MISSING);
    }
    const auto &utfi_src_addr = up_traf_flow_info.value()->getSrcIpAddr();
    if (!utfi_src_addr) {
        throw ModelException("upTrafficFlowInfo.srcIpAddr missing in Packet Proxy mode", "PacketProxyController", "distSession.upTrafficFlowInfo.srcIpAddr", ProblemCause::MANDATORY_IE_MISSING);
    }
    if (up_traf_flow_info.value()->getTransportSessionId()) {
        ogs_warn("upTrafficFlowInfo.transportSessionId ignored in Packet Proxy mode");
    }
}

namespace {
static const struct init {
    init() {
        ControllerFactory::registerController(new ControllerConstructor<PacketProxyController>);
    };
} g_init;
}

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
