/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: Packet Controller base class
 ******************************************************************************
 * Copyright: (C)2026 British Broadcasting Corporation
 * Author(s): David Waring <david.waring2@bbc.co.uk>
 * License: 5G-MAG Public License v1
 *
 * For full license terms please see the LICENSE file distributed with this
 * program. If this file is missing then the license can be retrieved from
 * https://drive.google.com/file/d/1cinCiA778IErENZ3JN52VFW-1ffHpx7Z/view
 */

#include <sys/types.h>
#include <sys/socket.h>
#include <netdb.h>

#include <memory>
#include <mutex>
#include <list>

#include "common.hh"
#include "App.hh"
#include "Controller.hh"
#include "DistributionSession.hh"
#include "ObjectProtection.hh"
#include "PacketFEC.hh"
#include "PacketIngester.hh"
#include "PacketPacketisation.hh"
#include "PacketScheduler.hh"
#include "SsmPort.hh"
#include "TrafficClass.hh"
#include "utilities.hh"
#include "openapi/model/CreateReqData.h"
#include "openapi/model/DistSession.h"
#include "openapi/model/PktDistributionData.h"
#include "openapi/model/PktDistributionOperatingMode.h"
#include "openapi/model/ModelException.hh"
#include "openapi/model/ProblemCause.hh"
#include "openapi/model/MbStfIngestAddr.h"
#include "openapi/model/TunnelAddress.h"

#include "PacketController.hh"

using fiveg_mag_reftools::ModelException;
using fiveg_mag_reftools::ProblemCause;
using reftools::mbstf::Ipv6Addr;
using reftools::mbstf::MbStfIngestAddr;
using reftools::mbstf::PktIngestMethod;
using reftools::mbstf::TunnelAddress;

MBSTF_NAMESPACE_START

template<class TunAddr>
static std::shared_ptr<struct sockaddr> make_shared_sockaddr(const std::shared_ptr<TunAddr> &tunnel_addr);
static SsmPort make_ssm(const MbStfIngestAddr::AfSsmType::value_type &af_ssm);

PacketController::PacketController(DistributionSession &distributionSession)
    :Controller(distributionSession)
    ,m_ingester()
    ,m_fec()
    ,m_packetiser()
    ,m_scheduler()
{
    validateDistributionSession(distributionSession);
    claimSharedIngest(distributionSession);
}

PacketController::~PacketController()
{
    /* Members are destroyed in reverse order of declaration, so the packetiser and scheduler go before the ingester.
       Stop the ingester first: this waits for a delivery in progress on the shared ingest port and leaves none after. */
    m_mtkMulticast = false;
    m_ingester.onProtectedPacket(nullptr);
    m_ingester.stop();
}

    // Controller virtual functions
static void publish_ingest_address(const std::shared_ptr<reftools::mbstf::PktDistributionData> &pkt_distr_data, const struct sockaddr &local_addr, bool is_encap);

void PacketController::establishInactiveInputs()
{
    /* Inactive state for DistSession */

    // stop ingester if it already exists, or create otherwise
    if (m_ingester && !m_ingestAddressPending) {
        m_ingester.stop();
    } else if (m_ingester) {
        /* An ingester on the shared ingest port is made when the session is defined, so that a source address and port
           that another session already uses is refused in the answer to the create request. Its address is given out
           here, the first time. */
        auto &create_req_data = distributionSession().distributionSessionReqData();
        auto &pkt_distr_data = create_req_data->getDistSession()->getPktDistributionData().value();
        publish_ingest_address(pkt_distr_data, m_ingester.localSockAddr(), expectEncapsulatedPackets());
        m_ingestAddressPending = false;
        m_ingester.stop(); // INACTIVE takes no packets, as for an ingester of its own
    } else {
        auto &create_req_data = distributionSession().distributionSessionReqData();
        auto &dist_sess = create_req_data->getDistSession();
        auto &pkt_distr_data = dist_sess->getPktDistributionData().value();
        const auto &pkt_ingest_mode = pkt_distr_data->getPktIngestMethod();

        if (!pkt_ingest_mode || pkt_ingest_mode.value()->getValue() == PktIngestMethod::VAL_UNICAST) {
            bool is_encap = expectEncapsulatedPackets();
            std::shared_ptr<struct sockaddr> listen; // leave listening address as any (nullptr)
            const auto &af_egress_tun_addr = pkt_distr_data->getMbStfIngestAddr()->getAfEgressTunAddr();
            if (!af_egress_tun_addr) {
                throw ModelException("Missing AF Egress Tunnel Address for UNICAST ingest mode", "PacketController", "distSession.pktDistributionData.mbStfIngestAddr.afEgressTunAddr", ProblemCause::MANDATORY_IE_MISSING);
            }
            auto remote = make_shared_sockaddr(af_egress_tun_addr.value());
            try {
                m_ingester = PacketIngester(listen, remote, is_encap);
            } catch (const std::error_condition &ex) {
                /* The session cannot take its packets, so it is reported as one that failed to start (see Controller::ingestFailedDuringSetUp()).
                   Basis: 3GPP TS 29.581 V19.3.0, clause 5.2.2.8.1. */
                ogs_error("Unable to create PacketIngester: %s", ex.message().c_str());
                m_ingestFailedDuringSetUp = true;
                return;
            }
            publish_ingest_address(pkt_distr_data, m_ingester.localSockAddr(), is_encap);
        } else if (pkt_ingest_mode && pkt_ingest_mode.value()->getValue() == PktIngestMethod::VAL_MULTICAST) {
            const auto &af_ssm = pkt_distr_data->getMbStfIngestAddr()->getAfSsm();
            if (!af_ssm) {
                throw ModelException("Missing AF SSM Address for MULTICAST ingest mode", "PacketController", "distSession.pktDistributionData.mbStfIngestAddr.afSsm", ProblemCause::MANDATORY_IE_MISSING);
            }
            m_ingester = PacketIngester(make_ssm(af_ssm.value()));
        }
    }
    if (m_fec) m_fec->stop();
    if (m_packetiser) m_packetiser->stop();
    m_scheduler.stop();
}

bool PacketController::requiresInitialData() const
{
    return App::self().context()->packetSessionRequiresFirstPacket;
}

void PacketController::establishActiveInputs()
{
    /* Established state for DistSession */
    if (requiresInitialData()) {
        /* The first packet is what makes the session ESTABLISHED. Basis: 3GPP TS 26.502 V19.6.0, clause 4.6.1. */
        m_ingester.onFirstPacket([this]() { distributionSession().initialDataIngested(); });
    } else {
        m_ingester.onFirstPacket(nullptr);
    }
    /* A session that takes IP packets learns where the RTP traffic goes from the packets that SRTP protects, to send the MIKEY message of the MTK there.
       Basis: 3GPP TS 33.246 V19.0.0, clause 6.3.3.2.2. */
    if (expectEncapsulatedPackets()) m_ingester.onProtectedPacket([this](const uint8_t *ip_packet, size_t length) { observeProtectedPacket(ip_packet, length); });
    m_ingester.start();
}

void PacketController::activateOutput()
{
    /* Active state for DistSession */
    if (!m_fec) setPacketFEC();
    if (m_fec) m_fec->start();

    if (!m_packetiser) setPacketPacketisation();
    if (m_packetiser) {
        m_packetiser->start();
        if (!m_scheduler) {
            const auto &distribution_session = distributionSession();
            uint64_t abr = static_cast<uint64_t>(distribution_session.getMbr().value_or(BitRate("10Kbps")).bitRate());
            uint64_t burst_bits = m_packetiser->mtu() * 2 * 8; // default to burst of 2 max packet sizes
            size_t max_buffer = App::self().context()->packetModeSchedulingQueueSize;
            std::shared_ptr<TunnelAddress> no_tunnel;
            std::shared_ptr<struct sockaddr> tunnel_endpoint = make_shared_sockaddr(distribution_session.getTunnel().value_or(no_tunnel));
            m_scheduler = PacketScheduler(burst_bits, abr, max_buffer, tunnel_endpoint.get(), m_packetiser.get());
            m_scheduler.trafficClass(trafficClass());
        }
        m_scheduler.start();
    } else {
        ogs_warn("Attempt to go ACTIVE for PacketController without a packetisation");
        // distSession()->setState(inactive_state); <= ???
    }
}

void PacketController::deactivateOutput()
{
    /* Deactivating state for DistSession */
    if (m_fec) m_fec->stop();
    if (m_packetiser) m_packetiser->stop();
    m_scheduler.stop();
    /* DEACTIVATING is left through the empty-queue action, which only the object controllers raised, so a packet session
       stayed in DEACTIVATING and never reached INACTIVE: it could not be activated again and reported no deactivation.
       The packet queue was flushed before the transition (DistributionSession::distributionSessionReqData()), so nothing
       is held back and the session is deactivated. */
    distributionSession().haveEmptyQueue();
}

void PacketController::mtkMulticast(bool on)
{
    m_mtkMulticast = on;
    if (!on) {
        std::lock_guard<std::mutex> lock(m_mtkFlowsMutex);
        m_mtkFlows.clear();
    }
}

bool PacketController::sendMtkMessage(const std::vector<uint8_t> &message)
{
    /* The MIKEY message is a datagram of its own that goes to the packetisation, after the SRTP and the FEC of the stream: it is not an ADU of the FEC of the flow, because nothing tells the
       receivers that the MIKEY packets to this address are FEC protected (TS 26.346 clause 8.2.2.4 has that in the security description).
       Basis: 3GPP TS 33.246 V19.0.0, clause 6.3.3.2.2. */
    const std::shared_ptr<PacketPacketisation> packetiser = packetPacketiser();
    if (!packetiser || message.empty()) return false;
    if (!expectEncapsulatedPackets()) {
        /* The packetisation makes the IP and UDP headers of the flow of the session; this datagram goes to the port of MIKEY. */
        Packet packet(message.data(), message.size(), false);
        packet.destinationPort(MIKEY_PORT);
        return packetiser->processPacket(packet);
    }
    std::vector<MtkFlow> flows;
    {
        std::lock_guard<std::mutex> lock(m_mtkFlowsMutex);
        for (const auto &flow : m_mtkFlows) flows.push_back(flow.second);
    }
    bool sent = false;
    for (const MtkFlow &flow : flows) sent = sendMtkDatagram(flow, message) || sent;
    return sent;
}

bool PacketController::sendMtkDatagram(const MtkFlow &flow, const std::vector<uint8_t> &message)
{
    const std::shared_ptr<PacketPacketisation> packetiser = packetPacketiser();
    if (!packetiser) return false;
    /* The headers of the packet that was protected, with the port of MIKEY as the destination port and the lengths and the checksums that the message needs. */
    std::vector<uint8_t> headers(flow.headers);
    headers[flow.where.ipHeaderLength + 2] = static_cast<uint8_t>(MIKEY_PORT >> 8);
    headers[flow.where.ipHeaderLength + 3] = static_cast<uint8_t>(MIKEY_PORT & 0xff);
    const auto datagram = encapudp::withPayload(headers.data(), headers.size(), flow.where, message.data(), message.size());
    if (!datagram) return false;
    Packet packet(datagram->data(), datagram->size(), true);
    return packetiser->processPacket(packet);
}

void PacketController::observeProtectedPacket(const uint8_t *ip_packet, size_t length)
{
    if (!m_mtkMulticast || length < 20) return;
    std::vector<uint8_t> destination;
    if ((ip_packet[0] >> 4) == 4) destination.assign(ip_packet + 16, ip_packet + 20);
    else if ((ip_packet[0] >> 4) == 6 && length >= 40) destination.assign(ip_packet + 24, ip_packet + 40);
    else return;
    MtkFlow flow;
    {
        std::lock_guard<std::mutex> lock(m_mtkFlowsMutex);
        if (m_mtkFlows.count(destination)) return;
        const auto where = encapudp::locate(ip_packet, length);
        if (!where) return;
        flow.headers.assign(ip_packet, ip_packet + where->payloadOffset);
        flow.where = *where;
        m_mtkFlows.emplace(destination, flow);
    }
    /* The first packet that SRTP protects for this address: the MIKEY message of the MTK goes to it now, ahead of the packet, and at each repeat after. */
    if (const auto message = objectprotection::mtkMessage(true)) sendMtkDatagram(flow, *message);
}

void PacketController::flushPackagerQueue()
{
    /* Empty packaging queue */
    if (m_fec) m_fec->flush();
    if (m_packetiser) m_packetiser->flush();
    m_scheduler.flush();
}

static void publish_ingest_address(const std::shared_ptr<reftools::mbstf::PktDistributionData> &pkt_distr_data, const struct sockaddr &local_addr, bool is_encap)
{
    TunnelAddress local_listening_addr;
    if (local_addr.sa_family == AF_INET) {
        char buf[INET_ADDRSTRLEN];
        const auto *sin = reinterpret_cast<const struct sockaddr_in*>(&local_addr);
        if (inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf))) {
            local_listening_addr.setIpv4Addr(std::string(buf));
        }
        local_listening_addr.setPortNumber(ntohs(sin->sin_port));
    } else if (local_addr.sa_family == AF_INET6) {
        char buf[INET6_ADDRSTRLEN];
        const auto *sin6 = reinterpret_cast<const struct sockaddr_in6*>(&local_addr);
        if (inet_ntop(AF_INET6, &sin6->sin6_addr, buf, sizeof(buf))) {
            local_listening_addr.setIpv6Addr(std::make_shared<Ipv6Addr>(buf));
        }
        local_listening_addr.setPortNumber(ntohs(sin6->sin6_port));
    }
    if (is_encap) {
        auto listen_addr = std::make_shared<MbStfIngestAddr::MbStfIngressTunAddrType::value_type::element_type>();
        listen_addr->setIpv4Addr(local_listening_addr.getIpv4Addr());
        listen_addr->setIpv6Addr(local_listening_addr.getIpv6Addr());
        listen_addr->setPortNumber(local_listening_addr.getPortNumber());
        pkt_distr_data->getMbStfIngestAddr()->setMbStfIngressTunAddr(listen_addr);
    } else {
        auto listen_addr = std::make_shared<MbStfIngestAddr::MbStfListenAddrType::value_type::element_type>();
        listen_addr->setIpv4Addr(local_listening_addr.getIpv4Addr());
        listen_addr->setIpv6Addr(local_listening_addr.getIpv6Addr());
        listen_addr->setPortNumber(local_listening_addr.getPortNumber());
        pkt_distr_data->getMbStfIngestAddr()->setMbStfListenAddr(listen_addr);
    }
}

/* With mbstf.packetIngest naming a fixed port, every unicast session shares it and is told apart by the source address and
   port of the Application Provider's tunnel, so that pair has to be unique. It is claimed here, when the session is
   defined, so that a pair another session already uses is refused in the answer to the create request. */
void PacketController::claimSharedIngest(DistributionSession &distribution_session)
{
    /* The pair was taken when the session was defined (DistributionSession's constructor), where a refusal reaches the
       Application Provider; here the ingester attaches to it. */
    const auto reserved = std::static_pointer_cast<PacketIngester::SharedLink>(distribution_session.sharedIngestReservation());
    if (!reserved) return;
    const auto &pkt_distr_data = distribution_session.distributionSessionReqData()->getDistSession()->getPktDistributionData().value();
    const auto &mode = pkt_distr_data->getPktDistributionOperatingMode();
    const bool is_encap = mode && mode->getValue() == reftools::mbstf::PktDistributionOperatingMode::VAL_PACKET_FORWARD_ONLY;
    auto remote = make_shared_sockaddr(pkt_distr_data->getMbStfIngestAddr()->getAfEgressTunAddr().value());
    m_ingester = PacketIngester(reserved, remote, is_encap);
    m_ingestAddressPending = true;
}

void PacketController::validateDistributionSession(DistributionSession &distribution_session)
{
    const auto &create_req_data = distribution_session.distributionSessionReqData();
    if (!create_req_data) {
        throw ModelException("CreateReqData missing", "PacketController", std::string(), ProblemCause::MANDATORY_IE_MISSING);
    }
    const auto &dist_session = create_req_data->getDistSession();
    if (!dist_session) {
        throw ModelException("distSession missing", "PacketController", "distSession", ProblemCause::MANDATORY_IE_MISSING);
    }
    const auto &pkt_distr_data = dist_session->getPktDistributionData();
    if (!pkt_distr_data || !pkt_distr_data.value()) {
        // throw logic error to indicate that this Controller is not right for the given distribution session, but another may be
        throw std::logic_error("Packet distribution operating mode requires pktDistributionData");
    }
}

// protected:

const std::shared_ptr<PacketFEC> &PacketController::packetFEC(PacketFEC *fec)
{
    std::shared_ptr<PacketFEC> new_fec{fec};
    return packetFEC(std::move(new_fec));
}

const std::shared_ptr<PacketFEC> &PacketController::packetFEC(const std::shared_ptr<PacketFEC> &fec)
{
    std::shared_ptr<PacketFEC> new_fec{fec};
    return packetFEC(std::move(new_fec));
}

const std::shared_ptr<PacketFEC> &PacketController::packetFEC(std::shared_ptr<PacketFEC> &&fec)
{
    bool started = (m_fec && m_fec->isStarted());
    m_fec = std::move(fec);
    if (m_fec) {
        m_fec->attachSource(&m_ingester);
        if (m_packetiser) {
            m_fec->attachSink(m_packetiser.get());
        } else {
            m_fec->attachSink(&m_scheduler);
        }
        if (started) {
            m_fec->start();
        } else {
            m_fec->stop();
        }
    }
    return m_fec;
}

const std::shared_ptr<PacketPacketisation> &PacketController::packetPacketiser(PacketPacketisation *packetisation)
{
    std::shared_ptr<PacketPacketisation> new_packetisation{packetisation};
    return packetPacketiser(std::move(new_packetisation));
}

const std::shared_ptr<PacketPacketisation> &PacketController::packetPacketiser(const std::shared_ptr<PacketPacketisation> &packetisation)
{
    std::shared_ptr<PacketPacketisation> new_packetisation{packetisation};
    return packetPacketiser(std::move(new_packetisation));
}

const std::shared_ptr<PacketPacketisation> &PacketController::packetPacketiser(std::shared_ptr<PacketPacketisation> &&packetisation)
{
    bool started = (m_packetiser && m_packetiser->isStarted());
    m_packetiser = std::move(packetisation);
    if (m_packetiser) {
        m_packetiser->attachSink(&m_scheduler);
        if (m_fec) {
            m_packetiser->attachSource(m_fec.get());
        } else {
            m_packetiser->attachSource(&m_ingester);
        }
        if (started) {
            m_packetiser->start();
        } else {
            m_packetiser->stop();
        }
    }
    return m_packetiser;
}

// private:

void PacketController::reconfigurePacketIngester()
{
    m_ingester.reconfigure();
}

void PacketController::reconfigurePacketScheduler()
{
    m_scheduler.trafficClass(trafficClass());
    m_scheduler.reconfigure();
}

std::optional<uint8_t> PacketController::trafficClass() const
{
    const auto &create_req_data = distributionSession().distributionSessionReqData();
    if (!create_req_data || !create_req_data->getDistSession()) return std::nullopt;
    return traffic_class_of_dscp_marking(create_req_data->getDistSession()->getDscpMarking());
}

// Local functions

template<class TunAddr>
static std::shared_ptr<struct sockaddr> make_shared_sockaddr(const std::shared_ptr<TunAddr> &tunnel_addr)
{
    std::shared_ptr<struct sockaddr> ret;

    if (tunnel_addr) {
        std::string hostname;
        int family = AF_UNSPEC;
        in_port_t port = static_cast<in_port_t>(tunnel_addr->getPortNumber());
        const auto &ipv6_addr = tunnel_addr->getIpv6Addr();
        if (ipv6_addr) {
            hostname = *ipv6_addr.value();
            family = AF_INET6;
        } else {
            const auto &ipv4_addr = tunnel_addr->getIpv4Addr();
            if (ipv4_addr) {
                hostname = ipv4_addr.value();
                family = AF_INET;
            }
        }

        ret = make_shared_sockaddr(family, hostname, port);
    }

    return ret;
}

static SsmPort make_ssm(const MbStfIngestAddr::AfSsmType::value_type &af_ssm)
{
    if (!af_ssm) return SsmPort();
    const auto &af_ssm_addr = af_ssm->getSsm();
    in_port_t af_ssm_port = static_cast<in_port_t>(af_ssm->getPortNumber());
    std::string dest;
    const auto &dest_ip_addr = *af_ssm_addr->getDestIpAddr();
    if (dest_ip_addr.getIpv6Addr()) dest = *dest_ip_addr.getIpv6Addr().value();
    else if (dest_ip_addr.getIpv4Addr()) dest = dest_ip_addr.getIpv4Addr().value();
    std::string src;
    const auto &src_ip_addr = *af_ssm_addr->getSourceIpAddr();
    if (src_ip_addr.getIpv6Addr()) src = *src_ip_addr.getIpv6Addr().value();
    else if (src_ip_addr.getIpv4Addr()) src = src_ip_addr.getIpv4Addr().value();
    return SsmPort(af_ssm_port, dest, src);
}


MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
