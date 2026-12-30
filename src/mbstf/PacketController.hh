#ifndef _MBS_TF_PACKET_CONTROLLER_HH_
#define _MBS_TF_PACKET_CONTROLLER_HH_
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

#include <netinet/in.h>

#include <atomic>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <list>
#include <optional>
#include <vector>

#include "common.hh"
#include "Controller.hh"
#include "EncapsulatedUdp.hh"
#include "PacketIngester.hh"
#include "PacketScheduler.hh"

MBSTF_NAMESPACE_START

class DistributionSession;
class PacketPacketisation;
class PacketFEC;

class PacketController : public Controller {
public:
    PacketController() = delete;
    PacketController(DistributionSession &distributionSession);
    PacketController(const PacketController &) = delete;
    PacketController(PacketController &&) = delete;

    virtual ~PacketController();

    PacketController &operator=(const PacketController &) = delete;
    PacketController &operator=(PacketController &&) = delete;

    // Controller virtual functions
    virtual void reconfigure() {
        reconfigurePacketIngester();
        this->reconfigurePacketFEC();
        this->reconfigurePacketPacketisation();
        reconfigurePacketScheduler();
    };

    virtual bool ingestFailedDuringSetUp() const override { return m_ingestFailedDuringSetUp; };
    virtual bool requiresInitialData() const override;

    virtual void establishInactiveInputs(); /* Inactive state for DistSession */
    virtual void establishActiveInputs();   /* Established state for DistSession */
    virtual void activateOutput();          /* Active state for DistSession */
    virtual void deactivateOutput();        /* Deactivating state for DistSession */
    virtual void flushPackagerQueue();      /* Empty packaging queue */

    static void validateDistributionSession(DistributionSession &distribution_session);

    /** The UDP port that MIKEY messages are transported to. */
    static constexpr in_port_t MIKEY_PORT = 2269;

    /** Whether the MBSTF multicasts the MIKEY message of the MTK that it made in this session (the session is ACTIVE and has SRTP), which a session that takes IP packets needs to know
     *  because the destination address of the RTP traffic is that of the packets that SRTP protects. Turning it off forgets the addresses that were learnt. */
    void mtkMulticast(bool on);

    /** Multicast the MIKEY message of an MTK in the stream of the session: to UDP port 2269 at the IP destination address of the RTP traffic, as UDP datagrams of their own that are put in
     *  after the SRTP and the FEC of the stream. In proxy mode that address is the one of the flow of the session, in forward-only mode the destination address of each IP packet that SRTP
     *  protected so far (and the message is sent to a new such address as soon as the first packet to it comes in, whenever mtkMulticast(true) is in force).
     *  @return false when there was nowhere to send it yet (the session has no packetisation, or in forward-only mode no packet has been protected so far). */
    bool sendMtkMessage(const std::vector<uint8_t> &message);

protected:
    PacketIngester &packetIngester() { return m_ingester; };
    const PacketIngester &packetIngester() const { return m_ingester; };

    std::shared_ptr<PacketFEC> &packetFEC() { return m_fec; };
    const std::shared_ptr<PacketFEC> &packetFEC() const { return m_fec; };
    const std::shared_ptr<PacketFEC> &packetFEC(PacketFEC *fec);
    const std::shared_ptr<PacketFEC> &packetFEC(const std::shared_ptr<PacketFEC> &fec);
    const std::shared_ptr<PacketFEC> &packetFEC(std::shared_ptr<PacketFEC> &&fec);

    std::shared_ptr<PacketPacketisation> &packetPacketiser() { return m_packetiser; };
    const std::shared_ptr<PacketPacketisation> &packetPacketiser() const { return m_packetiser; };
    const std::shared_ptr<PacketPacketisation> &packetPacketiser(PacketPacketisation *packetiser);
    const std::shared_ptr<PacketPacketisation> &packetPacketiser(const std::shared_ptr<PacketPacketisation> &packetiser);
    const std::shared_ptr<PacketPacketisation> &packetPacketiser(std::shared_ptr<PacketPacketisation> &&packetiser);

    PacketScheduler &packetScheduler() { return m_scheduler; };
    const PacketScheduler &packetScheduler() const { return m_scheduler; };

    virtual void setPacketFEC() = 0;
    virtual void unsetPacketFEC() = 0;
    virtual void reconfigurePacketFEC() = 0;

    virtual void setPacketPacketisation() = 0;
    virtual void unsetPacketPacketisation() = 0;
    virtual void reconfigurePacketPacketisation() = 0;

    virtual bool expectEncapsulatedPackets() const { return false; };

    /** The IPv4 Type-of-Service / IPv6 Traffic Class that the dscpMarking of the Distribution Session asks for, if it has one. */
    std::optional<uint8_t> trafficClass() const;

private:
    void reconfigurePacketIngester();
    void claimSharedIngest(DistributionSession &distribution_session);
    void reconfigurePacketScheduler();

    /** The headers of a packet that SRTP protected, which the MIKEY message that is sent to the same address takes (forward-only mode). */
    struct MtkFlow {
        std::vector<uint8_t> headers;    //!< the IP headers and the UDP header, up to the payload
        encapudp::Location where;
    };
    void observeProtectedPacket(const uint8_t *ip_packet, size_t length);
    bool sendMtkDatagram(const MtkFlow &flow, const std::vector<uint8_t> &message);

    PacketIngester m_ingester;
    std::atomic<bool> m_mtkMulticast{false};
    std::mutex m_mtkFlowsMutex;
    std::map<std::vector<uint8_t>, MtkFlow> m_mtkFlows;     //!< by destination address
    bool m_ingestFailedDuringSetUp = false; //!< the unicast ingester could not be created, which is reported as a failure of the session to start
    bool m_ingestAddressPending = false; //!< a shared-port ingester is attached and its address is not yet in the session's pktDistributionData
    std::shared_ptr<PacketFEC> m_fec;
    std::shared_ptr<PacketPacketisation> m_packetiser;
    PacketScheduler m_scheduler;
};

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
#endif /* _MBS_TF_PACKET_CONTROLLER_HH_ */
