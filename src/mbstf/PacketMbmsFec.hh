#ifndef _MBS_TF_PACKET_MBMS_FEC_HH_
#define _MBS_TF_PACKET_MBMS_FEC_HH_
/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: Packet FEC, the MBMS FEC scheme
 ******************************************************************************
 * Copyright: (C)2026 British Broadcasting Corporation
 * License: 5G-MAG Public License v1
 *
 * For full license terms please see the LICENSE file distributed with this
 * program. If this file is missing then the license can be retrieved from
 * https://drive.google.com/file/d/1cinCiA778IErENZ3JN52VFW-1ffHpx7Z/view
 */

#include <netinet/in.h>

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <thread>
#include <string>
#include <utility>
#include <vector>

#include "fec/PacketFec.h" // LibFlute

#include "common.hh"
#include "Packet.hh"
#include "PacketFEC.hh"

namespace reftools::mbstf {
    class DistSession;
}

MBSTF_NAMESPACE_START

class DistributionSession;

/** The FEC of a Packet Distribution Session: the MBMS FEC scheme (urn:ietf:rmt:fec:encoding:1) that TS 26.346 clause 8.2.2 gives to UDP flows, which
 *  clause 8B.5.1 of the same specification applies to the Transparent delivery method, so to the proxy mode and to the forward-only mode.
 *
 *  Each UDP payload that comes in is an Application Data Unit: it goes on as a FEC source packet (the payload and the Source FEC Payload ID), and
 *  the source block that it was placed in is protected by FEC repair packets, which are sent when the block is complete to a destination UDP port of
 *  their own. The coding is that of LibFlute::PacketFec, which this stage only drives. A block is complete when the next payload would not fit in it,
 *  or when Settings::blockDuration has passed since its first payload, or when the stage is flushed or stopped.
 *
 *  In proxy mode the packets are UDP payloads (the packetisation makes the IP and UDP headers, and the destination port that a packet is given in
 *  Packet::destinationPort()); in forward-only mode they are IP packets, whose headers are kept and whose lengths and checksums are made again.
 */
class PacketMbmsFec : public PacketFEC {
public:
    struct Settings {
        /** T and MSBL of the FEC Object Transmission Information, which the Session Description has to give to the receivers (TS 26.346 clause 8.2.2.14). */
        LibFlute::PacketFec::Oti oti{512, 1000};
        /** fecOverHead of the FECConfig: the repair symbols of a block are this proportion, in per cent, of its source symbols (rounded up). */
        uint32_t overheadPercent = 0;
        /** The longest time that a source block stays open. */
        std::chrono::milliseconds blockDuration{1000};
        /** The octets of UDP payload that a FEC repair packet may take, which sets the repair symbols that go in one packet. */
        size_t maxRepairPayload = 1200;
        /** The destination UDP port of the FEC repair packets; unset: the port next to that of the flow (see repairPortOf()). */
        std::optional<in_port_t> repairPort;
        /** Proxy mode only: the destination UDP port of the flow that the payloads belong to. */
        in_port_t flowPort = 0;
        /** The packets are IP packets (forward-only mode), not UDP payloads (proxy mode). */
        bool forwardOnly = false;
    };

    PacketMbmsFec() = delete;
    explicit PacketMbmsFec(const Settings &settings);
    PacketMbmsFec(const PacketMbmsFec &) = delete;
    PacketMbmsFec(PacketMbmsFec &&) = delete;

    virtual ~PacketMbmsFec();

    PacketMbmsFec &operator=(const PacketMbmsFec &) = delete;
    PacketMbmsFec &operator=(PacketMbmsFec &&) = delete;

    /** The destination UDP port of the repair packets of a flow whose source packets go to flow_port, when none is configured: the next port, or the
     *  one before it for port 65535. */
    static in_port_t repairPortOf(in_port_t flow_port);

    /** The settings of a Distribution Session that has fecInformation, or nothing when it has none or when the scheme is not the MBMS FEC scheme.
     *  Throws std::out_of_range when the settings that the MBSTF takes from its configuration (mbstf.packetFec) cannot be used. */
    static std::optional<Settings> settingsOf(const DistributionSession &session, bool forward_only, size_t mtu);

    /** The reason why the fecInformation of a Packet Distribution Session cannot be honoured, or an empty string when it can (or when there is none). */
    static std::string problemWithFecInformation(const std::shared_ptr<reftools::mbstf::DistSession> &dist_session);

    /** Takes the settings of a changed Distribution Session: the block that is open is completed first. */
    void reconfigure(const Settings &settings);

    // PacketFEC virtual functions
    virtual bool start() override;
    virtual bool isStarted() override;
    virtual bool stop() override;
    virtual bool flush() override;
    virtual bool reconfigure() override { return true; };

    // PacketSink virtual function
    virtual bool processPacket(Packet &buffer) override;

private:
    /** An ADU of a packet: where its payload is, and what it is carried in. */
    struct Adu {
        std::vector<uint8_t> headers;   //!< forward-only: the IP and UDP headers of the packet, up to the payload
        std::vector<uint8_t> payload;
        uint8_t flowId = 0;
        in_port_t destinationPort = 0;
    };

    bool fecProtect(const Packet &original, Adu &&adu);   // original is the packet that the ADU came in
    void completeBlock();                                   // with m_mutex held
    bool sendSource(const Packet &original, const Adu &adu, const std::vector<uint8_t> &source_packet);
    bool sendRepair(const std::vector<uint8_t> &repair_packet);
    void timer();

    mutable std::mutex m_mutex;
    std::condition_variable m_wake;
    Settings m_settings;
    std::unique_ptr<LibFlute::PacketFec::Encoder> m_encoder;
    bool m_started;
    bool m_stopTimer;
    std::thread m_timer;
    std::optional<std::chrono::steady_clock::time_point> m_blockDeadline;
    std::map<std::vector<uint8_t>, uint8_t> m_flows;           //!< forward-only: the flow identifier of each destination address and port
    std::vector<uint8_t> m_blockHeaders;                        //!< forward-only: the headers that the repair packets of the open block take
};

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
#endif /* _MBS_TF_PACKET_MBMS_FEC_HH_ */
