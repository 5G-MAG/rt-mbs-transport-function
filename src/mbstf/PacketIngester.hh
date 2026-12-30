#ifndef _MBS_TF_PACKET_INGESTER_HH_
#define _MBS_TF_PACKET_INGESTER_HH_
/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: Packet Ingest base class
 ******************************************************************************
 * Copyright: (C)2026 British Broadcasting Corporation
 * Author(s): David Waring <david.waring2@bbc.co.uk>
 * License: 5G-MAG Public License v1
 *
 * For full license terms please see the LICENSE file distributed with this
 * program. If this file is missing then the license can be retrieved from
 * https://drive.google.com/file/d/1cinCiA778IErENZ3JN52VFW-1ffHpx7Z/view
 */

#include <functional>
#include <memory>
#include <mutex>
#include <stdexcept>

#include "common.hh"
#include "PacketProcessing.hh"
#include "ThreadedWorker.hh"
#include "SsmPort.hh"

MBSTF_NAMESPACE_START

class PacketIngester : public PacketSource {
public:
    /** Thrown when the source address and port a unicast session names are already used by another session on
     *  the shared ingest port. */
    class AddressInUse : public std::runtime_error {
    public:
        using std::runtime_error::runtime_error;
    };

    /** One source address and port on the shared ingest port, and the ingester using it.
     *
     * It is made by reserveShared() when the session is defined, and the session keeps it for its lifetime, so the pair
     * stays taken until the session has gone (the registry holds it weakly). The ingester attaches to it later.
     *
     * The receiver runs on its own thread, so it cannot know that the ingester has gone: it holds the lock while it
     * hands a packet to the ingester, and leaving takes the same lock and clears `ingester`, so the ingester is never
     * freed under a delivery (the same arrangement as PushObjectIngester::SharedLink). */
    struct SharedLink {
        std::recursive_mutex mtx;
        PacketIngester *ingester;
        bool running;
        explicit SharedLink(PacketIngester *i) :mtx(), ingester(i), running(true) {};
    };

    /** Whether mbstf.packetIngest names a fixed port, so unicast packet ingest sessions share one socket and are told
     *  apart by the source address and port of the Application Provider's tunnel. */
    static bool sharedPortConfigured();

    /** Stop the receiver of the shared ingest port and close its socket. Called when the daemon shuts down, before the
     *  allocations still held are checked; the port is not opened again unless a session is defined afterwards. */
    static void shutdownShared();

    PacketIngester();
    PacketIngester(const std::shared_ptr<struct sockaddr> &listen_address, const std::shared_ptr<struct sockaddr> &remote_endpoint,
                   bool encapsulated_packets = false); // Unicast ingester
    /** Take the source address and port `remote_endpoint` on the shared ingest port. Throws AddressInUse if another
     *  session holds it, and std::out_of_range if it does not name one source address and port. Opens the shared socket
     *  on the first call. */
    static std::shared_ptr<SharedLink> reserveShared(const std::shared_ptr<struct sockaddr> &remote_endpoint);

    /** Unicast ingester on the shared ingest port, using a pair taken with reserveShared(). */
    PacketIngester(const std::shared_ptr<SharedLink> &reserved, const std::shared_ptr<struct sockaddr> &remote_endpoint,
                   bool encapsulated_packets);
    PacketIngester(const SsmPort &multicast_source);   // Multicast ingester (not used with encapsulation)
    PacketIngester(const PacketIngester &other) = delete;
    PacketIngester(PacketIngester &&other);

    virtual ~PacketIngester();

    PacketIngester &operator=(const PacketIngester &) = delete;
    PacketIngester &operator=(PacketIngester &&);

    virtual bool processEvent(const std::shared_ptr<PacketEvent> &event);

    const struct sockaddr &localSockAddr() const;
    
    /** Have the callback called once, with the first packet that the ingester hands on, from the thread that received it. Replaces a callback that has
     *  not been called yet; an empty function takes it off. A callback that has been called is not called again until it is set again. */
    void onFirstPacket(std::function<void()> callback);

    /** Have the callback called with each IP packet of a session that takes IP packets (the encapsulated packets of PACKET_FORWARD_ONLY) whose UDP payload the ingester has protected with SRTP
     *  or SRTCP, as it came in, from the thread that received it and before the protected packet is handed on. An empty function takes it off. A move of the ingester takes the callback with it. */
    void onProtectedPacket(std::function<void(const uint8_t *ip_packet, size_t length)> callback);

    bool start();
    bool isStarted() const;
    bool stop();
    bool flush();
    bool reconfigure();

    operator bool() const { return m_socket >= 0 || m_sharedLink; };

private:
    PacketIngester(PacketIngester &&other, std::unique_lock<std::recursive_mutex> &&link_lock);
    static std::unique_lock<std::recursive_mutex> lockSharedLink(PacketIngester &other);
    static void sharedReceiver();
    void deliverShared(struct msghdr &msg, size_t bytes);
    void handOn(Packet &packet);
    void leaveShared();
    bool startWorker();
    bool stopWorker();
    void closeSocket();
    void sendICMPNeedSmallerMTU(uint16_t mtu, const Packet &pkt);

    SsmPort m_ssm;
    int m_socket;
    bool m_encapsulatedPackets;
    std::shared_ptr<struct sockaddr> m_localAddr;
    std::shared_ptr<struct sockaddr> m_remoteAddr;
    ThreadedWorker m_worker;
    std::shared_ptr<SharedLink> m_sharedLink; //!< set when this session uses the shared ingest port

    struct FirstPacketHook {
        std::mutex mtx;
        std::function<void()> callback;
    };
    std::shared_ptr<FirstPacketHook> m_firstPacket; //!< see onFirstPacket(); shared so that the receiver thread and a move do not meet

    struct ProtectedPacketHook {
        std::mutex mtx;
        std::function<void(const uint8_t *, size_t)> callback;
    };
    std::shared_ptr<ProtectedPacketHook> m_protectedPacket; //!< see onProtectedPacket(); shared for the same reason
};

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
#endif /* _MBS_TF_PACKET_INGESTER_HH_ */
