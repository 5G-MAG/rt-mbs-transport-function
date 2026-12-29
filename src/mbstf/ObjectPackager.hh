#ifndef _MBS_TF_OBJECT_PACKAGER_HH_
#define _MBS_TF_OBJECT_PACKAGER_HH_
/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: Object Packager base class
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

#include <atomic>
#include <format>
#include <memory>
#include <optional>
#include <set>
#include <thread>

#include <netinet/in.h>

#include <boost/asio/io_context.hpp>

#include "common.hh"
#include "Event.hh"
#include "SsmPort.hh"
#include "SubscriptionService.hh"

namespace reftools::mbstf {
    class FECConfig;
}

namespace LibFlute{
    class Transmitter;
}

MBSTF_NAMESPACE_START

class ObjectStore;
class ObjectController;

class ObjectPackager: public SubscriptionService {
public:
    class ObjectSendCompleted : public Event {
    public:
        static constexpr const char *event_name = "ObjectSendCompleted";
        ObjectSendCompleted(const std::string& object_id, bool queue_empty)
            :Event(event_name)
            ,m_object_id(object_id)
            ,m_queue_empty(queue_empty)
        {};
        ObjectSendCompleted(const ObjectSendCompleted &other)
            :Event(other)
            ,m_object_id(other.m_object_id)
            ,m_queue_empty(other.m_queue_empty)
        {};
        ObjectSendCompleted(ObjectSendCompleted &&other)
            :Event(std::move(other))
            ,m_object_id(std::move(other.m_object_id))
            ,m_queue_empty(other.m_queue_empty)
        {};

        virtual ~ObjectSendCompleted() {};

        ObjectSendCompleted &operator=(const ObjectSendCompleted &other) {
            Event::operator=(other);
            m_object_id = other.m_object_id;
            m_queue_empty = other.m_queue_empty;
            return *this;
        };
        ObjectSendCompleted &operator=(ObjectSendCompleted &&other) {
            Event::operator=(std::move(other));
            m_object_id = std::move(other.m_object_id);
            m_queue_empty = other.m_queue_empty;
            return *this;
        };

        std::string objectId() const { return m_object_id; };
        bool queueEmpty() const { return m_queue_empty; };

        virtual Event clone() const { return ObjectSendCompleted(*this); };
        virtual Event *newClone() const { return new ObjectSendCompleted(*this); };
        virtual std::string reprString() const {
            return std::format("{}(\"{}\", queue_empty={})", event_name, m_object_id, m_queue_empty);
        };

    private:
        std::string m_object_id;
        bool m_queue_empty;
    };

    class PackagingFailedEvent : public Event {
    public:
        static constexpr const char *event_name = "ObjectPackagingFailed";
        typedef enum {
            BIT_RATE_OVERFLOW = 1,
            BIT_RATE_UNDERFLOW,
            OBJECT_TOO_BIG,
            RESOURCE_NOT_AVAILABLE,
            FEC_CONFIGURATION_REJECTED
        } FailureType;

        PackagingFailedEvent(const std::string &reason, FailureType fail_type)
            : Event(event_name), m_reason(reason), m_failureType(fail_type) {};
        PackagingFailedEvent(const PackagingFailedEvent &other)
            : Event(other), m_reason(other.m_reason), m_failureType(other.m_failureType) {};
        PackagingFailedEvent(PackagingFailedEvent &&other)
            : Event(std::move(other)), m_reason(std::move(other.m_reason)), m_failureType(std::move(other.m_failureType)) {};

        virtual ~PackagingFailedEvent() {};

        PackagingFailedEvent &operator=(const PackagingFailedEvent &other) { Event::operator=(other); m_reason = other.m_reason; m_failureType = other.m_failureType; return *this; };
        PackagingFailedEvent &operator=(PackagingFailedEvent &&other) { Event::operator=(std::move(other)); m_reason = std::move(other.m_reason); m_failureType = std::move(other.m_failureType); return *this; };

        const std::string &reason() const { return m_reason; };
        FailureType failureType() const { return m_failureType; };

        virtual Event clone() const { return PackagingFailedEvent(*this); };
        virtual Event *newClone() const { return new PackagingFailedEvent(*this); };

        virtual std::string reprString() const;

    private:
        std::string m_reason;
        FailureType m_failureType;
    };

    ObjectPackager() = delete;
    ObjectPackager(ObjectPackager &&) = delete;
    ObjectPackager(const ObjectPackager &) = delete;

    ObjectPackager(const std::shared_ptr<ObjectStore> &objectStore, ObjectController &controller, const SsmPort &ssm_port = SsmPort(), uint32_t rateLimit = 0, unsigned short mtu = 0, const std::optional<std::string> &tunnel_address = std::nullopt, in_port_t tunnel_port = 0 , const std::optional<std::shared_ptr<reftools::mbstf::FECConfig>> &fec_information = std::nullopt)
        :m_transmitterMutex(new decltype(m_transmitterMutex)::element_type)
        ,m_transmitter(nullptr), m_io(), m_queuedToi(0), m_queued(false), m_deactivating(false), m_queuedObjectId()
        ,m_objectStore(objectStore), m_controller(controller), m_ssmPort(ssm_port), m_rateLimit(rateLimit), m_mtu(mtu)
        ,m_workerThread(), m_workerCancel(false), m_workerRunning(false)
        ,m_tunnelAddress(tunnel_address), m_tunnelPort(tunnel_port), m_fecInformation(fec_information)
    {
    };

    void abort() {
        m_workerCancel = true;
        if (m_workerThread.get_id() != std::this_thread::get_id() && m_workerThread.joinable()) {
            m_workerThread.join();
        }
    };

    /* Stops every thread this packager runs, for shutdown: the worker, which runs the FLUTE
       Transmitter's event loop, and the event thread that reports completed sends. A subclass with
       further threads stops those too. */
    virtual void abortOutput() { abort(); stopAsyncEvents(); };

    virtual ~ObjectPackager();

    ObjectPackager& setSsmPort(const SsmPort &ssm_port);
    ObjectPackager& setMtu(unsigned short mtu);
    ObjectPackager& setRateLimit(uint32_t rateLimit);
    void startWorker() {
        if (!!m_workerRunning) return;
        if (!!m_workerCancel) return;
        if (m_workerThread.joinable()) m_workerThread.detach();
        m_workerThread = std::thread(workerLoop, this);
    };

    virtual void activate();
    virtual bool deactivate(); // returns true if deactivation was immediate
    virtual void flushQueue() {};

    /** Whether an object stays described in the FDT after its transmission, until it is withdrawn.
     *
     * Off by default, which keeps the description only for as long as the object is being sent. A mode that
     * repeats objects, or keeps a collection, turns it on and calls withdrawFromFdt() for an object that leaves.
     * Takes effect on a Transmitter that exists already, and on the one made later.
     */
    ObjectPackager &retainTransmittedInFdt(bool retain);
    bool retainTransmittedInFdt() const { return m_retainTransmittedInFdt; };

    /** The TOIs of the objects the FDT of the Transmitter describes now, empty when there is no Transmitter. */
    std::set<uint32_t> fdtDescribedTois() const;

    /** The FDT Instance that the Transmitter would send now, as XML, empty when there is no Transmitter. */
    std::string fdtText() const;

    /** Whether the FDT of the Transmitter is made under the MBS profile (the Profiled FDT Schema of TS 26.346 clause L.6), false when there is no Transmitter. */
    bool fdtIsMbsProfile() const;

protected:
    const std::shared_ptr<ObjectStore> &objectStore() const { return m_objectStore; };
    std::shared_ptr<ObjectStore> &objectStore() { return m_objectStore; };
    const ObjectController &controller() const { return m_controller; };
    ObjectController &controller() { return m_controller; };
    const SsmPort &ssmPort() const { return m_ssmPort; };
    const std::optional<std::string> &tunnelAddr() const { return m_tunnelAddress; };
    uint32_t rateLimit() const { return m_rateLimit; };
    unsigned short mtu() const { return m_mtu; };
    uint64_t tsi() const;
    in_port_t tunnelPort() const { return m_tunnelPort; };

    /** The MBS Distribution Session's own requested AL-FEC configuration (TS 29.580 V18.8.0
     *  clause 6.2.6.2.14 FECConfig, carried as DistSession.fecInformation), or unset when the
     *  session did not request FEC. Absent for every packager until a caller passes one. */
    const std::optional<std::shared_ptr<reftools::mbstf::FECConfig>> &fecInformation() const { return m_fecInformation; };

    virtual void doObjectPackage() = 0;

    /** Applies the settings of this packager to a Transmitter it has just made. Called with m_transmitterMutex held. */
    void configureNewTransmitter();
    /** Marks what the Transmitter sends with the dscpMarking that the Distribution Session has now (none: not marked). A marking that the socket does
     *  not accept is reported and the session goes on unmarked. Called with m_transmitterMutex held, for a new Transmitter and when the session is reconfigured. */
    void applyTrafficClass();
    /** Takes the object of the given TOI out of the FDT and stops sending it. Does nothing for TOI 0 or when there is no Transmitter. */
    void withdrawFromFdt(uint32_t toi);
    /** Takes every object out of the FDT and stops sending them all. */
    void withdrawAllFromFdt();

    std::shared_ptr<std::recursive_mutex> m_transmitterMutex;
    std::shared_ptr<LibFlute::Transmitter> m_transmitter;
    boost::asio::io_context m_io;
    uint32_t m_queuedToi;
    bool m_queued;
    std::atomic_bool m_deactivating;
    std::string m_queuedObjectId;

private:
    static void workerLoop(ObjectPackager*);
    std::shared_ptr<ObjectStore> m_objectStore;
    ObjectController &m_controller;
    SsmPort m_ssmPort;
    uint32_t m_rateLimit;
    unsigned short m_mtu;
    std::thread m_workerThread;
    std::atomic_bool m_workerCancel;
    std::atomic_bool m_workerRunning;
    std::optional<std::string> m_tunnelAddress;
    in_port_t m_tunnelPort;
    std::optional<std::shared_ptr<reftools::mbstf::FECConfig>> m_fecInformation;
    std::atomic_bool m_retainTransmittedInFdt{false};
};

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
#endif /* _MBS_TF_OBJECT_PACKAGER_HH_ */

