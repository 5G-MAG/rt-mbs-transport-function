#ifndef _MBS_TF_OBJECT_LIST_PACKAGER_HH_
#define _MBS_TF_OBJECT_LIST_PACKAGER_HH_
/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: Object List Packager class
 ******************************************************************************
 * Copyright: (C)2025 British Broadcasting Corporation
 * Author(s): Dev Audsin <dev.audsin@bbc.co.uk>
 * License: 5G-MAG Public License v1
 *
 * For full license terms please see the LICENSE file distributed with this
 * program. If this file is missing then the license can be retrieved from
 * https://drive.google.com/file/d/1cinCiA778IErENZ3JN52VFW-1ffHpx7Z/view
 */

#include <chrono>
#include <list>
#include <memory>
#include <optional>
#include <string>

#include <netinet/in.h>

#include <boost/asio.hpp>

#include "common.hh"
#include "ObjectPackager.hh"
#include "ObjectStore.hh"

MBSTF_NAMESPACE_START

class ObjectController;

class ObjectListPackager : public ObjectPackager {
public:
    using time_type = std::chrono::system_clock::time_point;

    class PackageItem {
    public:
        PackageItem();
        PackageItem(const std::shared_ptr<ObjectStore::Object> &object, const std::optional<time_type> &deadline = std::nullopt);
        PackageItem(const PackageItem &other);
        PackageItem(PackageItem &&other);
        virtual ~PackageItem() {};

        PackageItem &operator=(const PackageItem &other);
        PackageItem &operator=(PackageItem &&other);

        operator bool() const { return !!m_object; };

        const std::shared_ptr<ObjectStore::Object> &object() { return m_object; };
        std::shared_ptr<const ObjectStore::Object> object() const { return m_object; };
        PackageItem &object(const std::shared_ptr<ObjectStore::Object> &object) { m_object = object; return *this; };
        PackageItem &object(std::shared_ptr<ObjectStore::Object> &&object) { m_object = std::move(object); return *this; };

        bool hasDeadline() const { return m_deadline.has_value(); }
        const std::optional<time_type> &deadline() const { return m_deadline; }
        time_type deadline(const time_type &default_deadline) const { return m_deadline.value_or(default_deadline); }
        PackageItem &deadline(std::nullopt_t) { m_deadline.reset(); return *this; }
        PackageItem &deadline(const time_type &deadline) { m_deadline = deadline; return *this; }
        PackageItem &deadline(time_type &&deadline) { m_deadline = std::move(deadline); return *this; }


        /** Transmission order for the packaging queue.
         *
         * TS 26.517 V18.6.0 clause 6.2.3.5: "The MBSTF shall transmit each object in the object
         * list such that the last packet of the delivered FLUTE transmission object (including any
         * FEC recovery packets, when configured) is available at the MBSTF Client no later than its
         * availability start time."
         *
         * The deadline carried by a PackageItem is that availability start time, so ordering the
         * queue by it is what implements the clause. An item with no deadline sorts after every
         * item that has one: nothing is known about when it must arrive, so it cannot be allowed to
         * displace an object that does have a stated time.
         *
         * A named predicate rather than an inline comparator so that the ordering can be tested
         * directly, the queue itself being private and fed only through a live packager.
         */
        static bool earlierDeadlineFirst(const PackageItem &a, const PackageItem &b) {
            if (a.m_deadline.has_value() && b.m_deadline.has_value()) {
                return a.m_deadline < b.m_deadline;
            }
            return a.m_deadline.has_value();
        };
    private:
        std::shared_ptr<ObjectStore::Object> m_object;
        std::optional<time_type> m_deadline;
    };

    /** The File@Expires value for an object.
     *
     * The object's availability start time is a ceiling: TS 26.517 V19.3.0 clause 6.2.3.5 has the File@Expires attribute of each object set
     * "equal to or earlier than its latest availability start time". The availability end time, which is not earlier than the start time, is
     * a ceiling too, so an announced expiry later than it would claim that the object can still be used after it is not available; it is the
     * one that applies when the start time is not known. An ingest response's Cache-Control can sit either side of them, so the earliest of
     * them and of the expiry from the response is taken whenever they are known. The same clause gives the end time to Cache-Control@Expires.
     *
     * File@Expires is no longer declared in the profiled schema of TS 26.346 V19.3.0 (it is admitted by xs:anyAttribute), and the receivers of
     * the MBS Client do not apply it, so a value that is already past when the object is sent (the object is sent after its start time) does not
     * make the object expired for them.
     *
     * A named rule rather than inline arithmetic so that it can be tested directly; the call site
     * sits inside the send path, which needs a live FLUTE transmitter and its sockets.
     *
     * \param cache_expires      Expiry derived from the ingest response, if any.
     * \param availability_end   The object's availability end time, if known.
     * \param fallback           Used when the ingest response carried no expiry.
     * \param earliest           The earliest expiry to announce, if any. An origin that sends an object
     *                          already expired would otherwise have it announced expired, and the MBS
     *                          Client would not cache it. The availability start and end times still cap the result.
     * \param availability_start The object's availability start time, if known.
     * \return the File@Expires value to write.
     */
    static time_type fileExpiryTime(const std::optional<time_type> &cache_expires,
                                    const std::optional<time_type> &availability_end,
                                    const time_type &fallback,
                                    const std::optional<time_type> &earliest = std::nullopt,
                                    const std::optional<time_type> &availability_start = std::nullopt) {
        time_type expires_at = cache_expires.value_or(fallback);
        if (earliest && *earliest > expires_at) expires_at = *earliest;
        if (availability_start && *availability_start < expires_at) {
            expires_at = *availability_start;
        }
        if (availability_end && *availability_end < expires_at) {
            expires_at = *availability_end;
        }
        return expires_at;
    };

    ObjectListPackager() = delete;
    ObjectListPackager(const std::shared_ptr<ObjectStore> &object_store, ObjectController &controller,
                       const std::list<PackageItem> &object_to_package, const SsmPort &ssm_port, uint32_t rateLimit,
                       unsigned short mtu, const std::optional<std::string> &tunnel_address, in_port_t tunnel_port);
    ObjectListPackager(const std::shared_ptr<ObjectStore> &object_store, ObjectController &controller,
                       std::list<PackageItem> &&object_to_package, const SsmPort &ssm_port, uint32_t rateLimit, unsigned short mtu,
                       const std::optional<std::string> &tunnel_address, in_port_t tunnel_port);
    ObjectListPackager(const std::shared_ptr<ObjectStore> &object_store, ObjectController &controller, const SsmPort &ssm_port,
                       uint32_t rateLimit, unsigned short mtu, const std::optional<std::string> &tunnel_address,
                       in_port_t tunnel_port,
                       const std::optional<std::shared_ptr<reftools::mbstf::FECConfig>> &fec_information = std::nullopt);
    virtual ~ObjectListPackager();

    bool add(const PackageItem &item);
    bool add(PackageItem &&item);

    /** The least time that the sending of an object takes at the rate limit of the Distribution Session, with the repair symbols of the AL-FEC
     *  that is configured counted (the headers of the packets are not).
     *
     * @param object_octets The size of the object.
     * @param rate_limit_kbps The rate limit of the Distribution Session, in kilobits per second; zero is no limit.
     * @param fec_repair_percent The repair symbols that are sent with the source symbols, as a percentage of them; zero is no AL-FEC.
     */
    static std::chrono::milliseconds transmissionTime(size_t object_octets, uint32_t rate_limit_kbps, uint32_t fec_repair_percent);

    /** Whether the last packet of an object that starts to be sent at a time is sent by the availability start time of the object. */
    static bool canBeDeliveredByAvailabilityStart(const time_type &start_of_transmission, size_t object_octets, uint32_t rate_limit_kbps,
                                                  uint32_t fec_repair_percent, const time_type &availability_start_time);

    bool updateFluteInfo(const SsmPort &ssm_port, uint32_t rateLimit, const std::optional<std::string> &tunnel_address,
                         in_port_t tunnel_port);

    virtual bool deactivate();
    virtual void flushQueue();

protected:
    virtual void doObjectPackage();
    /** The shortest time an object stays described as available, from the configuration of the MBSTF, when there is one. */
    virtual std::optional<std::chrono::milliseconds> minimumObjectExpiry() const;

private:
    void sortListByPolicy();
    void objectSendCompletion(std::string &object_id, bool queue_empty);

    std::unique_ptr<std::recursive_mutex> m_packageItemsMutex;
    std::list<PackageItem> m_packageItems;
    std::optional<boost::asio::ip::udp::endpoint> m_tunnelEndpoint;
    std::shared_ptr<ObjectStore::Object> m_currentObject;
    uint32_t m_fecRepairPercent = 0; ///< the repair symbols that the Transmitter sends with the source symbols of an object, as a percentage
};

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */

#endif /* _MBS_TF_OBJECT_LIST_PACKAGER_HH_ */
