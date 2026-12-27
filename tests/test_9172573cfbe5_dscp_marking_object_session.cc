/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: dscpMarking of an object Distribution Session, unit test
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Case 9172573cfbe5 (ProjectTrackers #637), for the Object Distribution Method (the Packet Distribution Method is test_9172573cfbe5_dscp_marking_packet_session.cc).
 *
 * TS 29.581 V19.3.0 Table 6.1.6.2.4-1: “DSCP Marking to be applied to outgoing traffic. It shall be encoded as two octet string in hexadecimal representation. The first octet shall contain the DSCP value in the IPv4 Type-of-Service or the IPv6 Traffic-Class field and the second octet shall contain the ToS/Traffic Class mask field, which shall be set to "0xFC".”
 *
 * The packagers of the object Distribution Methods (the carousel, and the list that serves a collection and a segment stream) are run on the real FLUTE
 * Transmitter of rt-libflute, sending to a UDP socket of the local host, and the marking is read where the packets arrive: the Type-of-Service of the
 * datagram (IP_RECVTOS), and for a tunnel also that of the inner IPv4 header the Transmitter builds. The octet that is applied is the first octet of the attribute under
 * its second octet, as for the packet Distribution Method (TrafficClass.hh). A session that is reconfigured is marked with its new value from then on.
 */

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include "ogs-core.h"
#include "ogs-sbi.h"

#include "common.hh"
#include "DistributionSession.hh"
#include "ObjectCarouselPackager.hh"
#include "ObjectController.hh"
#include "ObjectListPackager.hh"
#include "ObjectStore.hh"
#include "SsmPort.hh"
#include "openapi/model/CreateReqData.h"
#include "openapi/model/DistSession.h"

using namespace com::fiveg_mag::ref_tools::mbstf;
using namespace std::literals;
using fiveg_mag_reftools::CJson;

static int g_pass = 0;
static int g_fail = 0;

static void check(bool ok, const std::string &what)
{
    if (ok) {
        g_pass++;
        std::printf("INFO: %s passed.\n", what.c_str());
    } else {
        g_fail++;
        std::printf("ERROR: %s failed.\n", what.c_str());
    }
}

/* An ObjectController that does nothing: the packagers ask their controller for the session only. */
class IdleController : public ObjectController {
public:
    IdleController(DistributionSession &session) : ObjectController(session) {};
    virtual ~IdleController() {};

    virtual void processEvent(Event &, SubscriptionService &) override {};
    virtual void reconfigurePushObjectIngester() override {};
    virtual void reconfigurePullObjectIngesters() override {};
    virtual void reconfigureObjectPackager() override {};
    virtual void flushPackagerQueue() override {};

protected:
    virtual void initPushObjectIngester() override {};
    virtual void initPullObjectIngesters() override {};
    virtual void setObjectPackager() override {};
    virtual void activateObjectPackager() override {};
    virtual void deactivateObjectPackager() override {};
};

/* The packagers take their minimum object expiry from the application's configuration, which a unit test does not have. */
class TestCarouselPackager : public ObjectCarouselPackager {
public:
    using ObjectCarouselPackager::ObjectCarouselPackager;
protected:
    virtual std::chrono::milliseconds minimumObjectExpiry() const override { return 30s; }
};

class TestListPackager : public ObjectListPackager {
public:
    using ObjectListPackager::ObjectListPackager;
protected:
    virtual std::optional<std::chrono::milliseconds> minimumObjectExpiry() const override { return 30s; }
};

/* The request of an object Distribution Session, with the dscpMarking given (an attribute of the session as JSON text, or empty for none). */
static CJson request(const std::string &dscp_marking)
{
    return CJson::parse(R"({"distSession": {"distSessionId": "cab87e4b-01b1-4138-9018-7d30bcb1606b", "distSessionState": "INACTIVE",
        "mbUpfTunAddr": {"ipv4Addr": "127.0.0.7", "portNumber": 5678}, "mbr": "10 Mbps",
        "upTrafficFlowInfo": {"transportSessionId": 1001, "srcIpAddr": {"ipv4Addr": "127.0.0.7"},
                              "destIpAddr": {"ipv4Addr": "127.0.0.1"}, "portNumber": 5000},)" +
        (dscp_marking.empty() ? std::string() : "\"dscpMarking\": \"" + dscp_marking + "\",") + R"(
        "objDistributionData": {"objDistributionOperatingMode": "CAROUSEL", "objAcquisitionMethod": "PULL",
                                "objAcquisitionIdsPull": ["manifest.json"]}}})");
}

static std::shared_ptr<ObjectStore::Object> makeObject(const std::string &object_id)
{
    ObjectStore::ObjectData data(3000, 0x31);
    ObjectStore::Metadata metadata(object_id, "application/octet-stream", "http://origin.example/" + object_id,
                                   "http://origin.example/" + object_id, "acquisition-" + object_id,
                                   std::chrono::system_clock::now());
    return std::make_shared<ObjectStore::Object>(std::move(data), std::move(metadata));
}

/* A UDP socket of the local host that reports the Type-of-Service of each datagram it receives. */
class Receiver {
public:
    struct Datagram {
        int tos;
        std::vector<uint8_t> payload;
    };

    Receiver()
    {
        m_fd = socket(AF_INET, SOCK_DGRAM, 0);
        int on = 1;
        setsockopt(m_fd, IPPROTO_IP, IP_RECVTOS, &on, sizeof(on));
        sockaddr_in addr;
        std::memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (bind(m_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) std::printf("ERROR: cannot bind the receiving socket.\n");
        socklen_t len = sizeof(addr);
        getsockname(m_fd, reinterpret_cast<sockaddr*>(&addr), &len);
        m_port = ntohs(addr.sin_port);
    }
    ~Receiver() { close(m_fd); }

    in_port_t port() const { return m_port; }

    /** The datagrams that arrive until none has for \p quiet; the first is waited for up to \p first. */
    std::vector<Datagram> collect(std::chrono::milliseconds first, std::chrono::milliseconds quiet)
    {
        std::vector<Datagram> result;
        auto wait = first;
        for (;;) {
            timeval timeout{static_cast<time_t>(wait.count() / 1000), static_cast<suseconds_t>((wait.count() % 1000) * 1000)};
            setsockopt(m_fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
            uint8_t buffer[2048];
            char control[128];
            iovec iov{buffer, sizeof(buffer)};
            msghdr msg;
            std::memset(&msg, 0, sizeof(msg));
            msg.msg_iov = &iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control;
            msg.msg_controllen = sizeof(control);
            const ssize_t n = recvmsg(m_fd, &msg, 0);
            if (n <= 0) break;
            Datagram d{-1, std::vector<uint8_t>(buffer, buffer + n)};
            for (cmsghdr *c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
                if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_TOS) d.tos = *reinterpret_cast<uint8_t*>(CMSG_DATA(c));
            }
            result.push_back(std::move(d));
            wait = quiet;
        }
        return result;
    }

private:
    int m_fd;
    in_port_t m_port;
};

/* Whether there is at least one datagram and each has the Type-of-Service \p tos. */
static bool allMarked(const std::vector<Receiver::Datagram> &datagrams, int tos)
{
    if (datagrams.empty()) return false;
    for (const auto &d : datagrams) if (d.tos != tos) return false;
    return true;
}

/* Whether there is at least one datagram of a tunnel and the IPv4 header inside each of them has the Type-of-Service \p tos. */
static bool allMarkedInside(const std::vector<Receiver::Datagram> &datagrams, int tos)
{
    if (datagrams.empty()) return false;
    for (const auto &d : datagrams) {
        if (d.payload.size() < 20 || d.payload[0] != 0x45 || d.payload[1] != tos) return false;
    }
    return true;
}

/* The octet in hexadecimal, as the attribute and the traffic class are written. */
static std::string hex(int octet)
{
    char text[8];
    std::snprintf(text, sizeof(text), "0x%02X", octet);
    return text;
}

static const auto kFirst = 5s;   // the first datagram of what is sent
static const auto kQuiet = 1500ms; // no datagram for this long: all of what is sent has arrived

/* A carousel and a list packager made the same way, so that the same checks run on both. */
struct CarouselKind {
    using Packager = TestCarouselPackager;
    static constexpr const char *name = "carousel";
    static void add(Packager &packager, const std::string &id)
    {
        ObjectCarouselPackager::PackageItem item(makeObject(id), ObjectCarouselPackager::duration_type(60.0));
        packager.add(item);
    }
};

struct ListKind {
    using Packager = TestListPackager;
    static constexpr const char *name = "list";
    static void add(Packager &packager, const std::string &id) { packager.add(ObjectListPackager::PackageItem(makeObject(id))); }
};

/* The packets that a packager sends carry the marking of the session, with the ECN bits left out, and none when the session has no dscpMarking. */
template <class Kind>
static void marksWhatItSends(const std::string &dscp_marking, int expected_tos, const std::string &what)
{
    CJson json = request(dscp_marking);
    DistributionSession session(json, true);
    auto controller = std::make_shared<IdleController>(session);
    session.setController(controller);
    auto store = std::make_shared<ObjectStore>(*controller);

    Receiver receiver;
    SsmPort ssm(receiver.port(), "127.0.0.1", std::nullopt);
    typename Kind::Packager packager(store, *controller, ssm, 8000, 1400, std::nullopt, 0);
    Kind::add(packager, "object-1");
    const auto datagrams = receiver.collect(kFirst, kQuiet);
    check(datagrams.size() > 1, std::string(Kind::name) + ": " + what + ": the object is sent");
    check(allMarked(datagrams, expected_tos), std::string(Kind::name) + ": " + what + ": every datagram has the Type-of-Service " + hex(expected_tos));
    packager.abortOutput();
}

/* In a tunnel the marking is on the outer datagram and on the IPv4 header that the Transmitter builds inside it. */
template <class Kind>
static void marksTheTunnel()
{
    CJson json = request("B8FC");
    DistributionSession session(json, true);
    auto controller = std::make_shared<IdleController>(session);
    session.setController(controller);
    auto store = std::make_shared<ObjectStore>(*controller);

    Receiver tunnel;
    SsmPort ssm(5000, "232.1.2.3", std::optional<std::string>("127.0.0.1"));
    typename Kind::Packager packager(store, *controller, ssm, 8000, 1400, std::optional<std::string>("127.0.0.1"), tunnel.port());
    Kind::add(packager, "object-1");
    const auto datagrams = tunnel.collect(kFirst, kQuiet);
    check(datagrams.size() > 1, std::string(Kind::name) + ": a tunnel: the object is sent");
    check(allMarked(datagrams, 0xB8), std::string(Kind::name) + ": a tunnel: the datagrams sent to the tunnel have the Type-of-Service 0xB8");
    check(allMarkedInside(datagrams, 0xB8), std::string(Kind::name) + ": a tunnel: the IPv4 header inside each datagram has the Type-of-Service 0xB8");
    packager.abortOutput();
}

/* A session that is reconfigured is marked with the new dscpMarking, or not marked once it has none. */
template <class Kind>
static void followsTheReconfiguration()
{
    CJson json = request("B8FC");
    DistributionSession session(json, true);
    auto controller = std::make_shared<IdleController>(session);
    session.setController(controller);
    auto store = std::make_shared<ObjectStore>(*controller);

    Receiver receiver;
    SsmPort ssm(receiver.port(), "127.0.0.1", std::nullopt);
    typename Kind::Packager packager(store, *controller, ssm, 8000, 1400, std::nullopt, 0);
    Kind::add(packager, "object-1");
    check(allMarked(receiver.collect(kFirst, kQuiet), 0xB8), std::string(Kind::name) + ": reconfiguration: the first object is sent with 0xB8");

    auto dist_session = session.distributionSessionReqData()->getDistSession();
    dist_session->setDscpMarking(std::optional<std::string>("2CFC"));
    packager.updateFluteInfo(ssm, 8000, std::nullopt, 0);
    Kind::add(packager, "object-2");
    const auto changed = receiver.collect(kFirst, kQuiet);
    check(!changed.empty() && changed.back().tos == 0x2C, std::string(Kind::name) + ": reconfiguration: after a new dscpMarking the next object is sent with 0x2C");

    dist_session->setDscpMarking(std::optional<std::string>());
    packager.updateFluteInfo(ssm, 8000, std::nullopt, 0);
    Kind::add(packager, "object-3");
    const auto removed = receiver.collect(kFirst, kQuiet);
    check(!removed.empty() && removed.back().tos == 0, std::string(Kind::name) + ": reconfiguration: without a dscpMarking the next object is sent without a marking");
    packager.abortOutput();
}

template <class Kind>
static void runAll()
{
    marksWhatItSends<Kind>("B8FC", 0xB8, "dscpMarking B8FC");
    marksWhatItSends<Kind>("2CFC", 0x2C, "dscpMarking 2CFC");
    marksWhatItSends<Kind>("B9FC", 0xB8, "a value with an ECN bit set, B9FC, is sent as 0xB8");
    marksWhatItSends<Kind>("", 0, "no dscpMarking");
    marksTheTunnel<Kind>();
    followsTheReconfiguration<Kind>();
}

int main()
{
    ogs_core_initialize();
    initialise_logging();
    /* the packagers write under the domain of the SBI library */
    ogs_log_install_domain(&__ogs_sbi_domain, "sbi", ogs_core()->log.level);

    runAll<CarouselKind>();
    runAll<ListKind>();

    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
