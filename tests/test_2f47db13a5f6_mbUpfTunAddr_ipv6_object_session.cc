/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: IPv6 tunnel endpoint of an object Distribution Session, unit test
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Case 2f47db13a5f6 (ProjectTrackers #331), for the Object Distribution Method (the Packet Distribution Method has made a tunnel of an IPv6 address
 * from the start).
 *
 * TS 29.581 V19.3.0 Table 6.1.6.2.4-1: “The tunnel endpoint address of the MB-UPF that supports this MBS Distribution Session at reference point Nmb9 or the tunnel endpoint address of the MBMS-GW at reference point SGi-mb.”
 *
 * TS 29.571 V19.8.0 Table 5.2.4.22-1: “At least one of these IEs shall be present.”
 *
 * The attribute is a TunnelAddress, which has an IPv4 address, an IPv6 address and a port, of which one of the two addresses is enough. The object
 * Distribution Methods took only the IPv4 address, so a session whose MB-UPF has an IPv6 address alone was sent straight to the multicast
 * destination, with no tunnel. The test reads the tunnel address that the session gives to the controllers of the object Distribution Methods
 * (DistributionSession::getTunnelAddr()), and then sends an object through the packagers to the tunnel endpoint of an IPv6 session, on a socket of the
 * local host that listens on ::1, and reads what arrives there: for a session with a group and a source of IPv6, and for one with a group and a source of
 * IPv4 (the tunnel endpoint and the group are of families of their own; the Transmitter of rt-libflute used to open its socket for the family of the group,
 * and serves the other family from its change "the socket of a tunnel follows the address family of the tunnel endpoint", so the IPv4 group needs rt-libflute
 * from that change on). The Distribution Session of an IPv4 tunnel is as it was.
 *
 * With the option --old-behaviour the tunnel address is read as it was before the change (the IPv4 address only), which the checks of the IPv6 tunnel must refuse.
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
#include "openapi/model/TunnelAddress.h"

using namespace com::fiveg_mag::ref_tools::mbstf;
using namespace std::literals;
using fiveg_mag_reftools::CJson;

static int g_pass = 0;
static int g_fail = 0;
static bool g_old_behaviour = false;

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

/* The tunnel address as the controllers of the object Distribution Methods get it. */
static std::optional<std::string> tunnelAddress(const DistributionSession &session)
{
    if (g_old_behaviour) {
        const auto &tunnel = session.getTunnel();
        if (tunnel && tunnel.value()) return tunnel.value()->getIpv4Addr();
        return std::nullopt;
    }
    return session.getTunnelAddr();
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

/* The request of an object Distribution Session whose MB-UPF has the tunnel address given (the members of a TunnelAddress as JSON text). */
static CJson request(const std::string &tunnel_address, bool ipv4_group = false)
{
    const std::string source = ipv4_group ? R"("ipv4Addr": "192.0.2.10")" : R"("ipv6Addr": "fd00::1")";
    const std::string group = ipv4_group ? R"("ipv4Addr": "232.1.2.3")" : R"("ipv6Addr": "ff3e::1:2:3")";
    return CJson::parse(R"({"distSession": {"distSessionId": "cab87e4b-01b1-4138-9018-7d30bcb1606b", "distSessionState": "INACTIVE",
        "mbUpfTunAddr": {)" + tunnel_address + R"(}, "mbr": "10 Mbps",
        "upTrafficFlowInfo": {"transportSessionId": 1001, "srcIpAddr": {)" + source + R"(},
                              "destIpAddr": {)" + group + R"(}, "portNumber": 5000},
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

/* A UDP socket on the IPv6 loopback address of the local host. */
class Ipv6Receiver {
public:
    Ipv6Receiver()
    {
        m_fd = socket(AF_INET6, SOCK_DGRAM, 0);
        sockaddr_in6 addr;
        std::memset(&addr, 0, sizeof(addr));
        addr.sin6_family = AF_INET6;
        addr.sin6_addr = in6addr_loopback;
        m_bound = (bind(m_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
        if (!m_bound) return;
        socklen_t len = sizeof(addr);
        getsockname(m_fd, reinterpret_cast<sockaddr*>(&addr), &len);
        m_port = ntohs(addr.sin6_port);
    }
    ~Ipv6Receiver() { close(m_fd); }

    bool bound() const { return m_bound; }
    in_port_t port() const { return m_port; }

    /** The payloads of the datagrams that arrive until none has for \p quiet; the first is waited for up to \p first. */
    std::vector<std::vector<uint8_t>> collect(std::chrono::milliseconds first, std::chrono::milliseconds quiet)
    {
        std::vector<std::vector<uint8_t>> result;
        auto wait = first;
        for (;;) {
            timeval timeout{static_cast<time_t>(wait.count() / 1000), static_cast<suseconds_t>((wait.count() % 1000) * 1000)};
            setsockopt(m_fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
            uint8_t buffer[2048];
            const ssize_t n = recv(m_fd, buffer, sizeof(buffer), 0);
            if (n <= 0) break;
            result.emplace_back(buffer, buffer + n);
            wait = quiet;
        }
        return result;
    }

private:
    int m_fd;
    bool m_bound = false;
    in_port_t m_port = 0;
};

static const auto kFirst = 5s;     // the first datagram of what is sent
static const auto kQuiet = 1500ms; // no datagram for this long: all of what is sent has arrived

/* Whether there is at least one datagram and each holds an IPv6 header (version 6, next header UDP) of the group that the session sends to. */
static bool allIpv6ToTheGroup(const std::vector<std::vector<uint8_t>> &datagrams)
{
    in6_addr group;
    inet_pton(AF_INET6, "ff3e::1:2:3", &group);
    if (datagrams.empty()) return false;
    for (const auto &d : datagrams) {
        if (d.size() < 48 || (d[0] >> 4) != 6 || d[6] != IPPROTO_UDP) return false;
        if (std::memcmp(&d[24], &group, sizeof(group)) != 0) return false;
    }
    return true;
}

/* The same for an IPv4 header (version 4, protocol UDP), from the source of the session to its group. */
static bool allIpv4ToTheGroup(const std::vector<std::vector<uint8_t>> &datagrams)
{
    in_addr group, source;
    inet_pton(AF_INET, "232.1.2.3", &group);
    inet_pton(AF_INET, "192.0.2.10", &source);
    if (datagrams.empty()) return false;
    for (const auto &d : datagrams) {
        if (d.size() < 28 || (d[0] >> 4) != 4 || d[9] != IPPROTO_UDP) return false;
        if (std::memcmp(&d[12], &source, sizeof(source)) != 0 || std::memcmp(&d[16], &group, sizeof(group)) != 0) return false;
    }
    return true;
}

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

/* The object that a packager is given is sent to the tunnel endpoint at the IPv6 address of the session, as the controllers set the packager up. */
template <class Kind>
static void sendsToAnIpv6Tunnel(bool ipv4_group = false)
{
    const std::string kind = std::string(Kind::name) + (ipv4_group ? " (IPv4 group)" : "");
    Ipv6Receiver tunnel;
    if (!tunnel.bound()) {
        g_fail++;
        std::printf("ERROR: %s: the IPv6 loopback address is not available to the test.\n", Kind::name);
        return;
    }
    CJson json = request("\"ipv6Addr\": \"::1\", \"portNumber\": " + std::to_string(tunnel.port()), ipv4_group);
    DistributionSession session(json, true);
    auto controller = std::make_shared<IdleController>(session);
    session.setController(controller);
    auto store = std::make_shared<ObjectStore>(*controller);

    const std::optional<std::string> tunnel_addr = tunnelAddress(session);
    check(tunnel_addr == std::optional<std::string>("::1"), kind + ": the tunnel address of a session with an IPv6 address alone is that address");
    check(session.getTunnelPortNumber() == tunnel.port(), kind + ": the tunnel port is the port of the TunnelAddress");

    SsmPort ssm(session.getSsmPort());
    typename Kind::Packager packager(store, *controller, ssm, 8000, 1400, tunnel_addr, session.getTunnelPortNumber());
    Kind::add(packager, "object-1");
    const auto datagrams = tunnel.collect(kFirst, kQuiet);
    check(datagrams.size() > 1, kind + ": the object is sent to the IPv6 tunnel endpoint");
    if (ipv4_group) {
        check(allIpv4ToTheGroup(datagrams), kind + ": each datagram of the tunnel holds an IPv4 packet from 192.0.2.10 for the group 232.1.2.3");
    } else {
        check(allIpv6ToTheGroup(datagrams), kind + ": each datagram of the tunnel holds an IPv6 packet for the group ff3e::1:2:3");
    }
    packager.abortOutput();
}

static void readsTheTunnelAddress()
{
    {
        CJson json = request("\"ipv4Addr\": \"127.0.0.7\", \"portNumber\": 5678");
        DistributionSession session(json, true);
        check(tunnelAddress(session) == std::optional<std::string>("127.0.0.7"), "a session with an IPv4 address alone has that address as its tunnel address");
        check(session.getTunnelPortNumber() == 5678, "the port of that tunnel is 5678");
    }
    {
        CJson json = request("\"ipv4Addr\": \"127.0.0.7\", \"ipv6Addr\": \"2001:db8::7\", \"portNumber\": 5678");
        DistributionSession session(json, true);
        check(tunnelAddress(session) == std::optional<std::string>("127.0.0.7"), "a session with both addresses keeps the IPv4 address, as before");
    }
    {
        CJson json = request("\"ipv6Addr\": \"2001:db8::7\", \"portNumber\": 5678");
        DistributionSession session(json, true);
        check(tunnelAddress(session) == std::optional<std::string>("2001:db8::7"), "a session with an IPv6 address alone has that address as its tunnel address");
    }
}

int main(int argc, char **argv)
{
    for (int i = 1; i < argc; i++) if (std::string(argv[i]) == "--old-behaviour") g_old_behaviour = true;
    ogs_core_initialize();
    initialise_logging();
    /* the packagers write under the domain of the SBI library */
    ogs_log_install_domain(&__ogs_sbi_domain, "sbi", ogs_core()->log.level);

    readsTheTunnelAddress();
    sendsToAnIpv6Tunnel<CarouselKind>();
    sendsToAnIpv6Tunnel<ListKind>();
    sendsToAnIpv6Tunnel<CarouselKind>(true);
    sendsToAnIpv6Tunnel<ListKind>(true);

    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
