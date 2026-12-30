/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: the transportSessionId of the flow is the TSI of the FLUTE session, unit test
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Case 2fe91c986d35 (ProjectTrackers #637, note): where the User Plane delivery protocol is the FLUTE protocol of RFC 5775, the transportSessionId of the
 * UpTrafficFlowInfo of the Distribution Session is the 32-bit ALC TSI of the session. The session of the create request is read through its getTSI(), for
 * values that need more than 16 bits, and the packets that the real FLUTE Transmitter of rt-libflute sends under the packager of the session, to the loopback
 * address of the local host, are read as they arrive: the TSI field of their LCT header (RFC 5651 clause 5.1, a field of 32 x S + 16 x H bits) is that value.
 * The LCT header of the FLUTE of TS 26.346 has the field of 16 bits, so the packets are read for the values that fit it; the MBSTF does not transmit a session
 * whose TSI is wider (its Carousel reports it), which is not a matter of this row. The generated model of the UpTrafficFlowInfo holds the transportSessionId
 * in 32 bits with a sign, so the largest value that its parser takes is 2147483647; what lies above is not covered here.
 *
 * TS 29.581 V19.3.0 Table 6.1.6.2.13-1: “NOTE 1: When the User Plane delivery protocol conforms to IETF RFC 5775 [19], the "transportSessionId” attribute indicates the 32-bit ALC TSI.”
 *
 * TS 26.346 V19.3.0 clause 7.2.7: "- The Transmission Session Identifier (TSI) field shall be of length 16 bits (S=0, H=1, 16 bits)."
 */

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <cstdio>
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
#include "ObjectStore.hh"
#include "SsmPort.hh"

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

/* An ObjectController that does nothing: the packager asks its controller only for the session's transport session identifier. */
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

/* The packager takes its minimum object expiry from the application's configuration, which a unit test does not have. */
class TestCarouselPackager : public ObjectCarouselPackager {
public:
    using ObjectCarouselPackager::ObjectCarouselPackager;
protected:
    virtual std::chrono::milliseconds minimumObjectExpiry() const override { return 30s; }
};

/* The create request of an object Distribution Session whose flow has the transportSessionId given. */
static CJson request(uint64_t transport_session_id)
{
    return CJson::parse(std::string(R"({"distSession": {"distSessionId": "cab87e4b-01b1-4138-9018-7d30bcb1606c", "distSessionState": "INACTIVE",
        "mbUpfTunAddr": {"ipv4Addr": "127.0.0.7", "portNumber": 5678}, "mbr": "10 Mbps",
        "upTrafficFlowInfo": {"transportSessionId": )") + std::to_string(transport_session_id) + R"(, "srcIpAddr": {"ipv4Addr": "127.0.0.7"},
                              "destIpAddr": {"ipv4Addr": "232.0.0.1"}, "portNumber": 5000},
        "objDistributionData": {"objDistributionOperatingMode": "CAROUSEL", "objAcquisitionMethod": "PULL",
                                "objAcquisitionIdsPull": ["manifest.json"]}}})");
}

/* The TSI of an ALC packet: the field of the LCT header that follows the congestion control information. A packet that is not LCT version 1 gives no value. */
static std::optional<uint64_t> alcTsi(const std::vector<uint8_t> &packet)
{
    if (packet.size() < 8 || (packet[0] >> 4) != 1) return std::nullopt;
    const unsigned c = (packet[0] >> 2) & 0x3;
    const unsigned s = (packet[1] >> 7) & 0x1;
    const unsigned h = (packet[1] >> 4) & 0x1;
    const size_t begin = 4 + 4 * (c + 1);
    const size_t octets = 4 * s + 2 * h;
    if (packet.size() < begin + octets) return std::nullopt;
    uint64_t value = 0;
    for (size_t i = 0; i < octets; i++) value = (value << 8) | packet[begin + i];
    return value;
}

/* The first datagram that arrives at the loopback port within the limit. */
static std::vector<uint8_t> firstDatagram(int fd, std::chrono::milliseconds limit)
{
    std::vector<uint8_t> packet(2048);
    struct pollfd p{fd, POLLIN, 0};
    if (::poll(&p, 1, static_cast<int>(limit.count())) <= 0) return {};
    const ssize_t n = ::recv(fd, packet.data(), packet.size(), 0);
    if (n <= 0) return {};
    packet.resize(static_cast<size_t>(n));
    return packet;
}

static int listenOn(unsigned short port)
{
    int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    int one = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    if (::bind(fd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) != 0) {
        ::close(fd);
        return -1;
    }
    return fd;
}

static std::shared_ptr<ObjectStore::Object> makeObject(const std::string &object_id)
{
    ObjectStore::ObjectData data(3000, 0x31);
    ObjectStore::Metadata metadata(object_id, "application/octet-stream", "http://origin.example/" + object_id,
                                   "http://origin.example/" + object_id, "acquisition-" + object_id,
                                   std::chrono::system_clock::now());
    return std::make_shared<ObjectStore::Object>(std::move(data), std::move(metadata));
}

/* The session of the request holds the transportSessionId as its TSI, and, when the field of the LCT header has room for it, the packets of its FLUTE session
 * carry it in that field. */
static void theTransportSessionIdIsTheTsiOfTheFluteSession(uint64_t transport_session_id, unsigned short port, bool transmitted)
{
    const std::string value = std::to_string(transport_session_id);
    CJson json = request(transport_session_id);
    DistributionSession session(json, true);
    check(session.getTSI() == transport_session_id, "2fe91c986d35: the TSI of the session is the transportSessionId of its flow, " + value);
    if (!transmitted) return;

    auto controller = std::make_shared<IdleController>(session);
    session.setController(controller);
    auto store = std::make_shared<ObjectStore>(*controller);

    int fd = listenOn(port);
    check(fd >= 0, "2fe91c986d35: a socket listens on the loopback address for the FLUTE session of " + value);
    if (fd < 0) return;

    {
        SsmPort ssm(port, "127.0.0.1", std::nullopt);
        TestCarouselPackager packager(store, *controller, ssm, 400, 1400, std::nullopt, 0);
        packager.add(ObjectCarouselPackager::PackageItem(makeObject("object-" + value), ObjectCarouselPackager::duration_type(60.0)));
        const auto packet = firstDatagram(fd, 20s);
        check(!packet.empty(), "2fe91c986d35: the FLUTE session of " + value + " sends a packet");
        const auto tsi = alcTsi(packet);
        check(tsi && *tsi == transport_session_id, "2fe91c986d35: the TSI in the LCT header of that packet is " + value + " (got " + (tsi ? std::to_string(*tsi) : std::string("none")) + ")");
        packager.flushQueue();
        packager.abortOutput();
    }
    ::close(fd);
}

int main()
{
    ogs_core_initialize();
    initialise_logging();
    ogs_log_install_domain(&__ogs_sbi_domain, "sbi", ogs_core()->log.level);

    /* a value of 16 bits or fewer, and the largest of them, whose packets are read; one that needs more than 16 and the largest that the model takes, whose
     * session holds them as its TSI */
    const unsigned short first_port = static_cast<unsigned short>(34000 + ::getpid() % 2000);
    theTransportSessionIdIsTheTsiOfTheFluteSession(1001, first_port, true);
    theTransportSessionIdIsTheTsiOfTheFluteSession(65535, first_port + 1, true);
    theTransportSessionIdIsTheTsiOfTheFluteSession(70000, first_port + 2, false);
    theTransportSessionIdIsTheTsiOfTheFluteSession(2147483647ULL, first_port + 3, false);

    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
