/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: dscpMarking of a packet Distribution Session, unit test
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Case 9172573cfbe5 (ProjectTrackers #637), for the Packet Distribution Method.
 *
 * TS 29.581 V19.3.0 Table 6.1.6.2.4-1: “DSCP Marking to be applied to outgoing traffic. It shall be encoded as two octet string in hexadecimal representation. The first octet shall contain the DSCP value in the IPv4 Type-of-Service or the IPv6 Traffic-Class field and the second octet shall contain the ToS/Traffic Class mask field, which shall be set to "0xFC".”
 *
 * What is covered: the octet taken from the attribute (the value under the mask), the IPv4 and IPv6 header that the packet proxy makes, and the
 * packets that the scheduler sends to the tunnel (read at the receiving end of the tunnel with IP_RECVTOS, so the marking is that of the wire).
 * The marking of the packets that the FLUTE Transmitter of an object Distribution Session sends is covered by test_9172573cfbe5_dscp_marking_object_session.cc.
 */

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/udp.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include "ogs-core.h"
#include "ogs-sbi.h"

#include "common.hh"
#include "Packet.hh"
#include "PacketProxyPacketisation.hh"
#include "PacketScheduler.hh"
#include "SsmPort.hh"
#include "TrafficClass.hh"

using namespace com::fiveg_mag::ref_tools::mbstf;
using namespace std::literals;

static int g_pass = 0;
static int g_fail = 0;
/* With --old-behaviour the marking is not applied anywhere, as it was before, to show that the checks fail then. */
static bool g_old_behaviour = false;
static uint8_t T(uint8_t tos) { return g_old_behaviour ? 0 : tos; }
static std::optional<uint8_t> M(const std::optional<uint8_t> &marking) { return g_old_behaviour ? std::nullopt : marking; }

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

static void testTrafficClassOfDscpMarking()
{
    check(traffic_class_of_dscp_marking(std::string("B8FC")) == std::optional<uint8_t>(0xB8), "B8FC marks 0xB8 (EF)");
    check(traffic_class_of_dscp_marking(std::string("b8fc")) == std::optional<uint8_t>(0xB8), "lower case digits are read as well");
    check(traffic_class_of_dscp_marking(std::string("BBFC")) == std::optional<uint8_t>(0xB8), "the two ECN bits are outside the mask and are not marked");
    check(traffic_class_of_dscp_marking(std::string("00FC")) == std::optional<uint8_t>(0), "00FC marks 0");
    check(!traffic_class_of_dscp_marking(std::nullopt), "no dscpMarking is no marking");
    check(!traffic_class_of_dscp_marking(std::string("B8")), "one octet is no marking");
    check(!traffic_class_of_dscp_marking(std::string("B8FCFC")), "three octets are no marking");
    check(!traffic_class_of_dscp_marking(std::string("B8GC")), "digits that are not hexadecimal are no marking");
}

/* A packet of 100 octets of payload, as the proxy gets it from the ingester: it adds the IP and UDP headers. */
static Packet packetWithPayload(bool ipv6)
{
    std::vector<uint8_t> bytes(100, 0x5a);
    (void)ipv6;
    return Packet(bytes.data(), bytes.size(), false);
}

static void testEncapsulatedHeaderIpv4()
{
    struct in_addr src, dst;
    inet_pton(AF_INET, "10.1.1.1", &src);
    inet_pton(AF_INET, "232.0.0.1", &dst);

    Packet marked = packetWithPayload(false);
    marked.setEncapsulatedUdpHeader(&src, 5000, &dst, 5000, 64, false, T(0xB8));
    auto pl = marked.payload();
    check(pl.size() >= sizeof(iphdr) && (pl.data()[0] >> 4) == 4 && pl.data()[1] == 0xB8, "IPv4: the Type-of-Service of the header the proxy makes is the marking");
    check(Packet::checksum(pl.data(), sizeof(iphdr)) == 0, "IPv4: the header checksum is valid with the marking in it");

    Packet plain = packetWithPayload(false);
    plain.setEncapsulatedUdpHeader(&src, 5000, &dst, 5000);
    check(plain.payload().data()[1] == 0, "IPv4: without a marking the Type-of-Service is 0, as before");

    Packet big = packetWithPayload(false);
    big.setEncapsulatedUdpHeader(&src, 5000, &dst, 5000, 64, false, T(0xB8));
    Packet fragment = big.fragmentData(60);
    check(fragment.payload().data()[1] == 0xB8 && Packet::checksum(fragment.payload().data(), sizeof(iphdr)) == 0,
          "IPv4: a fragment of the packet carries the marking, with a valid header checksum");
}

static void testEncapsulatedHeaderIpv6()
{
    struct in6_addr src, dst;
    inet_pton(AF_INET6, "2001:db8::1", &src);
    inet_pton(AF_INET6, "ff3e::1", &dst);

    Packet marked = packetWithPayload(true);
    marked.setEncapsulatedUdpHeader(&src, 5000, &dst, 5000, 64, T(0xB8));
    const uint8_t *h = marked.payload().data();
    const unsigned int traffic_class = ((h[0] & 0x0f) << 4) | (h[1] >> 4);
    check((h[0] >> 4) == 6 && traffic_class == 0xB8, "IPv6: the Traffic Class of the header the proxy makes is the marking, in the version octet and the next");
    check((h[1] & 0x0f) == 0 && h[2] == 0 && h[3] == 0, "IPv6: the flow label is 0");

    Packet plain = packetWithPayload(true);
    plain.setEncapsulatedUdpHeader(&src, 5000, &dst, 5000);
    const uint8_t *p = plain.payload().data();
    check(p[0] == 0x60 && p[1] == 0 && p[2] == 0 && p[3] == 0, "IPv6: without a marking the version is 6 and the rest of the word is 0, as before");
}

static void testProxyPacketisation()
{
    SsmPort ssm(5000, "232.0.0.1", std::optional<std::string>("10.1.1.1"));
    PacketProxyPacketisation proxy(1400, ssm);
    Packet before = packetWithPayload(false);
    proxy.modifyPacket(before);
    check(before.payload().data()[1] == 0, "the proxy leaves the Type-of-Service at 0 when the session has no marking");

    proxy.trafficClass(M(std::optional<uint8_t>(0xB8)));
    Packet after = packetWithPayload(false);
    proxy.modifyPacket(after);
    check(after.payload().data()[1] == 0xB8, "the proxy makes its IPv4 header with the marking of the session");

    SsmPort ssm6(5000, "ff3e::1", std::optional<std::string>("2001:db8::1"));
    PacketProxyPacketisation proxy6(1400, ssm6);
    proxy6.trafficClass(M(std::optional<uint8_t>(0x28)));
    Packet after6 = packetWithPayload(true);
    proxy6.modifyPacket(after6);
    const uint8_t *h = after6.payload().data();
    check((h[0] >> 4) == 6 && (((h[0] & 0x0f) << 4) | (h[1] >> 4)) == 0x28, "the proxy makes its IPv6 header with the marking of the session");
}

/* What the receiving end of a UDP tunnel on the loopback sees of the packets that a scheduler sends to it. */
static std::optional<int> receivedTos(const std::optional<uint8_t> &marking, int family)
{
    int rx = socket(family, SOCK_DGRAM, 0);
    if (rx < 0) return std::nullopt;
    int on = 1;
    sockaddr_storage addr;
    std::memset(&addr, 0, sizeof(addr));
    socklen_t addr_len;
    if (family == AF_INET) {
        auto *a = reinterpret_cast<sockaddr_in*>(&addr);
        a->sin_family = AF_INET;
        a->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr_len = sizeof(sockaddr_in);
        setsockopt(rx, IPPROTO_IP, IP_RECVTOS, &on, sizeof(on));
    } else {
        auto *a = reinterpret_cast<sockaddr_in6*>(&addr);
        a->sin6_family = AF_INET6;
        a->sin6_addr = in6addr_loopback;
        addr_len = sizeof(sockaddr_in6);
        setsockopt(rx, IPPROTO_IPV6, IPV6_RECVTCLASS, &on, sizeof(on));
    }
    if (bind(rx, reinterpret_cast<sockaddr*>(&addr), addr_len) != 0) { close(rx); return std::nullopt; }
    getsockname(rx, reinterpret_cast<sockaddr*>(&addr), &addr_len);
    timeval timeout{3, 0};
    setsockopt(rx, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));

    std::optional<int> result;
    {
        PacketScheduler scheduler(100000, 10000000, 100000, reinterpret_cast<sockaddr*>(&addr));
        scheduler.trafficClass(M(marking));
        std::vector<uint8_t> bytes(100, 0x5a);
        Packet packet(bytes.data(), bytes.size(), false);
        scheduler.processPacket(packet);
        scheduler.start();

        uint8_t buffer[200];
        char control[128];
        iovec iov{buffer, sizeof(buffer)};
        msghdr msg;
        std::memset(&msg, 0, sizeof(msg));
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control;
        msg.msg_controllen = sizeof(control);
        if (recvmsg(rx, &msg, 0) > 0) {
            for (cmsghdr *c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
                if (family == AF_INET && c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_TOS) result = *reinterpret_cast<uint8_t*>(CMSG_DATA(c));
                if (family == AF_INET6 && c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_TCLASS) result = *reinterpret_cast<int*>(CMSG_DATA(c));
            }
        }
        scheduler.stop();
    }
    close(rx);
    return result;
}

static void testSchedulerMarksWhatItSends()
{
    const auto marked = receivedTos(std::optional<uint8_t>(0xB8), AF_INET);
    check(marked && *marked == 0xB8, "scheduler: the IPv4 packets sent to the tunnel carry the marking");
    const auto plain = receivedTos(std::nullopt, AF_INET);
    check(plain && *plain == 0, "scheduler: without a marking the packets sent to the tunnel are not marked");
    const auto marked6 = receivedTos(std::optional<uint8_t>(0x28), AF_INET6);
    if (marked6 || receivedTos(std::nullopt, AF_INET6)) {
        check(marked6 && *marked6 == 0x28, "scheduler: the IPv6 packets sent to the tunnel carry the marking");
    } else {
        std::printf("INFO: no IPv6 loopback here, the IPv6 tunnel is not tried.\n");
    }
}

int main(int argc, char *argv[])
{
    for (int i = 1; i < argc; i++) {
        if (std::strcmp(argv[i], "--old-behaviour") == 0) g_old_behaviour = true;
    }
    ogs_core_initialize();
    initialise_logging();
    ogs_log_install_domain(&__ogs_sbi_domain, "sbi", ogs_core()->log.level);

    testTrafficClassOfDscpMarking();
    testEncapsulatedHeaderIpv4();
    testEncapsulatedHeaderIpv6();
    testProxyPacketisation();
    testSchedulerMarksWhatItSends();

    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
