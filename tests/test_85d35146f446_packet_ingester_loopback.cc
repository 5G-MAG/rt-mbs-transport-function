/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: PacketIngester on the loopback interface, unit test
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Case 85d35146f446 (ProjectTrackers #480, the user plane between the MBSTF and the AF). The PacketIngester is the receiver of the unicast tunnel and of the
 * multicast transport of the Packet Distribution Method; no test ran it. This one puts it on the loopback interface of the host: a UDP datagram that a socket of the test sends to
 * the unicast ingester arrives at the sink that is attached to it, a datagram from any other source does not, and a source-specific multicast ingester
 * receives from the source it joined (that part needs a loopback interface that can carry multicast, and is skipped, in the log, when the host has none).
 *
 * TS 23.247 V19.3.0 clause 6.7: “If the transport network does not support multicast transport, the user plane uses a unicast tunnel for the MBS Session.”
 *
 * TS 23.247 V19.3.0 clause 6.7: “The user plane between MBSTF and AF may use a unicast tunnel, multicast transport or other means (e.g. HTTP download from external CDN).”
 *
 * The ingester has no input but the network: a received datagram is handed to the sink as a Packet whose payload is the datagram, the one that the
 * Distribution Session builds its packetisation on.
 */

#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

#include "ogs-core.h"
#include "ogs-sbi.h" // include before "common.hh" to ensure correct logging domain

#include "common.hh"
#include "Packet.hh"
#include "PacketIngester.hh"
#include "PacketProcessing.hh"
#include "SsmPort.hh"

using namespace com::fiveg_mag::ref_tools::mbstf;
using namespace std::literals;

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

/* A sink that keeps the payloads it is given. */
class CollectingSink : public PacketSink {
public:
    CollectingSink() : PacketSink() {};
    virtual ~CollectingSink() { detach(); };

    virtual bool processPacket(Packet &packet) override
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        const auto payload = packet.payload();
        m_payloads.emplace_back(payload.begin(), payload.end());
        m_arrived.notify_all();
        return true;
    }

    /* Waits for the number of payloads, or the time. */
    bool waitFor(size_t count, std::chrono::milliseconds time)
    {
        std::unique_lock<std::mutex> lock(m_mutex);
        return m_arrived.wait_for(lock, time, [&]() { return m_payloads.size() >= count; });
    }
    /* Waits until a payload equal to the text has been given, or the time is up. A datagram that the kernel kept for the socket while the ingester was stopped
       is handed on first when it is started again, so a count of payloads does not say that the datagram that was sent last is the one that arrived. */
    bool waitForPayload(const std::string &text, std::chrono::milliseconds time)
    {
        std::unique_lock<std::mutex> lock(m_mutex);
        return m_arrived.wait_for(lock, time, [&]() {
            for (const auto &payload : m_payloads) {
                if (std::string(payload.begin(), payload.end()) == text) return true;
            }
            return false;
        });
    }
    size_t count()
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return m_payloads.size();
    }
    std::string payload(size_t index)
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        return std::string(m_payloads.at(index).begin(), m_payloads.at(index).end());
    }

private:
    std::mutex m_mutex;
    std::condition_variable m_arrived;
    std::vector<std::vector<uint8_t>> m_payloads;
};

static std::shared_ptr<struct sockaddr> ipv4(const std::string &address, uint16_t port)
{
    auto sin = std::make_shared<struct sockaddr_in>();
    std::memset(sin.get(), 0, sizeof(*sin));
    sin->sin_family = AF_INET;
    sin->sin_port = htons(port);
    inet_pton(AF_INET, address.c_str(), &sin->sin_addr);
    return std::reinterpret_pointer_cast<struct sockaddr>(sin);
}

/* A UDP socket bound to the loopback address, on a port of the system's choosing. */
class Sender {
public:
    Sender(const std::string &address = "127.0.0.1")
    {
        m_fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        auto local = ipv4(address, 0);
        bind(m_fd, local.get(), sizeof(struct sockaddr_in));
        struct sockaddr_in bound{};
        socklen_t len = sizeof(bound);
        getsockname(m_fd, reinterpret_cast<struct sockaddr *>(&bound), &len);
        m_port = ntohs(bound.sin_port);
    }
    ~Sender() { close(m_fd); }
    uint16_t port() const { return m_port; }
    void setMulticastInterfaceToLoopback()
    {
        struct in_addr lo{};
        inet_pton(AF_INET, "127.0.0.1", &lo);
        setsockopt(m_fd, IPPROTO_IP, IP_MULTICAST_IF, &lo, sizeof(lo));
        const int on = 1;
        setsockopt(m_fd, IPPROTO_IP, IP_MULTICAST_LOOP, &on, sizeof(on));
    }
    void sendTo(const struct sockaddr &to, const std::string &data)
    {
        const ssize_t sent = sendto(m_fd, data.data(), data.size(), 0, &to, sizeof(struct sockaddr_in));
        (void)sent;
    }

private:
    int m_fd;
    uint16_t m_port;
};

/* A UDP port that nothing on the host holds at the moment, found by binding to port 0 of every address and closing the socket (another test of the suite, or another
   checkout of it, can be running on the same host, so a port that is written into the test is not free for certain). */
static uint16_t freeUdpPort()
{
    const int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    const auto any = ipv4("0.0.0.0", 0);
    uint16_t port = 0;
    if (fd >= 0 && bind(fd, any.get(), sizeof(struct sockaddr_in)) == 0) {
        struct sockaddr_in bound{};
        socklen_t len = sizeof(bound);
        if (getsockname(fd, reinterpret_cast<struct sockaddr *>(&bound), &len) == 0) port = ntohs(bound.sin_port);
    }
    if (fd >= 0) close(fd);
    return port;
}

static uint16_t portOf(const struct sockaddr &address)
{
    return ntohs(reinterpret_cast<const struct sockaddr_in &>(address).sin_port);
}

static void a_unicast_ingester_hands_on_what_its_source_sends()
{
    Sender source;
    Sender stranger;
    PacketIngester ingester(std::shared_ptr<struct sockaddr>(), ipv4("127.0.0.1", source.port()), false);
    check(static_cast<bool>(ingester), "a unicast ingester for a source on the loopback address opens its socket");
    CollectingSink sink;
    check(ingester.attachSink(&sink), "a sink is attached to it");
    const struct sockaddr &local = ingester.localSockAddr();
    check(local.sa_family == AF_INET && portOf(local) != 0, "it gives the local address and port that the source is to send to");

    source.sendTo(local, "first datagram");
    check(sink.waitFor(1, 5s), "a datagram from the source arrives at the sink");
    check(sink.count() >= 1 && sink.payload(0) == "first datagram", "with the datagram as its payload");

    stranger.sendTo(local, "from another source");
    source.sendTo(local, "second datagram");
    check(sink.waitForPayload("second datagram", 5s), "the next datagram of the source arrives too");
    std::this_thread::sleep_for(300ms);
    check(sink.count() == 2 && sink.payload(1) == "second datagram", "and the datagram of a source that was not named does not (two payloads, in order)");
}

static void a_stopped_unicast_ingester_hands_on_nothing_until_it_is_started_again()
{
    Sender source;
    PacketIngester ingester(std::shared_ptr<struct sockaddr>(), ipv4("127.0.0.1", source.port()), false);
    CollectingSink sink;
    ingester.attachSink(&sink);
    const struct sockaddr &local = ingester.localSockAddr();
    check(ingester.isStarted(), "an ingester is started when it is made");

    ingester.stop();
    check(!ingester.isStarted(), "and stops when it is told to");
    source.sendTo(local, "while stopped");
    std::this_thread::sleep_for(300ms);
    check(sink.count() == 0, "nothing reaches the sink while it is stopped");

    ingester.start();
    source.sendTo(local, "after the start");
    check(sink.waitForPayload("after the start", 5s), "it hands on again when it is started");
    check(sink.count() >= 1 && sink.payload(sink.count() - 1) == "after the start", "the datagram that arrived last being the one sent after the start");
}

static bool loopbackCarriesMulticast()
{
    struct ifaddrs *list = nullptr;
    if (getifaddrs(&list) != 0) return false;
    bool multicast = false;
    for (struct ifaddrs *i = list; i; i = i->ifa_next) {
        if (i->ifa_name && std::string(i->ifa_name) == "lo" && (i->ifa_flags & IFF_MULTICAST)) multicast = true;
    }
    freeifaddrs(list);
    return multicast;
}

static void a_source_specific_multicast_ingester_hands_on_what_its_source_sends()
{
    if (!loopbackCarriesMulticast()) {
        std::printf("INFO: skipped: the loopback interface of this host does not carry multicast (it has no MULTICAST flag), so the source-specific "
                    "multicast ingester is not run.\n");
        return;
    }
    const std::string group = "232.9.9.9";
    Sender source;
    source.setMulticastInterfaceToLoopback();
    const uint16_t port = freeUdpPort();
    std::unique_ptr<PacketIngester> ingester;
    try {
        ingester.reset(new PacketIngester(SsmPort(port, group, std::string("127.0.0.1"))));
    } catch (const std::exception &ex) {
        check(false, std::string("a source-specific multicast ingester is made on the loopback interface: ") + ex.what());
        return;
    } catch (const std::error_condition &ex) {
        check(false, std::string("a source-specific multicast ingester is made on the loopback interface: ") + ex.message());
        return;
    }
    CollectingSink sink;
    ingester->attachSink(&sink);
    const auto destination = ipv4(group, port);
    source.sendTo(*destination, "multicast datagram");
    check(sink.waitFor(1, 5s), "a datagram that the joined source sends to the group arrives at the sink");
    check(sink.count() >= 1 && sink.payload(0) == "multicast datagram", "with the datagram as its payload");
}

int main()
{
    a_unicast_ingester_hands_on_what_its_source_sends();
    a_stopped_unicast_ingester_hands_on_nothing_until_it_is_started_again();
    a_source_specific_multicast_ingester_hands_on_what_its_source_sends();
    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
