/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: the address of the push daemon of an ingest session, unit test
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Covers PushObjectIngester::ownDaemonAddress(), which gives the address that PushObjectIngester::start() hands to libmicrohttpd for the
 * daemon of an ingest session, and the daemon that startMhdDaemon() makes of it, as the object push server does (TS 26.517 V19.3.0
 * clause 8.2.1.3 makes the MBSTF endpoint for Nmb8 subject to clause 8.2.1.1). The address of mbstf.httpPushIngest is the one that the
 * daemon binds: it is reached there and not at another address of the host, whether that address is an IPv4 address, an IPv6 address or a
 * wildcard address; with a fixed port in the configuration (which belongs to the shared daemon) the session still takes a port of its own;
 * with no address configured the daemon is on the IPv4 wildcard address as it was; and an address that the host does not have gives no
 * daemon, not one on the wildcard address in its place. Real daemons are started on the loopback range and connected to with TCP.
 * Without IPv6 on the loopback interface the IPv6 cases are skipped.
 *
 * It also covers PushObjectIngester::ownDaemonUrlHost(), the host that the ingest URL of such a session carries: a daemon bound to one address is
 * named by that address (a reverse lookup of it can name another one: every address of 127.0.0.0/8 is "localhost" on some hosts), a wildcard bind
 * by the name that the lookup gives for the substituted address, as before, and the advertised name under TLS. */

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <format>
#include <optional>
#include <string>

#include "PushObjectIngester.hh"

using namespace com::fiveg_mag::ref_tools::mbstf;

static int g_pass = 0;
static int g_fail = 0;

static void check(bool ok, const std::string &what)
{
    if (ok) { g_pass++; std::printf("INFO: %s passed.\n", what.c_str()); }
    else    { g_fail++; std::printf("ERROR: %s failed.\n", what.c_str()); }
}

static MHD_Result handler(void *, struct MHD_Connection *connection, const char *, const char *, const char *, const char *, size_t *, void **)
{
    static const char body[] = "ok";
    struct MHD_Response *response = MHD_create_response_from_buffer(sizeof(body) - 1, const_cast<char *>(body), MHD_RESPMEM_PERSISTENT);
    const MHD_Result result = MHD_queue_response(connection, 200, response);
    MHD_destroy_response(response);
    return result;
}

static struct sockaddr_storage make_address(const char *text, unsigned short port)
{
    struct sockaddr_storage ss = {};
    if (std::strchr(text, ':')) {
        auto *a = reinterpret_cast<struct sockaddr_in6 *>(&ss);
        a->sin6_family = AF_INET6;
        a->sin6_port = htons(port);
        inet_pton(AF_INET6, text, &a->sin6_addr);
    } else {
        auto *a = reinterpret_cast<struct sockaddr_in *>(&ss);
        a->sin_family = AF_INET;
        a->sin_port = htons(port);
        inet_pton(AF_INET, text, &a->sin_addr);
    }
    return ss;
}

static std::string numeric_host(const struct sockaddr_storage &ss)
{
    char host[NI_MAXHOST] = "?";
    getnameinfo(reinterpret_cast<const struct sockaddr *>(&ss), sizeof(ss), host, sizeof(host), nullptr, 0, NI_NUMERICHOST);
    return host;
}

static unsigned short port_of(const struct sockaddr_storage &ss)
{
    if (ss.ss_family == AF_INET6) return ntohs(reinterpret_cast<const struct sockaddr_in6 *>(&ss)->sin6_port);
    return ntohs(reinterpret_cast<const struct sockaddr_in *>(&ss)->sin_port);
}

/* What the daemon is bound to, as the kernel reports it. */
static bool bound_to(struct MHD_Daemon *daemon, struct sockaddr_storage &out)
{
    const union MHD_DaemonInfo *info = MHD_get_daemon_info(daemon, MHD_DAEMON_INFO_LISTEN_FD);
    if (!info || info->listen_fd < 0) return false;
    socklen_t len = sizeof(out);
    return getsockname(info->listen_fd, reinterpret_cast<struct sockaddr *>(&out), &len) == 0;
}

/* Whether a TCP connection to host:port is accepted. */
static bool connects(const char *host, unsigned short port)
{
    const struct sockaddr_storage ss = make_address(host, port);
    const int fd = socket(ss.ss_family, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return false;
    const bool ok = connect(fd, reinterpret_cast<const struct sockaddr *>(&ss), sizeof(ss)) == 0;
    close(fd);
    return ok;
}

static struct MHD_Daemon *start_daemon(const struct sockaddr_storage &address)
{
    return startMhdDaemon(MHD_USE_SELECT_INTERNALLY, handler, nullptr, reinterpret_cast<const struct sockaddr *>(&address), nullptr, nullptr, nullptr);
}

int main()
{
    /* No address configured: the IPv4 wildcard address and a port of the daemon's own, as before. */
    {
        const auto address = PushObjectIngester::ownDaemonAddress(std::nullopt);
        check(address.ss_family == AF_INET && numeric_host(address) == "0.0.0.0" && port_of(address) == 0,
              "with no address configured the daemon is for the IPv4 wildcard address and a port of its own");
        struct MHD_Daemon *daemon = start_daemon(address);
        struct sockaddr_storage bound = {};
        check(daemon && bound_to(daemon, bound) && numeric_host(bound) == "0.0.0.0" && port_of(bound) != 0, "and it is bound there, on a port the system chose");
        if (daemon) {
            check(connects("127.0.0.2", port_of(bound)) && connects("127.0.0.3", port_of(bound)), "and answers on every address of the host");
            MHD_stop_daemon(daemon);
        }
    }

    /* An IPv4 address configured, with the port 0 of the shipped demo configuration. */
    {
        const auto configured = make_address("127.0.0.2", 0);
        const auto address = PushObjectIngester::ownDaemonAddress(configured);
        check(address.ss_family == AF_INET && numeric_host(address) == "127.0.0.2" && port_of(address) == 0, "the configured IPv4 address is the daemon's address");
        struct MHD_Daemon *daemon = start_daemon(address);
        struct sockaddr_storage bound = {};
        check(daemon && bound_to(daemon, bound) && numeric_host(bound) == "127.0.0.2" && port_of(bound) != 0,
              "the daemon is bound to the configured address, on a port the system chose");
        if (daemon) {
            check(connects("127.0.0.2", port_of(bound)), "it answers at the configured address");
            check(!connects("127.0.0.3", port_of(bound)), "and not at another address of the host");
            MHD_stop_daemon(daemon);
        }
    }

    /* Two sessions on the same configured address take a port each. */
    {
        const auto address = PushObjectIngester::ownDaemonAddress(make_address("127.0.0.2", 0));
        struct MHD_Daemon *first = start_daemon(address);
        struct MHD_Daemon *second = start_daemon(address);
        struct sockaddr_storage a = {}, b = {};
        check(first && second && bound_to(first, a) && bound_to(second, b) && port_of(a) != port_of(b) && numeric_host(a) == numeric_host(b),
              "two ingest sessions on the configured address have a port each");
        if (first) MHD_stop_daemon(first);
        if (second) MHD_stop_daemon(second);
    }

    /* A fixed port is the shared daemon's: a session that has a daemon of its own takes another. */
    {
        const unsigned short fixed = 41000 + static_cast<unsigned short>(::getpid() % 2000);
        const auto address = PushObjectIngester::ownDaemonAddress(make_address("127.0.0.2", fixed));
        check(numeric_host(address) == "127.0.0.2" && port_of(address) == 0, "a fixed port in the configuration is not the port of a session's own daemon");
    }

    /* An explicit wildcard address stays a wildcard address. */
    {
        const auto address = PushObjectIngester::ownDaemonAddress(make_address("0.0.0.0", 0));
        struct MHD_Daemon *daemon = start_daemon(address);
        struct sockaddr_storage bound = {};
        check(daemon && bound_to(daemon, bound) && numeric_host(bound) == "0.0.0.0", "a configured IPv4 wildcard address is bound as asked");
        if (daemon) {
            check(connects("127.0.0.2", port_of(bound)) && connects("127.0.0.3", port_of(bound)), "and answers on every address of the host");
            MHD_stop_daemon(daemon);
        }
    }

    /* IPv6. */
    {
        const int probe = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
        struct sockaddr_storage loop6 = make_address("::1", 0);
        const bool have_v6 = probe >= 0 && bind(probe, reinterpret_cast<const struct sockaddr *>(&loop6), sizeof(struct sockaddr_in6)) == 0;
        if (probe >= 0) close(probe);
        if (!have_v6) {
            std::printf("SKIP: no IPv6 on the loopback interface, the IPv6 cases are not run\n");
        } else {
            const auto address = PushObjectIngester::ownDaemonAddress(make_address("::1", 0));
            check(address.ss_family == AF_INET6 && numeric_host(address) == "::1" && port_of(address) == 0, "a configured IPv6 address is the daemon's address");
            struct MHD_Daemon *daemon = start_daemon(address);
            struct sockaddr_storage bound = {};
            check(daemon && bound_to(daemon, bound) && bound.ss_family == AF_INET6 && numeric_host(bound) == "::1" && port_of(bound) != 0,
                  "the daemon is bound to the configured IPv6 address");
            if (daemon) {
                check(connects("::1", port_of(bound)), "it answers at that address");
                check(!connects("127.0.0.1", port_of(bound)), "and not over IPv4");
                MHD_stop_daemon(daemon);
            }
            const auto wildcard = PushObjectIngester::ownDaemonAddress(make_address("::", 0));
            struct MHD_Daemon *wild = start_daemon(wildcard);
            struct sockaddr_storage wild_bound = {};
            check(wild && bound_to(wild, wild_bound) && wild_bound.ss_family == AF_INET6 && numeric_host(wild_bound) == "::",
                  "a configured IPv6 wildcard address is bound as asked");
            if (wild) {
                check(connects("::1", port_of(wild_bound)), "and answers at the IPv6 loopback address");
                MHD_stop_daemon(wild);
            }
        }
    }

    /* An address the host does not have (192.0.2.0/24 is reserved for documentation) gives no daemon. */
    {
        const auto address = PushObjectIngester::ownDaemonAddress(make_address("192.0.2.1", 0));
        check(numeric_host(address) == "192.0.2.1", "an address that the host does not have is still the daemon's address, not another one");
        struct MHD_Daemon *daemon = start_daemon(address);
        check(daemon == nullptr, "and gives no daemon, not one on the wildcard address in its place");
        if (daemon) MHD_stop_daemon(daemon);
    }

    /* The host of the ingest URL. */
    {
        using O = std::optional<std::string>;
        const auto host = [](bool tls, const O &advertise, bool wildcard, const char *domain, const char *ip) {
            return PushObjectIngester::ownDaemonUrlHost(tls, advertise, wildcard, domain, ip);
        };
        check(host(false, std::nullopt, false, "localhost", "127.0.0.61") == "127.0.0.61",
              "cleartext, bound to one address: the URL names that address, not the name a reverse lookup of it gives");
        check(host(true, std::nullopt, false, "localhost", "127.0.0.61") == "127.0.0.61", "the same with TLS and no advertised name");
        check(host(false, std::nullopt, false, "", "::1") == "[::1]", "an IPv6 address is bracketed");
        check(host(false, std::nullopt, true, "mbstf.example.org", "192.0.2.7") == "mbstf.example.org",
              "bound to a wildcard address, the name for the substituted address is used, as before");
        check(host(false, std::nullopt, true, "", "192.0.2.7") == "192.0.2.7", "and the substituted address itself when the lookup gives no name");
        check(host(true, O("mbstf.example.org"), false, "localhost", "127.0.0.61") == "mbstf.example.org", "under TLS the advertised name is used, bound to one address");
        check(host(true, O("mbstf.example.org"), true, "other.example", "192.0.2.7") == "mbstf.example.org", "and bound to a wildcard address");
        check(host(true, O("::1"), false, "", "::1") == "[::1]", "an advertised IPv6 address is bracketed");
        check(host(true, O(""), false, "localhost", "127.0.0.61") == "127.0.0.61", "an empty advertised name is none");
        check(host(false, O("mbstf.example.org"), true, "other.example", "192.0.2.7") == "other.example", "without TLS the advertised name is not used, as before");
        check(host(false, std::nullopt, false, "", "").empty(), "with nothing known there is no host");
    }

    std::printf("Test: PushDaemonAddress Pass: %d Fail: %d\n", g_pass, g_fail);
    return g_fail == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
