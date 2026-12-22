/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: the cache lifetime that the libcurl wrapper reports, unit test
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Covers Curl::getCacheControlMaxAge(): the max-age that the origin sent with the last response, and none when that response
 * had none. A PullObjectIngester uses one Curl object for every object it fetches, and takes the cache lifetime that is stored
 * with each object from it, so a max-age that an earlier response carried must not be reported for a later one that carries
 * none. A local HTTP server stands in for the origin.
 */

#include <microhttpd.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <chrono>
#include <cstdio>
#include <map>
#include <string>

#include "ogs-core.h"

#include "common.hh"
#include "Curl.hh"

using namespace com::fiveg_mag::ref_tools::mbstf;

static int g_pass = 0;
static int g_fail = 0;

static void check(bool ok, const std::string &what)
{
    if (ok) { g_pass++; std::printf("INFO: %s passed.\n", what.c_str()); }
    else    { g_fail++; std::printf("ERROR: %s failed.\n", what.c_str()); }
}

/* The path /cached is sent with a max-age of an hour, any other path without cache control. */
static MHD_Result handler(void *, struct MHD_Connection *connection, const char *url, const char *, const char *, const char *, size_t *, void **)
{
    static const char body[] = "ok";
    struct MHD_Response *response = MHD_create_response_from_buffer(sizeof(body) - 1, const_cast<char *>(body), MHD_RESPMEM_PERSISTENT);
    if (std::string(url) == "/cached") MHD_add_response_header(response, "Cache-Control", "max-age=3600, public");
    const MHD_Result result = MHD_queue_response(connection, 200, response);
    MHD_destroy_response(response);
    return result;
}

static struct MHD_Daemon *startOnFreePort(unsigned short first, unsigned short &port)
{
    for (unsigned short candidate = first; candidate < first + 100; candidate++) {
        struct sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(candidate);
        inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
        struct MHD_Daemon *daemon = MHD_start_daemon(MHD_USE_SELECT_INTERNALLY, candidate, nullptr, nullptr, handler, nullptr,
                                                     MHD_OPTION_SOCK_ADDR, reinterpret_cast<const struct sockaddr *>(&addr), MHD_OPTION_END);
        if (daemon) { port = candidate; return daemon; }
    }
    port = 0;
    return nullptr;
}

int main()
{
    ogs_core_initialize(); // the log that Curl writes to, under the domain that App::App() makes
    initialise_logging();
    const unsigned short base = 30000 + static_cast<unsigned short>(::getpid() % 2000);
    unsigned short port = 0;
    struct MHD_Daemon *daemon = startOnFreePort(base, port);
    check(daemon != nullptr, "an HTTP server starts on the loopback address");

    const std::string origin = "http://127.0.0.1:" + std::to_string(port);
    const auto timeout = std::chrono::seconds(5);
    Curl curl;

    check(curl.get(origin + "/cached", timeout) == 2 && curl.getCacheControlMaxAge() == 3600, "a response with max-age of an hour is reported with 3600 seconds");
    check(curl.get(origin + "/plain", timeout) == 2 && curl.getCacheControlMaxAge() == 0, "the next response on the same Curl object, with no cache control, is reported with no max-age");
    check(curl.get(origin + "/cached", timeout) == 2 && curl.getCacheControlMaxAge() == 3600, "and a response with max-age after it is reported with it again");
    Curl another;
    check(another.get(origin + "/plain", timeout) == 2 && another.getCacheControlMaxAge() == 0, "a response with no cache control on a new Curl object is reported with no max-age");

    if (daemon) MHD_stop_daemon(daemon);

    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
