/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: the libcurl wrapper's trust setting, unit test
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Covers Curl::setCaFile(): every HTTP request that the MBSTF makes goes through Curl, and the certificates that an HTTPS server is verified
 * against are the ones that the setting names (TS 26.517 V19.3.0 clause 8.2.1.1: "TLS [24] shall be supported on these interfaces"; the MBS AF at
 * MBS-11 is one such server). A TLS daemon (TlsDaemon.hh) with a certificate generated for this test alone stands in for the server. The same
 * Curl object is used for every request, since the MBSTF reuses its handles: a setting that is changed or cleared has to take effect on the next one.
 *
 * A request that fails says why in the log: the text of libcurl's result and the detail that it writes for it, which for a certificate that an
 * authority did not sign names the certificate failure, where the result code alone is the same for every certificate that is refused. */

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <functional>
#include <string>

#include "ogs-core.h"

#include "common.hh"
#include "Curl.hh"
#include "TlsDaemon.hh"

using namespace com::fiveg_mag::ref_tools::mbstf;

static const char *const TEST_CERTIFICATE_PEM =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBmzCCAUGgAwIBAgIUTjzASTTMsKtMb0seL8Dv3i2aoVIwCgYIKoZIzj0EAwIw\n"
    "FDESMBAGA1UEAwwJbG9jYWxob3N0MCAXDTI2MTIwMTExNTYzM1oYDzIxMjYxMTA3\n"
    "MTE1NjMzWjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjO\n"
    "PQMBBwNCAAT/faLxKfNOdtRVzZuZZVkKF+zQZdsZwE8Lt40Z34tRLYKwiEzmMpff\n"
    "zdpxKTJrvAbSa2D+GcF2/Tyc1lGzNFrho28wbTAdBgNVHQ4EFgQU3xhGhFUR1kQu\n"
    "dRMdBUiVn8H4CQUwHwYDVR0jBBgwFoAU3xhGhFUR1kQudRMdBUiVn8H4CQUwDwYD\n"
    "VR0TAQH/BAUwAwEB/zAaBgNVHREEEzARgglsb2NhbGhvc3SHBH8AAAEwCgYIKoZI\n"
    "zj0EAwIDSAAwRQIhAOXVZWsS8qxh4hNnZMdku9NRn/JEWBJVwKGFF1Di/e+YAiAf\n"
    "zIvrAmHRlNEDEZPEBrbOfQLbBS7b9QyXrpL8hRK30g==\n"
    "-----END CERTIFICATE-----\n";

static const char *const TEST_KEY_PEM =
    "-----BEGIN PRIVATE KEY-----\n"
    "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgoxGcNlknf0ltsxwe\n"
    "D7iauyu5HiwxE9Azm8VILBjDJ1ehRANCAAT/faLxKfNOdtRVzZuZZVkKF+zQZdsZ\n"
    "wE8Lt40Z34tRLYKwiEzmMpffzdpxKTJrvAbSa2D+GcF2/Tyc1lGzNFrh\n"
    "-----END PRIVATE KEY-----\n";

static const char *const UNTRUSTED_CERTIFICATE_PEM =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBfzCCASWgAwIBAgIUaAW7j1KSlx+K4I2ZauIe+WpAP8EwCgYIKoZIzj0EAwIw\n"
    "FDESMBAGA1UEAwwJdW50cnVzdGVkMCAXDTI2MTIwMTEyMDIyMloYDzIxMjYxMTA3\n"
    "MTIwMjIyWjAUMRIwEAYDVQQDDAl1bnRydXN0ZWQwWTATBgcqhkjOPQIBBggqhkjO\n"
    "PQMBBwNCAASuHnmdJrwFhCeKxLrkD9pzu14i2lRSiNv4YQwsegOVuUmJwgk9jKfx\n"
    "Q5I+2aVQgt1zDKAa+CtInAPVpzsoOzt6o1MwUTAdBgNVHQ4EFgQU4U7yAaJ3uJWD\n"
    "A8qHSvUQgJDwY8UwHwYDVR0jBBgwFoAU4U7yAaJ3uJWDA8qHSvUQgJDwY8UwDwYD\n"
    "VR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNIADBFAiBRmnZArgvegfasDiua9YSH\n"
    "q5nGEgtQVTxDOnJx7v4AaQIhAOIh+JPOrWz1THWvRG8xX8UQ/rD2AwU0TYRoZj/6\n"
    "Tgqo\n"
    "-----END CERTIFICATE-----\n";


static int g_pass = 0;
static int g_fail = 0;

static void check(bool ok, const std::string &what)
{
    if (ok) { g_pass++; std::printf("INFO: %s passed.\n", what.c_str()); }
    else    { g_fail++; std::printf("ERROR: %s failed.\n", what.c_str()); }
}

static MHD_Result handler(void *, struct MHD_Connection *connection, const char *, const char *, const char *, const char *, size_t *, void **)
{
    static const char body[] = "tls ok";
    struct MHD_Response *response = MHD_create_response_from_buffer(sizeof(body) - 1, const_cast<char *>(body), MHD_RESPMEM_PERSISTENT);
    const MHD_Result result = MHD_queue_response(connection, 200, response);
    MHD_destroy_response(response);
    return result;
}

static std::string writeFile(const std::string &dir, const std::string &name, const std::string &text)
{
    const std::string path = dir + "/" + name;
    std::ofstream out(path, std::ios::binary);
    out << text;
    return path;
}

static struct MHD_Daemon *startOnFreePort(unsigned short first, const TlsPem *tls, unsigned short &port)
{
    for (unsigned short candidate = first; candidate < first + 100; candidate++) {
        struct sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(candidate);
        inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
        struct MHD_Daemon *daemon = startMhdDaemon(MHD_USE_SELECT_INTERNALLY, handler, nullptr, reinterpret_cast<const struct sockaddr *>(&addr),
                                                   nullptr, nullptr, tls);
        if (daemon) { port = candidate; return daemon; }
    }
    port = 0;
    return nullptr;
}

/* Everything that \p fn writes to standard output and standard error, which is where the log of a test process goes. */
static std::string capturedLog(const std::function<void()> &fn)
{
    std::fflush(stdout);
    std::fflush(stderr);
    char name[] = "/tmp/mbstf-curllog-XXXXXX";
    const int fd = mkstemp(name);
    const int saved_out = dup(1), saved_err = dup(2);
    dup2(fd, 1);
    dup2(fd, 2);
    fn();
    std::fflush(stdout);
    std::fflush(stderr);
    dup2(saved_out, 1);
    dup2(saved_err, 2);
    close(saved_out);
    close(saved_err);
    close(fd);
    std::ifstream in(name, std::ios::binary);
    const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    ::unlink(name);
    return text;
}

static bool answered(Curl &curl, const std::string &url)
{
    const long n = curl.get(url, std::chrono::seconds(5));
    return n == 6 && curl.getResponseCode() == 200 && std::string(curl.getData().begin(), curl.getData().end()) == "tls ok";
}

int main()
{
    ogs_core_initialize(); // the log that Curl writes to, under the domain that App::App() makes
    initialise_logging();
    char dir_template[] = "/tmp/mbstf-curltls-XXXXXX";
    const std::string dir(mkdtemp(dir_template));
    const std::string cert = writeFile(dir, "cert.pem", TEST_CERTIFICATE_PEM);
    const std::string key = writeFile(dir, "key.pem", TEST_KEY_PEM);
    const std::string untrusted = writeFile(dir, "untrusted.pem", UNTRUSTED_CERTIFICATE_PEM);
    const unsigned short base = 28000 + static_cast<unsigned short>(::getpid() % 2000);

    TlsPem pem;
    std::string error;
    loadTlsPem(TlsFiles{cert, key, std::nullopt}, pem, error);
    unsigned short tls_port = 0, plain_port = 0;
    struct MHD_Daemon *tls_daemon = startOnFreePort(base, &pem, tls_port);
    struct MHD_Daemon *plain_daemon = startOnFreePort(base + 200, nullptr, plain_port);
    check(tls_daemon != nullptr && plain_daemon != nullptr, "an HTTPS and an HTTP server start on the loopback address");

    const std::string https = "https://localhost:" + std::to_string(tls_port) + "/x";
    const std::string http = "http://127.0.0.1:" + std::to_string(plain_port) + "/x";
    Curl curl;

    Curl::setCaFile("");
    check(Curl::caFile().empty(), "no trust file is set at first");
    check(!answered(curl, https), "with no trust file, a server whose certificate libcurl does not trust is refused");
    Curl::setCaFile(cert);
    check(Curl::caFile() == cert, "the trust file that was set is the one reported");
    check(answered(curl, https), "with the server's certificate in the trust file, the same Curl object is answered over HTTPS");
    Curl::setCaFile(untrusted);
    check(!answered(curl, https), "with another certificate in the trust file, the next request is refused at the handshake");
    Curl::setCaFile(cert);
    check(answered(curl, https), "and with the right one again it is answered");
    check(answered(curl, http), "a cleartext HTTP request is answered as before, whatever the setting");
    Curl::setCaFile("");
    check(!answered(curl, https), "clearing the setting puts libcurl's default back on the reused handle, which refuses the server again");

    /* What the log says of a refused certificate. */
    Curl::setCaFile(untrusted);
    const std::string refused = capturedLog([&]() { curl.get(https, std::chrono::seconds(5)); });
    check(refused.find("curl_easy_perform() [GET " + https + "] failed:") != std::string::npos,
          "a request that fails is logged with its URL and libcurl's text");
    check(refused.find("SSL certificate") != std::string::npos,
          "and the log names the certificate failure that libcurl found, with another certificate in the trust file");
    check(refused.find("An error occurred") == std::string::npos, "the log line is the libcurl one");
    Curl::setCaFile(cert);
    bool answered_with_log_captured = false;
    const std::string accepted = capturedLog([&]() { answered_with_log_captured = answered(curl, https); });
    check(answered_with_log_captured, "the right certificate is answered, with the log captured");
    check(accepted.find("failed") == std::string::npos && accepted.find("ERROR") == std::string::npos, "and a request that succeeds writes no error to the log");
    Curl::setCaFile("");
    const std::string untrusted_default = capturedLog([&]() { curl.get(https, std::chrono::seconds(5)); });
    check(untrusted_default.find("SSL certificate") != std::string::npos, "the default trust, which does not hold the certificate, gives the same certificate failure in the log");

    if (tls_daemon) MHD_stop_daemon(tls_daemon);
    if (plain_daemon) MHD_stop_daemon(plain_daemon);
    for (const auto &name : {"cert.pem", "key.pem", "untrusted.pem"}) ::unlink((dir + "/" + name).c_str());
    ::rmdir(dir.c_str());

    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
