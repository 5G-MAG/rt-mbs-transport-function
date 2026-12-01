/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: libmicrohttpd daemons with TLS, unit test
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Covers loadTlsPem() and startMhdDaemon(), through which the MBS AS and the object push server serve HTTPS when they are given a
 * certificate (TS 26.517 V19.3.0 clause 8.2.1.1: "TLS [24] shall be supported on these interfaces"). Real HTTP and HTTPS requests are made with
 * libcurl: a client that trusts the certificate is answered, one that trusts another certificate is refused at the handshake, cleartext HTTP to
 * the TLS port is not answered, a key that is not the certificate's gives no daemon, and the request-completed callback that the push
 * server relies on is called with and without TLS. The certificate, the keys and a second, unrelated certificate exist for this test alone. */

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <curl/curl.h>

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>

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

static const char *const UNRELATED_KEY_PEM =
    "-----BEGIN EC PRIVATE KEY-----\n"
    "MHcCAQEEIEkjUjqTVK9BzjZp1vSFBd6MzpnCMtKEQvdnBMERCE5ToAoGCCqGSM49\n"
    "AwEHoUQDQgAErh55nSa8BYQnisS65A/ac7teItpUUojb+GEMLHoDlblJicIJPYyn\n"
    "8UOSPtmlUILdcwygGvgrSJwD1ac7KDs7eg==\n"
    "-----END EC PRIVATE KEY-----\n";

static int g_pass = 0;
static int g_fail = 0;

static void check(bool ok, const std::string &what)
{
    if (ok) { g_pass++; std::printf("INFO: %s passed.\n", what.c_str()); }
    else    { g_fail++; std::printf("ERROR: %s failed.\n", what.c_str()); }
}

static std::atomic<int> g_completed{0};

static MHD_Result handler(void *cls, struct MHD_Connection *connection, const char *url, const char *method, const char *version,
                          const char *upload_data, size_t *upload_data_size, void **con_cls)
{
    static const char body[] = "tls ok";
    struct MHD_Response *response = MHD_create_response_from_buffer(sizeof(body) - 1, const_cast<char *>(body), MHD_RESPMEM_PERSISTENT);
    const MHD_Result result = MHD_queue_response(connection, 200, response);
    MHD_destroy_response(response);
    return result;
}

static void completed(void *cls, struct MHD_Connection *connection, void **con_cls, enum MHD_RequestTerminationCode code)
{
    g_completed++;
}

static std::string writeFile(const std::string &dir, const std::string &name, const std::string &text)
{
    const std::string path = dir + "/" + name;
    std::ofstream out(path, std::ios::binary);
    out << text;
    return path;
}

static size_t onBody(char *data, size_t size, size_t n, void *out) { static_cast<std::string *>(out)->append(data, size * n); return size * n; }

struct Answer { bool failed; long status; std::string body; };

static Answer get(const std::string &url, const std::string &ca_file = std::string())
{
    Answer a{false, 0, std::string()};
    CURL *curl = curl_easy_init();
    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    if (!ca_file.empty()) {
        curl_easy_setopt(curl, CURLOPT_CAINFO, ca_file.c_str());
        curl_easy_setopt(curl, CURLOPT_CAPATH, "/nonexistent");
    }
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, onBody);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &a.body);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 10L);
    a.failed = curl_easy_perform(curl) != CURLE_OK;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &a.status);
    curl_easy_cleanup(curl);
    return a;
}

static struct sockaddr_in loopback(unsigned short port)
{
    struct sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    return a;
}

/* A daemon on a free port from the range, or null with the port left at zero. */
static struct MHD_Daemon *startOnFreePort(unsigned short first, const TlsPem *tls, unsigned short &port)
{
    for (unsigned short candidate = first; candidate < first + 100; candidate++) {
        struct sockaddr_in addr = loopback(candidate);
        struct MHD_Daemon *daemon = startMhdDaemon(MHD_USE_SELECT_INTERNALLY, handler, nullptr, reinterpret_cast<const struct sockaddr *>(&addr),
                                                   completed, nullptr, tls);
        if (daemon) { port = candidate; return daemon; }
    }
    port = 0;
    return nullptr;
}

int main()
{
    curl_global_init(CURL_GLOBAL_DEFAULT);
    char dir_template[] = "/tmp/mbstf-tlsd-XXXXXX";
    const std::string dir(mkdtemp(dir_template));
    const std::string cert = writeFile(dir, "cert.pem", TEST_CERTIFICATE_PEM);
    const std::string key = writeFile(dir, "key.pem", TEST_KEY_PEM);
    const std::string other_key = writeFile(dir, "other-key.pem", UNRELATED_KEY_PEM);
    const std::string empty = writeFile(dir, "empty.pem", "");
    const std::string untrusted_cert = writeFile(dir, "untrusted.pem", UNTRUSTED_CERTIFICATE_PEM);
    const unsigned short base = 27000 + static_cast<unsigned short>(::getpid() % 2000);

    /* Reading the files. */
    {
        TlsPem pem;
        std::string error;
        check(loadTlsPem(TlsFiles{cert, key, std::string("secret")}, pem, error) && pem.certificate == TEST_CERTIFICATE_PEM &&
                  pem.privateKey == TEST_KEY_PEM && pem.privateKeyPassword == std::optional<std::string>("secret"),
              "both files are read, and the password is carried along");
        error.clear();
        check(!loadTlsPem(TlsFiles{dir + "/absent.pem", key, std::nullopt}, pem, error) && error.find("absent.pem") != std::string::npos,
              "a missing certificate file is refused and named");
        error.clear();
        check(!loadTlsPem(TlsFiles{cert, dir + "/absent.pem", std::nullopt}, pem, error) && error.find("absent.pem") != std::string::npos,
              "a missing key file is refused and named");
        error.clear();
        check(!loadTlsPem(TlsFiles{empty, key, std::nullopt}, pem, error) && error.find("empty") != std::string::npos, "an empty certificate file is refused");
        error.clear();
        check(!loadTlsPem(TlsFiles{cert, empty, std::nullopt}, pem, error) && error.find("empty") != std::string::npos, "an empty key file is refused");
    }

    TlsPem good, mismatched;
    std::string error;
    loadTlsPem(TlsFiles{cert, key, std::nullopt}, good, error);
    loadTlsPem(TlsFiles{cert, other_key, std::nullopt}, mismatched, error);

    /* A TLS daemon. */
    {
        g_completed = 0;
        unsigned short port = 0;
        struct MHD_Daemon *daemon = startOnFreePort(base, &good, port);
        check(daemon != nullptr, "a daemon starts with a certificate and a key");
        if (daemon) {
            const auto a = get("https://localhost:" + std::to_string(port) + "/x", cert);
            check(!a.failed && a.status == 200 && a.body == "tls ok", "a client that trusts the certificate is answered over HTTPS");
            const auto ip = get("https://127.0.0.1:" + std::to_string(port) + "/x", cert);
            check(!ip.failed && ip.status == 200, "the certificate also names 127.0.0.1");
            const auto untrusted = get("https://localhost:" + std::to_string(port) + "/x", untrusted_cert);
            check(untrusted.failed && untrusted.status == 0, "a client that trusts another certificate and not this one is refused at the handshake");
            const auto clear = get("http://127.0.0.1:" + std::to_string(port) + "/x");
            check(clear.status != 200 && clear.body != "tls ok", "cleartext HTTP sent to the TLS port is not answered");
            const auto again = get("https://localhost:" + std::to_string(port) + "/x", cert);
            check(again.status == 200, "the daemon still answers after the refused connections");
            MHD_stop_daemon(daemon);
            check(g_completed >= 2, "the request-completed callback is called for TLS requests, as the push server needs");
        }
    }
    /* A key that is not the certificate's gives no daemon. */
    {
        unsigned short port = 0;
        struct MHD_Daemon *daemon = startOnFreePort(base + 200, &mismatched, port);
        check(daemon == nullptr, "a key that is not the certificate's gives no daemon, not a cleartext one");
        if (daemon) MHD_stop_daemon(daemon);
    }
    /* Without a certificate it is the plain daemon. */
    {
        g_completed = 0;
        unsigned short port = 0;
        struct MHD_Daemon *daemon = startOnFreePort(base + 400, nullptr, port);
        check(daemon != nullptr, "a daemon without a certificate starts");
        if (daemon) {
            const auto a = get("http://127.0.0.1:" + std::to_string(port) + "/x");
            check(!a.failed && a.status == 200 && a.body == "tls ok", "and answers cleartext HTTP, as before");
            check(get("https://127.0.0.1:" + std::to_string(port) + "/x", cert).failed, "and is not a TLS server");
            MHD_stop_daemon(daemon);
            check(g_completed >= 1, "the request-completed callback is called without TLS too");
        }
    }

    for (const auto &name : {"cert.pem", "key.pem", "other-key.pem", "empty.pem", "untrusted.pem"}) ::unlink((dir + "/" + name).c_str());
    ::rmdir(dir.c_str());

    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
