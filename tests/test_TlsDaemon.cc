/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: libmicrohttpd daemons with TLS, unit test
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Covers loadTlsPem() and startMhdDaemon(), through which the MBS AS and the object push server serve HTTPS when they are given a
 * certificate (TS 26.517 V19.3.0 clause 8.2.1.1: "TLS [24] shall be supported on these interfaces"). Real HTTP and HTTPS requests are made with
 * libcurl: a client that trusts the certificate is answered, one that trusts another certificate is refused at the handshake, cleartext HTTP to
 * the TLS port is not answered, a key that is not the certificate's gives no daemon, and the request-completed callback that the push
 * server relies on is called with and without TLS. checkTlsFiles() and caFileProblem(), which decide at start whether the TLS settings of a server can be
 * used, are covered over the same files: usable, missing, empty, a directory, not PEM, a key that is not the certificate's, an encrypted key with, without and
 * with the wrong password, and a password for a key that is not encrypted. The certificate, the keys and a second, unrelated certificate exist for this test
 * alone. */

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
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

/* The key of TEST_KEY_PEM, encrypted with the password ENCRYPTED_KEY_PASSWORD. */
static const char *const ENCRYPTED_KEY_PEM =
    "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
    "MIH0MF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBBUG1mKhEbcFWirpM9f\n"
    "8aIrAgIIADAMBggqhkiG9w0CCQUAMB0GCWCGSAFlAwQBKgQQJUwDzpjBzGtNPlv9\n"
    "oSdb/QSBkO1p4aIioFBoBfMnM+gH8/wH50hussiW4RBsx4FOURgX5q56VCozrQSZ\n"
    "5ejdULglSnGdk5pXrfei2vKtai/+MXB2lV1pBrIXM/XS8ZPu+aNNzDHlIcubBVvL\n"
    "rL/eeHirhDFFZO3q+hug0GRzP/zJxlLFG6p1QsKJ7O8fWb5YyeInRMC35g7KRc4p\n"
    "VaFWnkrGUQ==\n"
    "-----END ENCRYPTED PRIVATE KEY-----\n";
static const char *const ENCRYPTED_KEY_PASSWORD = "unit-test-password";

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

    /* checkTlsFiles(): can a server start with these files? */
    {
        const std::string garbage = writeFile(dir, "garbage.pem", "this is not a PEM file\n");
        const std::string enc_key = writeFile(dir, "enc-key.pem", ENCRYPTED_KEY_PEM);
        const std::string subdir = dir + "/a-directory";
        ::mkdir(subdir.c_str(), 0700);
        std::string err, warn;
        auto refusedWith = [&](const TlsFiles &files, const std::string &word) {
            err.clear();
            return !checkTlsFiles(files, err, warn) && err.find(word) != std::string::npos;
        };
        check(checkTlsFiles(TlsFiles{cert, key, std::nullopt}, err, warn) && warn.empty(), "usable files, no password: accepted, no warning");
        check(refusedWith(TlsFiles{dir + "/absent.pem", key, std::nullopt}, "absent.pem"), "a missing certificate file is refused and named");
        check(refusedWith(TlsFiles{cert, dir + "/absent.pem", std::nullopt}, "absent.pem"), "a missing key file is refused and named");
        check(refusedWith(TlsFiles{empty, key, std::nullopt}, "is empty"), "an empty certificate file is refused");
        check(refusedWith(TlsFiles{cert, empty, std::nullopt}, "is empty"), "an empty key file is refused");
        check(refusedWith(TlsFiles{subdir, key, std::nullopt}, "is a directory"), "a certificate file that is a directory is refused as such");
        check(refusedWith(TlsFiles{cert, subdir, std::nullopt}, "is a directory"), "a key file that is a directory is refused as such");
        check(refusedWith(TlsFiles{garbage, key, std::nullopt}, "the TLS library refused"), "a certificate file that is not PEM is refused by the TLS library");
        check(refusedWith(TlsFiles{cert, garbage, std::nullopt}, "the TLS library refused"), "a key file that is not PEM is refused by the TLS library");
        check(refusedWith(TlsFiles{cert, other_key, std::nullopt}, "other-key.pem"), "a key that is not the certificate's is refused and named");
        check(checkTlsFiles(TlsFiles{cert, enc_key, std::string(ENCRYPTED_KEY_PASSWORD)}, err, warn) && warn.empty(),
              "an encrypted key with its password: accepted, no warning");
        check(refusedWith(TlsFiles{cert, enc_key, std::string("wrong")}, "configured password"), "an encrypted key with the wrong password is refused");
        check(refusedWith(TlsFiles{cert, enc_key, std::nullopt}, "enc-key.pem"), "an encrypted key without a password is refused");
        check(checkTlsFiles(TlsFiles{cert, key, std::string("not-needed")}, err, warn) && warn.find("not encrypted") != std::string::npos,
              "a password for a key that is not encrypted: accepted, with a warning");
        check(checkTlsFiles(TlsFiles{cert, key, std::nullopt}, err, warn) && warn.empty(), "the warning does not stay from one call to the next");
        ::rmdir(subdir.c_str());
        ::unlink((dir + "/garbage.pem").c_str());
        ::unlink((dir + "/enc-key.pem").c_str());
    }

    /* caFileProblem(): can this file hold a CA certificate? */
    {
        const std::string subdir = dir + "/a-directory";
        ::mkdir(subdir.c_str(), 0700);
        const std::string garbage = writeFile(dir, "garbage.pem", "this is not a PEM file\n");
        const std::string no_body = writeFile(dir, "no-body.pem", "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n");
        const std::string unterminated = writeFile(dir, "unterminated.pem", std::string(TEST_CERTIFICATE_PEM).substr(0, 200));
        const std::string request = writeFile(dir, "request.pem", "-----BEGIN CERTIFICATE REQUEST-----\nMIIBAAAA\n-----END CERTIFICATE REQUEST-----\n");
        const std::string two = writeFile(dir, "two.pem", std::string(UNTRUSTED_CERTIFICATE_PEM) + TEST_CERTIFICATE_PEM);
        const std::string text_first = writeFile(dir, "text-first.pem", "Certificate:\n    Data:\n        Version: 3 (0x2)\n" + std::string(TEST_CERTIFICATE_PEM));
        std::string crlf_text = TEST_CERTIFICATE_PEM;
        for (std::size_t at = crlf_text.find('\n'); at != std::string::npos; at = crlf_text.find('\n', at + 2)) crlf_text.replace(at, 1, "\r\n");
        const std::string crlf = writeFile(dir, "crlf.pem", crlf_text);
        check(caFileProblem(cert).empty(), "a PEM certificate can be a CA file");
        check(caFileProblem(two).empty(), "a file of two certificates can be a CA file");
        check(caFileProblem(text_first).empty(), "text before the certificate does not matter");
        check(caFileProblem(crlf).empty(), "a certificate with CRLF line ends can be a CA file");
        check(caFileProblem(dir + "/absent.pem") == "cannot be read", "a missing file cannot be read");
        check(caFileProblem(subdir) == "is a directory", "a directory is a directory");
        check(caFileProblem(empty) == "holds no certificate in PEM form", "an empty file holds no certificate");
        check(caFileProblem(garbage) == "holds no certificate in PEM form", "text that is not PEM holds no certificate");
        check(caFileProblem(no_body) == "holds no certificate in PEM form", "a certificate block with no body holds no certificate");
        check(caFileProblem(unterminated) == "holds no certificate in PEM form", "a certificate without its end line holds no certificate");
        check(caFileProblem(request) == "holds no certificate in PEM form", "a certificate request is not a certificate");
        check(caFileProblem(key) == "holds no certificate in PEM form", "a private key is not a certificate");
        ::rmdir(subdir.c_str());
        for (const auto &name : {"garbage.pem", "no-body.pem", "unterminated.pem", "request.pem", "two.pem", "text-first.pem", "crlf.pem"}) ::unlink((dir + "/" + name).c_str());
    }

    for (const auto &name : {"cert.pem", "key.pem", "other-key.pem", "empty.pem", "untrusted.pem"}) ::unlink((dir + "/" + name).c_str());
    ::rmdir(dir.c_str());

    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
