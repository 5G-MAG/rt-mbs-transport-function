/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: the HTTP server of the co-located MBS AS, unit test
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Starts the MBS AS server on a loopback port and asks it for objects over real HTTP with libcurl: whole objects, one range, several
 * ranges, the entity tag conditions, HEAD, another method, objects of another session, an unknown object and one whose retention
 * has run out (TS 26.517 V19.2.0 clauses 10.2.2.4 and 10.2.3).
 *
 * The TLS cases start the server with a certificate and a key and ask it over HTTPS, again with libcurl (TS 26.517 V19.3.0 clause 8.2.1.1:
 * "TLS [24] shall be supported on these interfaces"): the same answers over TLS, a client that does not trust the certificate and one
 * that expects another host name refused, cleartext HTTP to the TLS port refused, and a server that is given a certificate or key it cannot
 * use not starting at all, never serving cleartext instead. The certificate and the keys exist for this test alone.
 */

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <curl/curl.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "common.hh"
#include "MbsAsServer.hh"
#include "RepairRegistry.hh"

using namespace com::fiveg_mag::ref_tools::mbstf;
using std::chrono::seconds;

/* A self-signed ECDSA P-256 certificate for localhost and 127.0.0.1 valid for 100 years, its key, an unrelated key, and the self-signed
 * certificate of that unrelated key, which a client can be told to trust instead. */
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
    if (ok) {
        g_pass++;
        std::printf("INFO: %s passed.\n", what.c_str());
    } else {
        g_fail++;
        std::printf("ERROR: %s failed.\n", what.c_str());
    }
}

struct Answer {
    long status = 0;
    std::map<std::string, std::string> headers;  // names in lower case
    std::string body;
    bool failed = false;
};

static size_t onBody(char *data, size_t size, size_t n, void *out) { static_cast<std::string *>(out)->append(data, size * n); return size * n; }
static size_t onHeader(char *data, size_t size, size_t n, void *out)
{
    std::string line(data, size * n);
    const auto colon = line.find(':');
    if (colon != std::string::npos) {
        std::string name = line.substr(0, colon);
        for (auto &c : name) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        std::string value = line.substr(colon + 1);
        while (!value.empty() && (value.front() == ' ')) value.erase(0, 1);
        while (!value.empty() && (value.back() == '\r' || value.back() == '\n')) value.pop_back();
        (*static_cast<std::map<std::string, std::string> *>(out))[name] = value;
    }
    return size * n;
}

/* \param host  as it is written in a URL: an IPv6 address is in square brackets. */
static Answer askAt(const std::string &host, uint16_t port, const std::string &method, const std::string &path, const std::vector<std::string> &headers = {})
{
    Answer a;
    CURL *curl = curl_easy_init();
    const std::string url = "http://" + host + ":" + std::to_string(port) + path;
    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_HTTP_VERSION, static_cast<long>(CURL_HTTP_VERSION_1_1));
    curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, method.c_str());
    if (method == "HEAD") curl_easy_setopt(curl, CURLOPT_NOBODY, 1L);
    if (method == "POST") curl_easy_setopt(curl, CURLOPT_POSTFIELDS, "");
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, onBody);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &a.body);
    curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, onHeader);
    curl_easy_setopt(curl, CURLOPT_HEADERDATA, &a.headers);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 10L);
    struct curl_slist *list = nullptr;
    for (const auto &h : headers) list = curl_slist_append(list, h.c_str());
    if (list) curl_easy_setopt(curl, CURLOPT_HTTPHEADER, list);
    a.failed = curl_easy_perform(curl) != CURLE_OK;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &a.status);
    curl_slist_free_all(list);
    curl_easy_cleanup(curl);
    return a;
}

static Answer ask(uint16_t port, const std::string &method, const std::string &path, const std::vector<std::string> &headers = {})
{
    return askAt("127.0.0.1", port, method, path, headers);
}

/* Over HTTPS, trusting only the certificate in \p ca_file; \p resolve_name, when given, is a name that is sent to the loopback address, so
 * that a name the certificate does not carry can be asked for. */
static Answer askTls(const std::string &host, uint16_t port, const std::string &ca_file, const std::string &method, const std::string &path,
                     const std::vector<std::string> &headers = {}, const std::string &resolve_name = std::string())
{
    Answer a;
    CURL *curl = curl_easy_init();
    const std::string url = "https://" + host + ":" + std::to_string(port) + path;
    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_CAINFO, ca_file.c_str());
    curl_easy_setopt(curl, CURLOPT_CAPATH, "/nonexistent");
    curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, method.c_str());
    if (method == "HEAD") curl_easy_setopt(curl, CURLOPT_NOBODY, 1L);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, onBody);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &a.body);
    curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, onHeader);
    curl_easy_setopt(curl, CURLOPT_HEADERDATA, &a.headers);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 10L);
    struct curl_slist *resolve = nullptr;
    if (!resolve_name.empty()) {
        resolve = curl_slist_append(resolve, (resolve_name + ":" + std::to_string(port) + ":127.0.0.1").c_str());
        curl_easy_setopt(curl, CURLOPT_RESOLVE, resolve);
    }
    struct curl_slist *list = nullptr;
    for (const auto &h : headers) list = curl_slist_append(list, h.c_str());
    if (list) curl_easy_setopt(curl, CURLOPT_HTTPHEADER, list);
    const CURLcode rc = curl_easy_perform(curl);
    a.failed = rc != CURLE_OK;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &a.status);
    curl_slist_free_all(list);
    curl_slist_free_all(resolve);
    curl_easy_cleanup(curl);
    return a;
}

static std::string writeFile(const std::string &dir, const std::string &name, const std::string &text)
{
    const std::string path = dir + "/" + name;
    std::ofstream out(path, std::ios::binary);
    out << text;
    return path;
}

static RepairObjectStore::Object object(unsigned char fill_base, const std::string &etag)
{
    auto data = std::make_shared<RepairObjectStore::Data>(100);
    for (size_t i = 0; i < 100; i++) (*data)[i] = static_cast<unsigned char>(fill_base + i);
    return RepairObjectStore::Object{data, etag, "video/mp4", std::chrono::system_clock::time_point{seconds{1700000000}}};
}

static struct sockaddr_storage loopback(uint16_t port)
{
    struct sockaddr_storage ss{};
    auto *in = reinterpret_cast<struct sockaddr_in *>(&ss);
    in->sin_family = AF_INET;
    in->sin_port = htons(port);
    in->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return ss;
}

static struct sockaddr_storage address6(const struct in6_addr &addr, uint16_t port)
{
    struct sockaddr_storage ss{};
    auto *in6 = reinterpret_cast<struct sockaddr_in6 *>(&ss);
    in6->sin6_family = AF_INET6;
    in6->sin6_port = htons(port);
    in6->sin6_addr = addr;
    return ss;
}

static struct sockaddr_storage wildcard(int family, uint16_t port)
{
    if (family == AF_INET6) return address6(in6addr_any, port);
    struct sockaddr_storage ss{};
    auto *in = reinterpret_cast<struct sockaddr_in *>(&ss);
    in->sin_family = AF_INET;
    in->sin_port = htons(port);
    in->sin_addr.s_addr = htonl(INADDR_ANY);
    return ss;
}

/* Whether this machine can bind an IPv6 loopback socket: a case that needs it is reported as skipped, never as passed. */
static bool hasIpv6Loopback()
{
    const int fd = socket(AF_INET6, SOCK_STREAM, 0);
    if (fd < 0) return false;
    struct sockaddr_storage ss = address6(in6addr_loopback, 0);
    const bool ok = bind(fd, reinterpret_cast<struct sockaddr *>(&ss), sizeof(struct sockaddr_in6)) == 0;
    close(fd);
    return ok;
}

int main(int argc, char *argv[])
{
    curl_global_init(CURL_GLOBAL_DEFAULT);
    const auto now = RepairObjectStore::clock_type::now();

    /* The path of a request. */
    {
        std::string id, path;
        check(MbsAsServer::splitUrl("/s1/a/b.bin", id, path) && id == "s1" && path == "/a/b.bin", "a request path is a session identifier and the path of the object");
        check(MbsAsServer::splitUrl("/s1/x", id, path) && path == "/x", "a one segment object path");
        check(!MbsAsServer::splitUrl("/s1", id, path) && !MbsAsServer::splitUrl("/s1/", id, path) && !MbsAsServer::splitUrl("/", id, path) && !MbsAsServer::splitUrl("", id, path), "no identifier or no path after it is no object");
        check(!MbsAsServer::splitUrl("//a", id, path), "an empty identifier is no object");
    }

    auto registry = std::make_shared<RepairRegistry>(seconds(600), 100000);
    registry->put("s1", "/a/b.bin", object(0, "\"v1\""), now);
    registry->put("s2", "/a/b.bin", object(100, "\"w1\""), now);
    registry->put("s1", "/old.bin", object(0, "\"o\""), now - seconds(1000));
    const std::string server_header = "MBSAS-test.example/19 (test)";
    MbsAsServer server(loopback(0), registry, server_header);
    check(server.running() && server.port() != 0, "the server listens on a port the system chose");
    const uint16_t port = server.port();

    /* Whole objects. */
    {
        Answer a = ask(port, "GET", "/s1/a/b.bin");
        check(a.status == 200 && a.body.size() == 100 && static_cast<unsigned char>(a.body[7]) == 7, "38b1a0bc7ee9 2622cc75037c: an HTTP/1.1 GET of an object that the MBS AS holds is answered with the whole object (a repair response by HTTP)");
        Answer again = ask(port, "GET", "/s1/a/b.bin");
        check(again.status == 200 && again.body == a.body && again.headers["etag"] == a.headers["etag"], "6e19e44d869f: the same request made again is answered the same, the server keeps nothing per client and is prepared for additional requests");
        check(a.headers["server"] == server_header && a.headers["etag"] == "\"v1\"" && a.headers["accept-ranges"] == "bytes" && a.headers["content-type"] == "video/mp4", "with the Server header, entity tag, Accept-Ranges and media type");
        Answer b = ask(port, "GET", "/s2/a/b.bin");
        check(b.status == 200 && static_cast<unsigned char>(b.body[0]) == 100 && b.headers["etag"] == "\"w1\"", "the same path of another session is another object");
        Answer h = ask(port, "HEAD", "/s1/a/b.bin");
        check(h.status == 200 && h.body.empty() && h.headers["content-length"] == "100", "a HEAD request gives the headers and the length, no body");
    }

    /* What is not there. */
    {
        check(ask(port, "GET", "/s1/missing").status == 404, "an object that is not held is 404");
        check(ask(port, "GET", "/nosuch/a/b.bin").status == 404, "a session that is not held is 404");
        check(ask(port, "GET", "/").status == 404 && ask(port, "GET", "/s1").status == 404, "a path with no object is 404");
        check(ask(port, "GET", "/s1/old.bin").status == 404, "an object whose retention has run out is 404");
        Answer p = ask(port, "POST", "/s1/a/b.bin");
        check(p.status == 405 && p.headers["allow"] == "GET, HEAD" && p.headers["server"] == server_header, "another method is 405 with Allow");
        check(ask(port, "GET", "/missing").headers["server"] == server_header, "a 404 names the server as well");
        check(ask(port, "POST", "/s1/missing").status == 405, "another method is 405 before the object is looked for");
    }

    /* Ranges. */
    {
        Answer one = ask(port, "GET", "/s1/a/b.bin", {"Range: bytes=10-19"});
        check(one.status == 206 && one.body.size() == 10 && static_cast<unsigned char>(one.body[0]) == 10 && one.headers["content-range"] == "bytes 10-19/100", "b964d003ed1c: one range is 206 with its octets and Content-Range");
        Answer many = ask(port, "GET", "/s1/a/b.bin", {"Range: bytes=0-1,98-99"});
        const std::string ctype = many.headers["content-type"];
        const auto eq = ctype.find("boundary=");
        const std::string boundary = eq == std::string::npos ? std::string() : ctype.substr(eq + 9);
        check(many.status == 206 && ctype.starts_with("multipart/byteranges; boundary=mbsas-") && !boundary.empty() && !many.headers.count("content-range"), "b964d003ed1c: several ranges are 206 multipart/byteranges with no Content-Range in the header section");
        check(many.body.find("--" + boundary + "\r\n") == 0 && many.body.find("Content-Range: bytes 0-1/100") != std::string::npos && many.body.find("Content-Range: bytes 98-99/100") != std::string::npos &&
              many.body.rfind("--" + boundary + "--\r\n") == many.body.size() - (boundary.size() + 6), "its body has a part for each range and the closing boundary");
        check(ask(port, "GET", "/s1/a/b.bin", {"Range: bytes=500-600"}).status == 416, "b964d003ed1c: a range beyond the object is 416");
        check(ask(port, "GET", "/s1/a/b.bin", {"Range: bytes=500-600"}).headers["content-range"] == "bytes */100", "with the length in Content-Range");
    }

    /* Entity tag conditions. */
    {
        check(ask(port, "GET", "/s1/a/b.bin", {"If-Match: \"v1\""}).status == 200, "an If-Match with the entity tag is answered");
        Answer fail = ask(port, "GET", "/s1/a/b.bin", {"If-Match: \"nope\""});
        check(fail.status == 412 && fail.body.empty(), "an If-Match without it is 412");
        check(ask(port, "GET", "/s1/a/b.bin", {"If-Match: \"v1\"", "Range: bytes=0-4"}).status == 206, "an If-Match with a Range gives the range");
        check(ask(port, "GET", "/s1/a/b.bin", {"Range: bytes=0-4", "If-Range: \"nope\""}).status == 200, "an If-Range with another tag gives the whole object");
        check(ask(port, "GET", "/s1/a/b.bin", {"Range: bytes=0-4", "If-Range: \"v1\""}).status == 206, "an If-Range with the tag gives the range");
        check(ask(port, "GET", "/s1/a/b.bin", {"If-None-Match: \"v1\""}).status == 304, "an If-None-Match with the tag is 304");
    }

    /* The port is given up when the server is gone, and a second server cannot take a port in use. */
    {
        MbsAsServer second(loopback(port), registry, server_header);
        check(!second.running() && second.port() == 0, "a server cannot listen on a port that is in use");
    }

    /* Objects whose retention has run out are dropped without any request. */
    {
        auto short_lived = std::make_shared<RepairRegistry>(seconds(1), 100000);
        short_lived->put("s", "/x", object(0, "\"x\""), RepairObjectStore::clock_type::now());
        MbsAsServer housekept(loopback(0), short_lived, server_header, seconds(1));
        check(housekept.running() && short_lived->sessionCount() == 1, "an object is held at first");
        for (int i = 0; i < 50 && short_lived->sessionCount() != 0; i++) std::this_thread::sleep_for(std::chrono::milliseconds(100));
        check(short_lived->sessionCount() == 0, "the housekeeping drops it, and its store, once its retention has run out");
    }

    /* Every form of address the configuration accepts: IPv4 and IPv6 loopback, and the wildcard addresses of both families. */
    {
        if (hasIpv6Loopback()) {
            MbsAsServer v6(address6(in6addr_loopback, 0), registry, server_header);
            check(v6.running() && v6.port() != 0, "a server listens on the IPv6 loopback address");
            if (v6.running()) {
                Answer whole = askAt("[::1]", v6.port(), "GET", "/s1/a/b.bin");
                check(whole.status == 200 && whole.body.size() == 100 && whole.headers["server"] == server_header, "and answers a GET sent over IPv6");
                Answer part = askAt("[::1]", v6.port(), "GET", "/s1/a/b.bin", {"Range: bytes=10-19"});
                check(part.status == 206 && part.body.size() == 10 && part.headers["content-range"] == "bytes 10-19/100", "and a Range request sent over IPv6");
            }
            MbsAsServer any6(wildcard(AF_INET6, 0), registry, server_header);
            check(any6.running() && any6.port() != 0, "a server listens on the IPv6 wildcard address");
            if (any6.running()) check(askAt("[::1]", any6.port(), "GET", "/s1/a/b.bin").status == 200, "and answers over the IPv6 loopback address");
        } else {
            std::printf("SKIPPED: the IPv6 cases (this machine has no IPv6 loopback address).\n");
        }
        MbsAsServer any4(wildcard(AF_INET, 0), registry, server_header);
        check(any4.running() && any4.port() != 0, "a server listens on the IPv4 wildcard address");
        if (any4.running()) check(ask(any4.port(), "GET", "/s1/a/b.bin").status == 200, "and answers over the IPv4 loopback address");
    }

    /* Two Distribution Sessions at once: many clients ask for the same path of two sessions while objects of a third are stored and
     * purged. Every answer has to carry the object of the session that was asked for, whatever else the server is doing. */
    {
        auto busy = std::make_shared<RepairRegistry>(seconds(600), 1000000);
        busy->put("a", "/obj.bin", object(0, "\"a1\""), now);
        busy->put("b", "/obj.bin", object(100, "\"b1\""), now);
        MbsAsServer shared(loopback(0), busy, server_header, seconds(1));
        const uint16_t shared_port = shared.port();
        constexpr int kClients = 8, kRequests = 40;
        std::atomic<int> wrong{0}, failed{0}, answered{0};
        std::atomic<bool> stop{false};
        std::vector<std::thread> clients;
        for (int c = 0; c < kClients; c++) {
            clients.emplace_back([&, c]() {
                for (int i = 0; i < kRequests; i++) {
                    const bool first = ((c + i) % 2) == 0;
                    Answer r = ask(shared_port, "GET", first ? "/a/obj.bin" : "/b/obj.bin", {"Range: bytes=0-9"});
                    if (r.failed) { failed++; continue; }
                    const unsigned char want = first ? 0 : 100;
                    if (r.status != 206 || r.body.size() != 10 || static_cast<unsigned char>(r.body[0]) != want || r.headers["etag"] != (first ? "\"a1\"" : "\"b1\"")) wrong++;
                    answered++;
                }
            });
        }
        std::thread writer([&]() {
            int n = 0;
            while (!stop) {
                /* Stored at a time that puts its retention in the past, so that the purge drops it and leaves sessions "a" and "b" alone. */
                busy->put("c", "/obj" + std::to_string(n++ % 5) + ".bin", object(50, "\"c\""), RepairObjectStore::clock_type::now() - seconds(1000));
                busy->purgeExpired(RepairObjectStore::clock_type::now());
                /* The object of session "a" replaced by an identical one while clients read it, as a new version of an object is. */
                busy->put("a", "/obj.bin", object(0, "\"a1\""), RepairObjectStore::clock_type::now());
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
        });
        for (auto &t : clients) t.join();
        stop = true;
        writer.join();
        check(failed == 0 && answered == kClients * kRequests, "320 requests for two sessions sent at once are all answered");
        check(wrong == 0, "and each answer carries the object and entity tag of the session that was asked for");
    }

    /* TLS (TS 26.517 V19.3.0 clause 8.2.1.1). */
    {
        char dir_template[] = "/tmp/mbsas-tls-XXXXXX";
        const std::string dir(mkdtemp(dir_template));
        const std::string cert = writeFile(dir, "cert.pem", TEST_CERTIFICATE_PEM);
        const std::string key = writeFile(dir, "key.pem", TEST_KEY_PEM);
        const std::string other_key = writeFile(dir, "other-key.pem", UNRELATED_KEY_PEM);
        const std::string empty = writeFile(dir, "empty.pem", "");
        const std::string untrusted = writeFile(dir, "untrusted.pem", UNTRUSTED_CERTIFICATE_PEM);

        check(!server.tlsEnabled(), "a server not given a certificate reports that it is not a TLS server");

        MbsAsServer tls_server(loopback(0), registry, server_header, seconds(60), MbsAsServer::TlsFiles{cert, key, std::nullopt});
        check(tls_server.running() && tls_server.tlsEnabled() && tls_server.port() != 0, "a server given a certificate and a key listens, and reports TLS");
        const uint16_t tls_port = tls_server.port();
        if (tls_server.running()) {
            auto a = askTls("localhost", tls_port, cert, "GET", "/s1/a/b.bin");
            check(!a.failed && a.status == 200 && a.body.size() == 100 && static_cast<unsigned char>(a.body[7]) == 7, "a GET over HTTPS gives the whole object");
            check(a.headers["server"] == server_header && a.headers["etag"] == "\"v1\"" && a.headers["accept-ranges"] == "bytes", "with the same header fields");
            auto ip = askTls("127.0.0.1", tls_port, cert, "GET", "/s1/a/b.bin");
            check(!ip.failed && ip.status == 200, "the certificate also names 127.0.0.1");
            auto part = askTls("localhost", tls_port, cert, "GET", "/s1/a/b.bin", {"Range: bytes=10-19"});
            check(part.status == 206 && part.body.size() == 10 && part.headers["content-range"] == "bytes 10-19/100", "a Range request over HTTPS gives that range");
            auto head = askTls("localhost", tls_port, cert, "HEAD", "/s1/a/b.bin");
            check(head.status == 200 && head.body.empty() && head.headers["content-length"] == "100", "a HEAD request over HTTPS gives the headers and the length");
            check(askTls("localhost", tls_port, cert, "GET", "/s1/missing").status == 404, "a missing object over HTTPS is 404");

            auto untrusting = askTls("localhost", tls_port, untrusted, "GET", "/s1/a/b.bin");
            check(untrusting.failed && untrusting.status == 0, "a client that trusts another certificate and not this one is refused at the handshake");
            auto other_name = askTls("other.invalid", tls_port, cert, "GET", "/s1/a/b.bin", {}, "other.invalid");
            check(other_name.failed && other_name.status == 0, "a client expecting a name the certificate does not carry is refused at the handshake");
            auto clear = ask(tls_port, "GET", "/s1/a/b.bin");
            check(clear.status != 200 && clear.body.find("\x01") == std::string::npos && clear.body.size() != 100, "cleartext HTTP sent to the TLS port gets no object");
            check(askTls("localhost", tls_port, cert, "GET", "/s1/a/b.bin").status == 200, "the server still serves after refused connections");
        }

        MbsAsServer missing_cert(loopback(0), registry, server_header, seconds(60), MbsAsServer::TlsFiles{dir + "/absent.pem", key, std::nullopt});
        check(!missing_cert.running() && missing_cert.port() == 0, "a missing certificate file leaves the server off");
        MbsAsServer missing_key(loopback(0), registry, server_header, seconds(60), MbsAsServer::TlsFiles{cert, dir + "/absent.pem", std::nullopt});
        check(!missing_key.running(), "a missing key file leaves the server off");
        MbsAsServer empty_cert(loopback(0), registry, server_header, seconds(60), MbsAsServer::TlsFiles{empty, key, std::nullopt});
        check(!empty_cert.running(), "an empty certificate file leaves the server off");
        MbsAsServer empty_key(loopback(0), registry, server_header, seconds(60), MbsAsServer::TlsFiles{cert, empty, std::nullopt});
        check(!empty_key.running(), "an empty key file leaves the server off");
        MbsAsServer mismatched(loopback(0), registry, server_header, seconds(60), MbsAsServer::TlsFiles{cert, other_key, std::nullopt});
        check(!mismatched.running(), "a key that is not the certificate's leaves the server off");
        MbsAsServer no_names(loopback(0), registry, server_header, seconds(60), MbsAsServer::TlsFiles{"", "", std::nullopt});
        check(!no_names.running(), "a tls block with no files leaves the server off, not serving cleartext");

        for (const auto &name : {"cert.pem", "key.pem", "other-key.pem", "empty.pem", "untrusted.pem"}) ::unlink((dir + "/" + name).c_str());
        ::rmdir(dir.c_str());
    }

    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
