/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: TLS on the object push endpoint, test of the daemon
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Starts the real open5gs-mbstfd (its path is the first argument) with an mbstf.httpPushIngest entry that has a tls block, creates object
 * Distribution Sessions with the push-based object acquisition method over the Nmbstf API, and pushes objects, and an object manifest, to the
 * object ingest base URL that the MBSTF answers with. The same rules are on the cards of the 5G-MAG project boards as case 4ed483cc0a65 and
 * case b1d5cc3eaac6 (ProjectTrackers #343, Release 17 HTTP usage and API conventions of the MBSTF).
 *
 * The push endpoint at Nmb8 and the one at Nmb2 are one server in the MBSTF (an ingest session takes an object manifest as it takes any other
 * object, at the path that objAcquisitionIdPush names), so both cases are covered by pushing to it. With a certificate and a private key
 * configured, the endpoint has to
 * - be advertised as an HTTPS endpoint: the object ingest base URL that the MBSTF answers with starts with https://,
 * - answer a TLS handshake with that certificate, so that a client that trusts it pushes an object and an object manifest, and is acknowledged,
 * - refuse a client that trusts another certificate, and
 * - not answer a cleartext HTTP request sent to the same port.
 * Without a tls block the endpoint stays a cleartext HTTP one, advertised as such, and does not answer a TLS handshake.
 * The certificates are made by the test itself, with the openssl command, and thrown away at the end. Where that command is not there, the
 * test is skipped (exit code 77).
 */

#include <fcntl.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <netinet/in.h>

#include <curl/curl.h>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <optional>
#include <regex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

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

static std::string g_dir;

static std::string writeFile(const std::string &name, const std::string &text)
{
    const std::string path = g_dir + "/" + name;
    std::ofstream out(path, std::ios::binary);
    out << text;
    return path;
}

static std::string readFile(const std::string &path)
{
    std::ifstream in(path, std::ios::binary);
    std::ostringstream text;
    text << in.rdbuf();
    return text.str();
}

/* A port that nothing listens on at the moment. */
static unsigned freePort()
{
    const int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a{};
    a.sin_family = AF_INET;
    inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
    bind(fd, reinterpret_cast<struct sockaddr *>(&a), sizeof(a));
    socklen_t len = sizeof(a);
    getsockname(fd, reinterpret_cast<struct sockaddr *>(&a), &len);
    close(fd);
    return ntohs(a.sin_port);
}

/* Runs a command to its end and tells whether it succeeded. */
static bool run(const std::vector<std::string> &argv)
{
    const pid_t pid = fork();
    if (pid < 0) return false;
    if (pid == 0) {
        std::vector<char *> args;
        for (const auto &arg : argv) args.push_back(const_cast<char *>(arg.c_str()));
        args.push_back(nullptr);
        const int null = open("/dev/null", O_WRONLY);
        dup2(null, 1);
        dup2(null, 2);
        execvp(args[0], args.data());
        _exit(127);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) != pid) return false;
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

/* A self-signed certificate that names localhost and 127.0.0.1, with its private key, as files of the test directory. */
struct Certificate {
    std::string pem;
    std::string key;
};

static std::optional<Certificate> makeCertificate(const std::string &name, const std::string &common_name)
{
    Certificate certificate{g_dir + "/" + name + ".crt", g_dir + "/" + name + ".key"};
    if (!run({"openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2",
              "-subj", "/CN=" + common_name, "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
              "-keyout", certificate.key, "-out", certificate.pem})) {
        return std::nullopt;
    }
    return certificate;
}

/* What came back for a request: whether there was an answer at all, its status and its body. */
struct Reply {
    bool answered = false;
    long status = 0;
    std::string body;
};

static size_t onBody(char *buffer, size_t size, size_t count, void *userdata)
{
    static_cast<Reply *>(userdata)->body.append(buffer, size * count);
    return size * count;
}

/* A request. An https URL is verified against the certificate in \p trusted (and against no other one), as a client of the endpoint has
 * to; \p tls13_only offers TLS 1.3 and nothing older. */
static Reply request(const std::string &method, const std::string &url, const std::string &body, const std::string &content_type,
                     const std::string &trusted = std::string(), bool http2 = false, bool tls13_only = false)
{
    Reply reply;
    CURL *curl = curl_easy_init();
    if (!curl) return reply;
    struct curl_slist *headers = nullptr;
    if (!content_type.empty()) headers = curl_slist_append(headers, ("Content-Type: " + content_type).c_str());
    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, method.c_str());
    if (!body.empty()) {
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body.c_str());
        curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, static_cast<long>(body.size()));
    }
    if (headers) curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    if (http2) curl_easy_setopt(curl, CURLOPT_HTTP_VERSION, static_cast<long>(CURL_HTTP_VERSION_2_PRIOR_KNOWLEDGE));
    if (tls13_only) curl_easy_setopt(curl, CURLOPT_SSLVERSION, static_cast<long>(CURL_SSLVERSION_TLSv1_3 | CURL_SSLVERSION_MAX_TLSv1_3));
    if (!trusted.empty()) {
        curl_easy_setopt(curl, CURLOPT_CAINFO, trusted.c_str());
        curl_easy_setopt(curl, CURLOPT_CAPATH, "/nonexistent");
    }
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, onBody);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &reply);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 10L);
    if (curl_easy_perform(curl) == CURLE_OK) {
        reply.answered = true;
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &reply.status);
    }
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);
    return reply;
}

/* The daemon, started on a configuration and stopped at the end. */
class Daemon {
public:
    Daemon(const std::string &daemon, const std::string &config_text, const std::string &name) : m_log(g_dir + "/" + name + ".log")
    {
        const std::string config = writeFile(name + ".yaml", config_text);
        m_pid = fork();
        if (m_pid == 0) {
            const int fd = open(m_log.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
            dup2(fd, 1);
            dup2(fd, 2);
            execl(daemon.c_str(), daemon.c_str(), "-c", config.c_str(), static_cast<char *>(nullptr));
            _exit(127);
        }
    }
    ~Daemon()
    {
        if (m_pid <= 0) return;
        kill(m_pid, SIGTERM);
        int status = 0;
        for (int i = 0; i < 100 && waitpid(m_pid, &status, WNOHANG) != m_pid; i++) std::this_thread::sleep_for(std::chrono::milliseconds(100));
        if (waitpid(m_pid, &status, WNOHANG) == 0) { kill(m_pid, SIGKILL); waitpid(m_pid, &status, 0); }
    }
    /* What the daemon has written so far, for a failure to be read from. */
    std::string log() const { return readFile(m_log); }

private:
    pid_t m_pid = -1;
    std::string m_log;
};

static const char *const API_HOST = "127.0.0.2";

/* The configuration of the daemon: the object push server on 127.0.0.1 (the port given, or one of the session's own), with the tls block
 * of \p certificate when there is one and the advertise name that is given. */
static std::string configuration(unsigned api_port, const std::optional<unsigned> &push_port, const std::optional<Certificate> &certificate,
                                 const std::optional<std::string> &advertise)
{
    std::string push = "  httpPushIngest:\n    - addr: 127.0.0.1\n      port: " + std::to_string(push_port.value_or(0)) + "\n";
    if (advertise) push += "      advertise: " + *advertise + "\n";
    if (certificate) push += "      tls:\n        pem: " + certificate->pem + "\n        key: " + certificate->key + "\n";
    return "logger:\n  level: info\n"
           "global:\n"
           "mbstf:\n"
           "  sbi:\n    server:\n      - address: 127.0.0.1\n        port: " + std::to_string(freePort()) + "\n"
           "    client:\n      nrf:\n        - uri: http://127.0.0.1:" + std::to_string(freePort()) + "\n"
           "  distSessionAPI:\n    - addr: " + API_HOST + "\n      port: " + std::to_string(api_port) + "\n" + push;
}

/* The create request of an object Distribution Session with the push-based object acquisition method: in the operating mode given, and
 * taking the object path given only, or any. */
static std::string createRequest(const std::string &id, int transport_session_id, const std::string &mode,
                                 const std::optional<std::string> &push_id)
{
    std::string json = R"({"distSession": {"distSessionId": ")" + id + R"(", "distSessionState": "INACTIVE",
        "mbUpfTunAddr": {"ipv4Addr": "127.0.0.7", "portNumber": 5678}, "mbr": "10 Mbps",
        "upTrafficFlowInfo": {"transportSessionId": )" + std::to_string(transport_session_id) + R"(, "srcIpAddr": {"ipv4Addr": "127.0.0.7"},
                              "destIpAddr": {"ipv4Addr": "232.0.0.1"}, "portNumber": 5000},
        "objDistributionData": {"objDistributionOperatingMode": ")" + mode + R"(", "objAcquisitionMethod": "PUSH")";
    if (push_id) json += ", \"objAcquisitionIdPush\": \"" + push_id.value() + "\"";
    json += R"(, "objDistributionBaseUrl": "http://127.0.0.2/"}}})";
    return json;
}

/* Creates a session, waiting for the daemon to answer at start-up. Returns the object ingest base URL that the MBSTF answers with, or an
 * empty string. */
static std::string createSession(const unsigned api_port, const std::string &id, int transport_session_id, const std::string &mode,
                                 const std::optional<std::string> &push_id)
{
    const std::string url = std::string("http://") + API_HOST + ":" + std::to_string(api_port) + "/nmbstf-distsession/v1/dist-sessions";
    for (int attempt = 0; attempt < 100; attempt++) {
        const Reply reply = request("POST", url, createRequest(id, transport_session_id, mode, push_id), "application/json", std::string(), true);
        if (reply.answered) {
            std::smatch found;
            if (reply.status == 201 && std::regex_search(reply.body, found, std::regex(R"re("objIngestBaseUrl":\s*"([^"]+)")re"))) return found[1];
            std::printf("      the session was not created: status %ld, body %s\n", reply.status, reply.body.c_str());
            return std::string();
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(200));
    }
    return std::string();
}

/* The same URL, in cleartext: the scheme is http whatever it was. */
static std::string asCleartext(const std::string &url)
{
    return url.starts_with("https://") ? "http://" + url.substr(8) : url;
}

/* The same URL, with the scheme https whatever it was. */
static std::string asSecure(const std::string &url)
{
    return url.starts_with("http://") ? "https://" + url.substr(7) : url;
}

static bool acknowledged(const Reply &reply) { return reply.answered && reply.status == 200; }

/* Nothing was acknowledged: there was no answer, or it was not a success. */
static bool notAccepted(const Reply &reply) { return !reply.answered || reply.status < 200 || reply.status > 299; }

/* One push: what is sent, and where. */
struct Push {
    std::string path;
    std::string body;
    std::string content_type;
};

static const Push OBJECT{"pushed.txt", "an object", "text/plain"};
/* The smallest object manifest: one object, named by a locator relative to the object ingest base URL. */
static const Push MANIFEST{"manifest.json", R"({"objects": [{"locator": "media/a.bin"}]})", "application/3gpp-mbs-object-manifest+json"};

/* What a client of an HTTPS push endpoint does with the object ingest base URL \p base: the push of \p push, and the clients that must not get
 * through.
 *
 * TS 26.517 V19.3.0 clause 8.2.1.3: "The endpoint exposed by the MBSTF to the MBSF at reference point Nmb2 for the purpose of pushing object manifests into the MBSTF shall comply with the general provisions specified in clause 8.2.1.1."
 *
 * TS 26.517 V19.3.0 clause 8.2.1.3: "The endpoint exposed by the MBSTF to the MBS Application Provider (AF/AS) at reference point Nmb8 for the purpose of pushing objects into the MBSTF shall comply with the general provisions specified in clause 8.2.1.1."
 *
 * TS 26.517 V19.3.0 clause 8.2.1.1: "TLS [24] shall be supported on these interfaces"
 */
static void pushOverTls(const std::string &base, const Certificate &certificate, const Certificate &other, const Push &push,
                        const std::string &what)
{
    check(base.starts_with("https://"), what + ": the object ingest base URL that the MBSTF gives is an https URL");
    if (!base.starts_with("https://")) std::printf("      the object ingest base URL is %s\n", base.c_str());
    const std::string secure = asSecure(base);

    const Reply pushed = request("PUT", secure + push.path, push.body, push.content_type, certificate.pem);
    check(acknowledged(pushed), what + ": a client that trusts the certificate completes the TLS handshake and its push is acknowledged");
    if (!acknowledged(pushed)) std::printf("      answered: %d, status %ld, body %s\n", pushed.answered ? 1 : 0, pushed.status, pushed.body.c_str());

    /* TS 26.517 V19.3.0 clause 2: “[24] IETF RFC 8446: "The Transport Layer Security (TLS) Protocol Version 1.3", August 2018.”
     *
     * The TLS of the clause 8.2.1.1 is the protocol of that reference, TLS 1.3: a client that offers it and nothing older is served. */
    const Reply modern = request("PUT", secure + push.path, push.body, push.content_type, certificate.pem, false, true);
    check(acknowledged(modern), what + ": a client that offers TLS 1.3 and nothing older completes the handshake and its push is acknowledged");

    const Reply strange = request("PUT", secure + push.path, push.body, push.content_type, other.pem);
    check(!strange.answered, what + ": a client that trusts another certificate and not this one is refused at the handshake");

    const Reply clear = request("PUT", asCleartext(base) + push.path, push.body, push.content_type);
    check(notAccepted(clear), what + ": a cleartext HTTP push to the same port is not acknowledged");
    if (!notAccepted(clear)) std::printf("      cleartext answered: status %ld\n", clear.status);
}

/* Case 4ed483cc0a65 (ProjectTrackers #343) and case b1d5cc3eaac6 (ProjectTrackers #343). */
static void case_4ed483cc0a65_b1d5cc3eaac6_the_push_endpoint_serves_HTTPS(const std::string &daemon, const Certificate &certificate,
                                                                           const Certificate &other)
{
    /* an ingest session of its own for each Distribution Session (a port chosen by the system) */
    {
        const unsigned api_port = freePort();
        Daemon running(daemon, configuration(api_port, std::nullopt, certificate, std::string("localhost")), "own-tls");

        const std::string any = createSession(api_port, "3e3dc3fb-0677-42a3-86c6-bc44e3544b0f", 1002, "SINGLE", std::nullopt);
        check(!any.empty(), "own daemon, TLS: a Distribution Session with the push-based object acquisition method is created");
        if (any.empty()) std::printf("%s\n", running.log().c_str());
        if (!any.empty()) {
            pushOverTls(any, certificate, other, OBJECT, "own daemon, TLS, any object");
            check(any.find("://localhost:") != std::string::npos, "own daemon, TLS: the host of the URL is the advertised name, which the certificate names");
        }

        const std::string manifest = createSession(api_port, "5d3a1c8e-77a1-4a52-9b1d-2f86a0c2b001", 1003, "COLLECTION", "/manifest.json");
        check(!manifest.empty(), "own daemon, TLS: a Distribution Session that takes an object manifest at one path is created");
        if (!manifest.empty()) {
            pushOverTls(manifest, certificate, other, MANIFEST, "own daemon, TLS, object manifest");
            check(request("PUT", asSecure(manifest) + "other.txt", "an object", "text/plain", certificate.pem).status == 400,
                  "own daemon, TLS: a push to a path that the session does not take is refused with 400, over HTTPS");
        }
    }

    /* one daemon on the port of mbstf.httpPushIngest for every ingest session, no advertise name: the bound address is the host of the URL */
    {
        const unsigned api_port = freePort();
        const unsigned push_port = freePort();
        Daemon running(daemon, configuration(api_port, push_port, certificate, std::nullopt), "shared-tls");

        const std::string shared = createSession(api_port, "3e3dc3fb-0677-42a3-86c6-bc44e3544b0f", 1002, "SINGLE", std::nullopt);
        check(!shared.empty() && shared.find(":" + std::to_string(push_port) + "/") != std::string::npos,
              "shared port, TLS: with a fixed port configured, the object ingest base URL is on that port");
        if (shared.empty()) std::printf("%s\n", running.log().c_str());
        if (!shared.empty()) {
            pushOverTls(shared, certificate, other, OBJECT, "shared port, TLS");
            check(request("PUT", "https://127.0.0.1:" + std::to_string(push_port) + "/no-such-session/pushed.txt", "an object", "text/plain",
                          certificate.pem).status == 404,
                  "shared port, TLS: a push to an ingest session that does not exist is refused with 404, over HTTPS");
        }
    }
}

/* Without a tls block nothing changes: the endpoint is a cleartext HTTP one, advertised as such. */
static void without_a_tls_block_the_push_endpoint_stays_cleartext_HTTP(const std::string &daemon, const Certificate &certificate)
{
    const unsigned api_port = freePort();
    Daemon running(daemon, configuration(api_port, std::nullopt, std::nullopt, std::nullopt), "own-plain");

    const std::string base = createSession(api_port, "3e3dc3fb-0677-42a3-86c6-bc44e3544b0f", 1002, "SINGLE", std::nullopt);
    check(base.starts_with("http://"), "no tls block: the object ingest base URL is an http URL");
    if (!base.empty()) {
        check(acknowledged(request("PUT", base + "pushed.txt", "an object", "text/plain")), "no tls block: a cleartext push is acknowledged");
        check(!request("PUT", asSecure(base) + "pushed.txt", "an object", "text/plain", certificate.pem).answered,
              "no tls block: a TLS handshake with the endpoint is not answered");
    }
}

int main(int argc, char **argv)
{
    if (argc < 2) { std::printf("usage: %s <path of open5gs-mbstfd>\n", argv[0]); return 2; }
    const std::string daemon(argv[1]);
    char dir[] = "/tmp/mbstf-push-tls-XXXXXX";
    if (!mkdtemp(dir)) { std::printf("mkdtemp failed\n"); return 2; }
    g_dir = dir;
    curl_global_init(CURL_GLOBAL_DEFAULT);

    const auto certificate = makeCertificate("endpoint", "mbstf-push-test");
    const auto other = makeCertificate("other", "other-test");
    if (!certificate || !other) {
        std::printf("SKIP: the openssl command could not make a certificate, so the test is not run\n");
        std::filesystem::remove_all(g_dir);
        return 77;
    }

    case_4ed483cc0a65_b1d5cc3eaac6_the_push_endpoint_serves_HTTPS(daemon, *certificate, *other);
    without_a_tls_block_the_push_endpoint_stays_cleartext_HTTP(daemon, *certificate);

    curl_global_cleanup();
    std::filesystem::remove_all(g_dir);
    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
