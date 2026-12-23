/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: the time service of the co-located MBS AS, unit test
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Cases 4366faedc989 and 32446092d092 (ProjectTrackers #486, Time synchronisation), the part that is the MBS AS's: the MBS AS hosts a time service.
 *
 * TS 26.502 V19.6.0 clause 4.2.7: “Time service: The MBS AS hosts a time service. The MBS Client may obtain time information from this service to synchronize its clock.”
 *
 * TS 26.502 V19.6.0 clause 4.2.7: “At least one of the two above options shall be provided by the network.”
 *
 * TS 26.517 V19.3.0 clause C.3: “The time service endpoint indicates an HTTP URL of a resource representation of the current date–time.”
 * (the description of the scheme urn:mpeg:dash:utc:http-xsdate:2014 in Table C.3-1)
 *
 * What is covered: the server of the MBS AS (MbsAsServer) answers a GET of "/time" with the current UTC date and time written as an xs:dateTime, the
 * representation that the scheme identifier http-xsdate names, and answers it as it answers any other resource of the server: a HEAD request without
 * the body, any other method with 405, the Server header field of the MBS AS. The time is that of the clock of the host, to the millisecond, and is
 * never to be kept by a cache. A session whose identifier is "time" still has its objects served. The server code is the same with or without a tls
 * block (test_MbsAsServer covers the TLS), so the time service is asked over cleartext HTTP only.
 *
 * What is not covered here: that the clock of the host is the wallclock of NR SIB9 (clause 4.2.7: “The timing source in the MBS AS shall be
 * time-synchronized to the same wallclock time as used for NR SIB9 information.”). No code can make it so: the time service answers with the clock of
 * the host, and keeping that clock to the wallclock that the radio network uses (NTP or PTP on the host) is a matter of the deployment, which
 * mbstf.yaml.in says where the time service is described.
 *
 * Assumption: the specification names the format through the scheme identifier (ISO/IEC 23009-1 clause 5.8.5.7, which clause C.3 of TS 26.517 refers to,
 * is not in the specification cache), so the representation is the xs:dateTime in UTC with "Z" that the name "xsdate" says, with milliseconds.
 */

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <curl/curl.h>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <map>
#include <memory>
#include <optional>
#include <regex>
#include <string>
#include <thread>
#include <vector>

#include "common.hh"
#include "MbsAsServer.hh"
#include "RepairRegistry.hh"

using namespace com::fiveg_mag::ref_tools::mbstf;
using std::chrono::seconds;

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

static Answer ask(uint16_t port, const std::string &method, const std::string &path)
{
    Answer a;
    CURL *curl = curl_easy_init();
    const std::string url = "http://127.0.0.1:" + std::to_string(port) + path;
    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, method.c_str());
    if (method == "HEAD") curl_easy_setopt(curl, CURLOPT_NOBODY, 1L);
    if (method == "POST") curl_easy_setopt(curl, CURLOPT_POSTFIELDS, "");
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, onBody);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &a.body);
    curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, onHeader);
    curl_easy_setopt(curl, CURLOPT_HEADERDATA, &a.headers);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 10L);
    a.failed = curl_easy_perform(curl) != CURLE_OK;
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &a.status);
    curl_easy_cleanup(curl);
    return a;
}

/* The time that an xs:dateTime in UTC ("YYYY-MM-DDThh:mm:ss[.fff]Z") names, in milliseconds since the epoch, or nothing when the text is not one. */
static std::optional<long long> parseXsDateTimeUtc(const std::string &text)
{
    static const std::regex form(R"(^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?Z$)");
    std::smatch m;
    if (!std::regex_match(text, m, form)) return std::nullopt;
    std::tm tm{};
    tm.tm_year = std::stoi(m[1]) - 1900;
    tm.tm_mon = std::stoi(m[2]) - 1;
    tm.tm_mday = std::stoi(m[3]);
    tm.tm_hour = std::stoi(m[4]);
    tm.tm_min = std::stoi(m[5]);
    tm.tm_sec = std::stoi(m[6]);
    long long ms = static_cast<long long>(timegm(&tm)) * 1000;
    if (m[7].matched) {
        std::string fraction = m[7];
        fraction.resize(3, '0');
        ms += std::stoi(fraction);
    }
    return ms;
}

static long long nowMs()
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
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

int main()
{
    curl_global_init(CURL_GLOBAL_DEFAULT);
    const auto now = RepairObjectStore::clock_type::now();
    auto registry = std::make_shared<RepairRegistry>(seconds(600), 100000);
    {
        auto data = std::make_shared<RepairObjectStore::Data>(10, static_cast<unsigned char>('x'));
        registry->put("time", "/o.bin", RepairObjectStore::Object{data, "\"v1\"", "application/octet-stream", std::chrono::system_clock::time_point{seconds{1700000000}}}, now);
    }

    MbsAsServer server(loopback(0), registry, "MBSAS-test/19", seconds(0));
    check(server.running(), "the MBS AS server is listening on the loopback address");
    if (!server.running()) {
        std::printf("%d passed, %d failed\n", g_pass, g_fail);
        return 1;
    }
    const uint16_t port = server.port();

    /* A GET of the time service. */
    const long long before = nowMs();
    const Answer get = ask(port, "GET", "/time");
    const long long after = nowMs();
    check(!get.failed && get.status == 200, "a GET of /time is answered 200 (got " + std::to_string(get.status) + ")");
    const auto reported = parseXsDateTimeUtc(get.body);
    check(reported.has_value(), "the body is an xs:dateTime in UTC with a Z (\"" + get.body + "\")");
    if (reported) {
        /* Not within a second of the host clock would defeat the purpose (clause 4.2.7: at least ±1 s); the clock is read between before and after. */
        check(*reported >= before - 1 && *reported <= after + 1, "the time is the time of the host clock to the millisecond (reported " + std::to_string(*reported) + ", between " + std::to_string(before) + " and " + std::to_string(after) + ")");
    }
    check(get.body.find('.') != std::string::npos && get.body.size() >= std::string("2000-01-01T00:00:00.000Z").size(), "the time is given to the millisecond");
    check(get.headers.count("cache-control") && get.headers.at("cache-control").find("no-store") != std::string::npos, "the answer says that it is not to be stored (Cache-Control: no-store)");
    check(get.headers.count("server") && get.headers.at("server").rfind("MBSAS-test/19", 0) == 0, "the answer carries the Server header field of the MBS AS");
    check(!get.headers.count("etag") && !get.headers.count("last-modified"), "the answer is not a stored resource: no ETag and no Last-Modified");

    /* The time goes on. */
    std::this_thread::sleep_for(std::chrono::milliseconds(120));
    const Answer later = ask(port, "GET", "/time");
    const auto later_ms = parseXsDateTimeUtc(later.body);
    check(reported && later_ms && *later_ms >= *reported + 100, "a second request 120 ms later is answered with a later time");

    /* HEAD, and the other methods. */
    const Answer head = ask(port, "HEAD", "/time");
    check(!head.failed && head.status == 200 && head.body.empty(), "a HEAD of /time is answered 200 without a body");
    const Answer post = ask(port, "POST", "/time");
    check(post.status == 405 && post.headers.count("allow") && post.headers.at("allow") == "GET, HEAD", "a POST to /time is answered 405 with Allow: GET, HEAD");

    /* The path is exactly /time: no other resource is a time service, and a session called "time" still has its objects. */
    check(ask(port, "GET", "/time/").status == 404, "/time/ is not the time service");
    check(ask(port, "GET", "/timex").status == 404, "/timex is not the time service");
    const Answer object = ask(port, "GET", "/time/o.bin");
    check(object.status == 200 && object.body == std::string(10, 'x'), "an object of a session whose identifier is \"time\" is served as before");

    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
