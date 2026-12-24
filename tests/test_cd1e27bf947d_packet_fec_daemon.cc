/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: FEC of a Packet Distribution Session, test of the daemon
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Case cd1e27bf947d (ProjectTrackers #283), the FEC half, in the MBSTF: the Packet Distribution Method may have FEC redundancy added by the MBSTF.
 * Starts the real open5gs-mbstfd (its path is the first argument), gives it a Packet Distribution Session in proxy mode that has fecInformation, sends
 * UDP packets to its ingest, and reads what the MBSTF sends into the tunnel to the MB-UPF (a UDP socket of the test, where the inner IP packets arrive).
 * The packets that come out are the FEC source packets and the FEC repair packets, and the lost source packets are recovered from them with the
 * decoder of LibFlute::PacketFec, which is the receiving side of the same module that the MBSTF sends with.
 *
 * TS 26.502 V19.6.0 clause 6.2: “Optionally, packet sequence numbering and/or FEC redundancy may be added by the MBSTF.”
 *
 * TS 26.502 V19.6.0 clause B.3.2: “When an FEC configuration is provided, the MBSTF parses deep into the UDP payload of the decapsulated packets it has ingested to create AL-FEC redundancy.”
 *
 * TS 26.502 V19.6.0 clause B.3.2: “Source block marking is appended to source packets, and the packet length fields are adjusted in UDP and IP headers.”
 *
 * TS 26.346 V19.3.0 clause 8B.5.1: “If FEC protection is requested by the content provider, the BM-SC shall use the MBMS FEC scheme as specified in clause 8.2.2.”
 *
 * TS 26.346 V19.3.0 clause 8B.5.1: “The FEC protection covers UDP payload and can be applied in both the forward only and the proxy modes of the Transparent delivery method.”
 *
 * TS 26.346 V19.3.0 clause 8.2.2.4: “The packet format for FEC source packets as defined in RFC 6363 [107], section 5.3, shall be used to encapsulate an original UDP packet.”
 *
 * TS 26.346 V19.3.0 clause 8.2.2.1: “These repair packets are sent using normal UDP procedures to a unique destination port to separate it from any of the source packet flows.”
 *
 * TS 29.580 V19.6.0 Table 6.2.6.2.14-1: “The overhead of AL-FEC protection, corresponding to a proportion of the (unprotected) MBS data, expressed in the form of a percentage.”
 *
 * The MBSTF refused every fecInformation for a packet session, which is what the first checks of each part see with an MBSTF that does not have the FEC. The scheme
 * that it applies is the MBMS FEC scheme (urn:ietf:rmt:fec:encoding:1), any other is still refused (400). The symbol size, the maximum source block length, the time a
 * source block stays open and the port of the repair packets are the operator's (mbstf.packetFec): no clause gives a value for them. The repair port is the one next
 * to the port of the flow when none is configured.
 */

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <netinet/in.h>

#include <curl/curl.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <regex>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "fec/PacketFec.h" // LibFlute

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

static Reply request(const std::string &method, const std::string &url, const std::string &body = std::string())
{
    Reply reply;
    CURL *curl = curl_easy_init();
    if (!curl) return reply;
    struct curl_slist *headers = curl_slist_append(nullptr, "Content-Type: application/json");
    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, method.c_str());
    if (!body.empty()) {
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body.c_str());
        curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE_LARGE, static_cast<curl_off_t>(body.size()));
    }
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_HTTP_VERSION, static_cast<long>(CURL_HTTP_VERSION_2_PRIOR_KNOWLEDGE));
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, onBody);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &reply);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 30L);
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
    Daemon(const std::string &daemon, const std::string &config_text, const std::string &name)
        : m_log(g_dir + "/" + name + ".log")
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
        for (int i = 0; i < 100 && waitpid(m_pid, &status, WNOHANG) != m_pid; i++) std::this_thread::sleep_for(100ms);
        if (waitpid(m_pid, &status, WNOHANG) == 0) { kill(m_pid, SIGKILL); waitpid(m_pid, &status, 0); }
    }
    std::string log() const { return readFile(m_log); }
    /* Waits until the log holds the text, or the time is out. */
    bool waitForLog(const std::string &text, std::chrono::milliseconds time) const
    {
        const auto until = std::chrono::steady_clock::now() + time;
        while (std::chrono::steady_clock::now() < until) {
            if (log().find(text) != std::string::npos) return true;
            std::this_thread::sleep_for(200ms);
        }
        return false;
    }

private:
    pid_t m_pid = -1;
    std::string m_log;
};

static const char *const API_HOST = "127.0.0.2";

static std::string configuration(unsigned api_port, const std::string &options)
{
    return "logger:\n  level: debug\n"
           "global:\n"
           "mbstf:\n"
           "  sbi:\n    server:\n      - address: 127.0.0.1\n        port: " + std::to_string(freePort()) + "\n"
           "    client:\n      nrf:\n        - uri: http://127.0.0.1:" + std::to_string(freePort()) + "\n"
           "  distSessionAPI:\n    - addr: " + API_HOST + "\n      port: " + std::to_string(api_port) + "\n" + options;
}

static std::string base(unsigned api_port)
{
    return std::string("http://") + API_HOST + ":" + std::to_string(api_port) + "/nmbstf-distsession/v1/dist-sessions";
}

/* waits for the daemon to answer at start-up */
static void waitForDaemon(const std::string &url)
{
    for (int attempt = 0; attempt < 100; attempt++) {
        if (request("GET", url + "/00000000-0000-0000-0000-000000000000").answered) return;
        std::this_thread::sleep_for(200ms);
    }
}

/* The state of the session that the API gives, or an empty string. */
static std::string stateOf(const std::string &url, const std::string &id)
{
    const Reply reply = request("GET", url + "/" + id);
    std::smatch m;
    if (reply.status == 200 && std::regex_search(reply.body, m, std::regex("\"distSessionState\"\\s*:\\s*\"([A-Z_]+)\""))) return m[1];
    return std::string();
}

static bool waitForState(const std::string &url, const std::string &id, const std::string &state, std::chrono::milliseconds time)
{
    const auto until = std::chrono::steady_clock::now() + time;
    while (std::chrono::steady_clock::now() < until) {
        if (stateOf(url, id) == state) return true;
        std::this_thread::sleep_for(500ms);
    }
    return false;
}


static const std::string ID = "5c0c3b52-1a8e-4a63-8e44-0b7f0f2f6c12";
static const unsigned FLOW_PORT = 5000;
static const unsigned REPAIR_PORT = 5100;

/* A Packet Distribution Session (proxy mode, unicast ingest) whose Application Provider sends from the loopback address and the port given, and whose tunnel
   to the MB-UPF ends at the port given. fec is the text of the fecInformation attribute, with the comma in front of it, or empty. */
static std::string packetSession(const std::string &state, unsigned source_port, unsigned tunnel_port, const std::string &fec)
{
    return R"({"distSession": {"distSessionId": ")" + ID + R"(", "distSessionState": ")" + state + R"(",
        "mbUpfTunAddr": {"ipv4Addr": "127.0.0.7", "portNumber": )" + std::to_string(tunnel_port) + R"(}, "mbr": "10 Mbps",
        "upTrafficFlowInfo": {"transportSessionId": 1001, "srcIpAddr": {"ipv4Addr": "127.0.0.7"},
                              "destIpAddr": {"ipv4Addr": "232.0.0.1"}, "portNumber": )" + std::to_string(FLOW_PORT) + R"(},
        "pktDistributionData": {"pktDistributionOperatingMode": "PACKET_PROXY", "pktIngestMethod": "UNICAST",
                                "mbStfIngestAddr": {"afEgressTunAddr": {"ipv4Addr": "127.0.0.1", "portNumber": )" + std::to_string(source_port) + R"(}}})" + fec + R"(}})";
}

static std::string fecInformation(const std::string &scheme, int overhead)
{
    return R"(, "fecInformation": {"fecScheme": ")" + scheme + R"(", "fecOverHead": )" + std::to_string(overhead) + "}";
}

/* A UDP socket on the address given, which gives its port. */
static int udpSocket(const char *address, unsigned &port)
{
    const int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in a{};
    a.sin_family = AF_INET;
    inet_pton(AF_INET, address, &a.sin_addr);
    bind(fd, reinterpret_cast<struct sockaddr *>(&a), sizeof(a));
    socklen_t len = sizeof(a);
    getsockname(fd, reinterpret_cast<struct sockaddr *>(&a), &len);
    port = ntohs(a.sin_port);
    return fd;
}

/* The address and the port that the ingest of the session listens on, from the answer to the create request. */
static bool listenAddress(const std::string &body, struct sockaddr_in &to)
{
    std::smatch listen;
    const bool found = std::regex_search(body, listen, std::regex("\"mbStfListenAddr\"\\s*:\\s*\\{[^}]*\"ipv4Addr\"\\s*:\\s*\"([0-9.]+)\"[^}]*\"portNumber\"\\s*:\\s*([0-9]+)")) ||
                       std::regex_search(body, listen, std::regex("\"mbStfListenAddr\"\\s*:\\s*\\{[^}]*\"portNumber\"\\s*:\\s*([0-9]+)[^}]*\"ipv4Addr\"\\s*:\\s*\"([0-9.]+)\""));
    if (!found) return false;
    const bool address_first = std::string(listen[1]).find('.') != std::string::npos;
    const std::string address = address_first ? std::string(listen[1]) : std::string(listen[2]);
    const unsigned port = static_cast<unsigned>(std::stoul(address_first ? std::string(listen[2]) : std::string(listen[1])));
    to = {};
    to.sin_family = AF_INET;
    to.sin_port = htons(port);
    inet_pton(AF_INET, address.c_str(), &to.sin_addr);
    return true;
}

/* The IP packets that arrive at the tunnel socket, until nothing has come for the time given. */
static std::vector<std::vector<uint8_t>> drain(int tunnel, std::chrono::milliseconds quiet)
{
    std::vector<std::vector<uint8_t>> packets;
    for (;;) {
        struct pollfd p = {tunnel, POLLIN, 0};
        if (poll(&p, 1, static_cast<int>(quiet.count())) <= 0) break;
        std::vector<uint8_t> buffer(65536);
        const ssize_t got = recv(tunnel, buffer.data(), buffer.size(), 0);
        if (got <= 0) break;
        buffer.resize(static_cast<size_t>(got));
        packets.push_back(std::move(buffer));
    }
    return packets;
}

/* An IPv4 packet that carries UDP: the destination port and the UDP payload. */
struct Inner {
    bool valid = false;
    unsigned port = 0;
    std::vector<uint8_t> payload;
};

static Inner inner(const std::vector<uint8_t> &packet)
{
    Inner result;
    if (packet.size() < 28 || (packet[0] >> 4) != 4 || packet[9] != 17) return result;
    const size_t header = static_cast<size_t>(packet[0] & 0x0f) * 4;
    const size_t total = (static_cast<size_t>(packet[2]) << 8) | packet[3];
    if (header + 8 > packet.size() || total != packet.size()) return result;
    result.port = (static_cast<unsigned>(packet[header + 2]) << 8) | packet[header + 3];
    const size_t udp_length = (static_cast<size_t>(packet[header + 4]) << 8) | packet[header + 5];
    if (header + udp_length != packet.size()) return result;
    result.payload.assign(packet.begin() + static_cast<long>(header) + 8, packet.end());
    result.valid = true;
    return result;
}

/* The UDP payload that the Application Provider sends as the nth packet: 200 octets that tell which one it is. */
static std::vector<uint8_t> adu(unsigned n)
{
    std::vector<uint8_t> payload(200);
    for (size_t i = 0; i < payload.size(); i++) payload[i] = static_cast<uint8_t>(n * 7 + i);
    return payload;
}

/* A daemon with the options given, a session in the state ACTIVE with the fecInformation given, and the packets sent to its ingest. The tunnel socket
   is read when the packets have gone. */
struct Run {
    int created_status = 0;
    std::string created_body;
    std::vector<std::vector<uint8_t>> tunnel;
    bool listening = false;
};

static Run run(const std::string &daemon, const std::string &name, const std::string &options, const std::string &fec, unsigned packets)
{
    Run result;
    unsigned source_port = 0, tunnel_port = 0;
    const int source = udpSocket("127.0.0.1", source_port);
    const int tunnel = udpSocket("127.0.0.7", tunnel_port);
    const unsigned api_port = freePort();
    Daemon running(daemon, configuration(api_port, options), name);
    const std::string url = base(api_port);
    waitForDaemon(url);

    const Reply created = request("POST", url, packetSession("ACTIVE", source_port, tunnel_port, fec));
    result.created_status = static_cast<int>(created.status);
    result.created_body = created.body;
    struct sockaddr_in to{};
    if (created.status == 201 && listenAddress(created.body, to)) {
        result.listening = true;
        running.waitForLog("entering ACTIVE state", 10s);
        std::this_thread::sleep_for(500ms);
        for (unsigned n = 0; n < packets; n++) {
            const std::vector<uint8_t> payload = adu(n);
            const ssize_t sent = sendto(source, payload.data(), payload.size(), 0, reinterpret_cast<struct sockaddr *>(&to), sizeof(to));
            (void)sent;
            std::this_thread::sleep_for(5ms);
        }
        // a source block stays open for 300 milliseconds in these runs
        result.tunnel = drain(tunnel, 1500ms);
    }
    close(source);
    close(tunnel);
    return result;
}

static const char *const OPTIONS = "  packetFec:\n    symbolSize: 256\n    maxSourceBlockLength: 200\n    sourceBlockMilliseconds: 300\n    repairPort: 5100\n";

static void a_session_without_fecInformation_is_sent_as_it_is(const std::string &daemon)
{
    const Run r = run(daemon, "no-fec", OPTIONS, "", 10);
    check(r.created_status == 201, "a Packet Distribution Session without fecInformation is created (201, got " + std::to_string(r.created_status) + ")");
    unsigned flow = 0, other = 0, longer = 0;
    for (const auto &p : r.tunnel) {
        const Inner i = inner(p);
        if (!i.valid) continue;
        if (i.port == FLOW_PORT) flow++; else other++;
        if (i.payload.size() != 200) longer++;
    }
    check(flow == 10 && other == 0 && longer == 0, "its 10 packets go on unchanged to the port of the flow, and no repair packet is sent (" + std::to_string(flow) + " flow, " + std::to_string(other) + " other, " + std::to_string(longer) + " changed)");
}

static void a_scheme_that_is_not_the_mbms_fec_scheme_is_refused(const std::string &daemon)
{
    unsigned source_port = 0;
    const int source = udpSocket("127.0.0.1", source_port);
    const unsigned api_port = freePort();
    Daemon running(daemon, configuration(api_port, OPTIONS), "other-scheme");
    const std::string url = base(api_port);
    waitForDaemon(url);
    const Reply compact = request("POST", url, packetSession("INACTIVE", source_port, 5678, fecInformation("urn:ietf:rmt:fec:encoding:0", 10)));
    check(compact.answered && compact.status == 400, "fecInformation with another scheme than the MBMS FEC scheme is refused (400, got " + std::to_string(compact.status) + ")");
    check(compact.body.find("fecScheme") != std::string::npos, "and the answer names fecScheme");
    const Reply negative = request("POST", url, packetSession("INACTIVE", source_port, 5678, fecInformation("urn:ietf:rmt:fec:encoding:1", -5)));
    check(negative.answered && negative.status == 400, "a negative fecOverHead is refused (400, got " + std::to_string(negative.status) + ")");
    const Reply accepted = request("POST", url, packetSession("INACTIVE", source_port, 5678, fecInformation("urn:ietf:rmt:fec:encoding:1", 30)));
    check(accepted.answered && accepted.status == 201, "the MBMS FEC scheme is accepted (201, got " + std::to_string(accepted.status) + ")");
    close(source);
}

static void the_repair_port_has_to_be_one_that_the_flow_does_not_use(const std::string &daemon)
{
    unsigned source_port = 0;
    const int source = udpSocket("127.0.0.1", source_port);
    const unsigned api_port = freePort();
    Daemon running(daemon, configuration(api_port, "  packetFec:\n    repairPort: " + std::to_string(FLOW_PORT) + "\n"), "same-port");
    const std::string url = base(api_port);
    waitForDaemon(url);
    const Reply reply = request("POST", url, packetSession("INACTIVE", source_port, 5678, fecInformation("urn:ietf:rmt:fec:encoding:1", 30)));
    check(reply.answered && reply.status == 400, "a repair port that is the port of the flow is refused (400, got " + std::to_string(reply.status) + ")");
    close(source);
}

static void options_that_cannot_be_used_stop_the_daemon(const std::string &daemon)
{
    const std::vector<std::pair<std::string, std::string>> bad = {
        {"  packetFec:\n    symbolSize: 0\n", "mbstf.packetFec.symbolSize"},
        {"  packetFec:\n    maxSourceBlockLength: 3\n", "mbstf.packetFec.maxSourceBlockLength"},
        {"  packetFec:\n    maxSourceBlockLength: 8192\n", "mbstf.packetFec.maxSourceBlockLength"},
        {"  packetFec:\n    sourceBlockMilliseconds: 0\n", "mbstf.packetFec.sourceBlockMilliseconds"},
        {"  packetFec:\n    repairPort: 70000\n", "mbstf.packetFec.repairPort"},
    };
    unsigned n = 0;
    for (const auto &entry : bad) {
        Daemon running(daemon, configuration(freePort(), entry.first), "bad-option-" + std::to_string(n++));
        check(running.waitForLog(entry.second, 10s), "the daemon refuses a bad value of " + entry.second + " (it says which)");
    }
}

static void a_session_with_the_mbms_fec_scheme_sends_source_and_repair_packets(const std::string &daemon)
{
    const unsigned count = 40;
    const Run r = run(daemon, "fec", OPTIONS, fecInformation("urn:ietf:rmt:fec:encoding:1", 50), count);
    check(r.created_status == 201, "a Packet Distribution Session with the MBMS FEC scheme is created (201, got " + std::to_string(r.created_status) + ")");
    check(r.listening, "the answer names the address that the ingest listens on");

    std::vector<std::vector<uint8_t>> sources, repairs;
    unsigned strange = 0;
    for (const auto &p : r.tunnel) {
        const Inner i = inner(p);
        if (!i.valid) { strange++; continue; }
        if (i.port == FLOW_PORT) sources.push_back(i.payload);
        else if (i.port == REPAIR_PORT) repairs.push_back(i.payload);
        else strange++;
    }
    check(strange == 0, "every packet of the tunnel is an IP packet with a UDP datagram to the port of the flow or to the repair port (" + std::to_string(strange) + " are not)");
    check(sources.size() == count, "all " + std::to_string(count) + " packets go on as FEC source packets (" + std::to_string(sources.size()) + ")");
    bool grown = true, intact = true;
    for (size_t n = 0; n < sources.size(); n++) {
        grown = grown && sources[n].size() == 204; // the 200 octets of the ADU and the Source FEC Payload ID of 4
        intact = intact && sources[n].size() >= 200 && std::equal(sources[n].begin(), sources[n].begin() + 200, adu(static_cast<unsigned>(n)).begin());
    }
    check(grown, "a source packet is its ADU followed by the Source FEC Payload ID of 4 octets, and the lengths of the headers are those of the packet");
    check(intact, "the ADU is unchanged at the start of the source packet");
    check(!repairs.empty(), "FEC repair packets are sent to the repair port 5100 (" + std::to_string(repairs.size()) + ")");

    // the repair symbols of each source block are the overhead of 50 per cent of its source symbols (rounded up)
    std::map<unsigned, unsigned> source_symbols, repair_symbols;
    bool whole_symbols = true;
    for (const auto &p : repairs) {
        if (p.size() < 6 || (p.size() - 6) % 256 != 0) { whole_symbols = false; continue; }
        const unsigned sbn = (static_cast<unsigned>(p[0]) << 8) | p[1];
        source_symbols[sbn] = (static_cast<unsigned>(p[4]) << 8) | p[5];
        repair_symbols[sbn] += static_cast<unsigned>((p.size() - 6) / 256);
    }
    check(whole_symbols, "a repair packet is the Repair FEC Payload ID of 6 octets and whole repair symbols of the symbol size");
    unsigned covered = 0;
    bool overhead_ok = !source_symbols.empty();
    for (const auto &block : source_symbols) {
        covered += block.second;
        overhead_ok = overhead_ok && repair_symbols[block.first] == (block.second * 50 + 99) / 100;
    }
    check(covered == count, "the source blocks that the repair packets name hold the " + std::to_string(count) + " ADUs, one symbol each (" + std::to_string(covered) + ")");
    check(overhead_ok, "each source block has repair symbols of 50 per cent of its source symbols, rounded up");

    // lose some source packets and recover them
    const LibFlute::PacketFec::Oti oti{256, 200};
    LibFlute::PacketFec::Decoder decoder(oti);
    const std::set<size_t> lost = {3, 17, 18, 31};
    std::vector<LibFlute::PacketFec::Decoder::Recovered> recovered;
    for (size_t n = 0; n < sources.size(); n++) {
        if (lost.count(n)) continue;
        for (auto &adu_back : decoder.add_source_packet(0, sources[n].data(), sources[n].size())) recovered.push_back(std::move(adu_back));
    }
    for (const auto &p : repairs) {
        for (auto &adu_back : decoder.add_repair_packet(p.data(), p.size())) recovered.push_back(std::move(adu_back));
    }
    unsigned matched = 0;
    for (size_t n : lost) {
        for (const auto &back : recovered) if (back.payload == adu(static_cast<unsigned>(n))) { matched++; break; }
    }
    check(matched == lost.size(), "the source packets that were lost are recovered from the repair packets (" + std::to_string(matched) + " of " + std::to_string(lost.size()) + ")");
}

int main(int argc, char **argv)
{
    if (argc < 2) { std::printf("usage: %s <path of open5gs-mbstfd>\n", argv[0]); return 2; }
    const std::string daemon(argv[1]);
    char dir[] = "/tmp/mbstf-packet-fec-XXXXXX";
    if (!mkdtemp(dir)) { std::printf("mkdtemp failed\n"); return 2; }
    g_dir = dir;
    curl_global_init(CURL_GLOBAL_DEFAULT);

    a_scheme_that_is_not_the_mbms_fec_scheme_is_refused(daemon);
    the_repair_port_has_to_be_one_that_the_flow_does_not_use(daemon);
    options_that_cannot_be_used_stop_the_daemon(daemon);
    a_session_without_fecInformation_is_sent_as_it_is(daemon);
    a_session_with_the_mbms_fec_scheme_sends_source_and_repair_packets(daemon);

    curl_global_cleanup();
    std::filesystem::remove_all(g_dir);
    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
