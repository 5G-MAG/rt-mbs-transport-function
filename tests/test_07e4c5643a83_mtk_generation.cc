/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: the MTK that the MBSTF makes and gives to the MBSF, test of the daemon
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Case 07e4c5643a83 (the MBSTF and the MTK), TS 33.501 clause W.4.1.2: starts the real open5gs-mbstfd (its path is the first argument) with mbstf.objectProtection that gives the MSK and not the
 * MTK. The MBSTF makes the MTK, and the MBSF that has the MSK reads it from the MIKEY message that the in-band carrier of the Distribution Session gives (GET .../in-band-metadata, the media type
 * application/mikey). The message is read with the reader of MikeyTestSupport.hh (made from RFC 3830 and RFC 4563, sharing nothing with the MBSTF): it opens with the MSK and the MIKEY-RAND, gives the
 * MTK and the identifiers of the settings, and the MTK in it is the one that protects the objects: the DCF of a pushed object opens with the keys that the test derives from it (the key derivation of MIKEY for the keys of a TGK,
 * with its own PRF) and the signature verifies. The MBSF can send the message to the UEs by giving it back to the carrier (POST), where it is sent in clear.
 *
 * TS 33.501 V19.7.0 clause W.4.1.2: "Upon receiving the MSK from the MBSF, the MBSTF generates the MTK and its key ID for the MBS traffic protection."
 *
 * TS 33.501 V19.7.0 clause W.4.1.2: "The MBSTF shall also provide the new MTK and its key ID to the MBSF."
 *
 * TS 26.502 V19.6.0 clause 4.3.4A: "Interactions and procedures between these three functions are not defined in the present document."
 *
 * TS 33.246 V19.0.0 clause 6.3.3.2.1: "The mime-type of the object carrying the MIKEY message shall be the IANA-registered type for MIKEY."
 *
 * The interface by which the MBSTF gives the MTK to the MBSF is not defined, so the smallest option is taken: the carrier that the MBSF already calls to have a MIKEY message sent can be read, and
 * what it gives is the message that the MBSTF made, in which the MBSF (which has the MSK) finds the MTK and the key identifier. A message is the one with the counter 1: the MBSTF makes one
 * MTK, at start, and without mbstf.objectProtection.mtkLifetime does not renew it.
 */

#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <arpa/inet.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <map>
#include <optional>
#include <regex>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include "ApiDaemonSupport.hh"
#include "MikeyTestSupport.hh"

using namespace apitest;
using Bytes = std::vector<uint8_t>;

static const char *const KEYS = "  objectProtection:\n"
                                "    keyDomainId: 130062\n"
                                "    mskId: 00010002\n"
                                "    mtkId: 7\n"
                                "    mikeyRand: 909192939495969798999a9b9c9d9e9f\n";
static const char *const GENERATED = "    msk: 202122232425262728292a2b2c2d2e2f\n";
static const char *const STATIC_MTK = "    mtk: 000102030405060708090a0b0c0d0e0f\n    csbId: 16909060\n";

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

struct Packet {
    uint32_t toi = 0;
    std::optional<uint32_t> fdtInstance;   // EXT_FDT, RFC 3926 clause 3.4.1
    uint16_t sbn = 0, esi = 0;
    Bytes payload;
};

/* RFC 3451 clause 5.1: the header length and field widths needed to reach TOI, the header extensions and the FEC Payload ID (4 octets, RFC 5445 and RFC 5053 alike). */
static std::optional<Packet> parsePacket(const Bytes &d)
{
    const size_t n = d.size();
    if (n < 20 + 8 + 4) return std::nullopt;
    const size_t ip = (d[0] & 0x0f) * 4;
    if (n < ip + 8 + 4) return std::nullopt;
    const uint8_t *p = d.data() + ip + 8;
    const size_t len = n - ip - 8;
    const unsigned C = (p[0] >> 2) & 0x3, S = (p[1] >> 7) & 0x1, O = (p[1] >> 5) & 0x3, H = (p[1] >> 4) & 0x1;
    const size_t hdr = p[2] * 4u;
    if (hdr > len || len < hdr + 4) return std::nullopt;
    size_t off = 4 + 4 * (C + 1);
    off += 4 * S + 2 * H;
    const size_t toi_len = 4 * O + 2 * H;
    Packet out;
    for (size_t i = 0; i < toi_len; ++i) out.toi = (out.toi << 8) | p[off + i];
    off += toi_len;
    while (off + 4 <= hdr) {
        const uint8_t het = p[off];
        const size_t ext = het >= 128 ? 4 : p[off + 1] * 4u;
        if (ext == 0) break;
        if (het == 192) out.fdtInstance = ((p[off + 1] & 0x0f) << 16) | (p[off + 2] << 8) | p[off + 3];
        off += ext;
    }
    out.sbn = static_cast<uint16_t>((p[hdr] << 8) | p[hdr + 1]);
    out.esi = static_cast<uint16_t>((p[hdr + 2] << 8) | p[hdr + 3]);
    out.payload.assign(p + hdr + 4, p + len);
    return out;
}

/* The datagrams that arrive at the socket until nothing has come for the time given. */
static std::vector<Packet> receive(int fd, std::chrono::milliseconds quiet)
{
    std::vector<Packet> packets;
    for (;;) {
        struct pollfd p = {fd, POLLIN, 0};
        if (poll(&p, 1, static_cast<int>(quiet.count())) <= 0) break;
        Bytes buffer(65536);
        const ssize_t got = recv(fd, buffer.data(), buffer.size(), 0);
        if (got <= 0) break;
        buffer.resize(static_cast<size_t>(got));
        if (auto packet = parsePacket(buffer)) packets.push_back(*packet);
    }
    return packets;
}

/* The objects of the packets: the octets of each TOI, by the source block and symbol, and for TOI 0 of each FDT Instance. */
struct Objects {
    std::map<uint32_t, Bytes> byToi;        // for TOI above zero, the last copy complete in the capture
    std::map<uint32_t, Bytes> fdtInstances; // by FDT Instance ID
};
static Objects assemble(const std::vector<Packet> &packets)
{
    std::map<uint32_t, std::map<std::pair<uint16_t, uint16_t>, Bytes>> objects;
    std::map<uint32_t, std::map<std::pair<uint16_t, uint16_t>, Bytes>> fdts;
    for (const auto &p : packets) {
        if (p.toi == 0 && p.fdtInstance) fdts[*p.fdtInstance][{p.sbn, p.esi}] = p.payload;
        else if (p.toi != 0) objects[p.toi][{p.sbn, p.esi}] = p.payload;
    }
    Objects out;
    for (const auto &o : objects) { Bytes all; for (const auto &s : o.second) all.insert(all.end(), s.second.begin(), s.second.end()); out.byToi[o.first] = all; }
    for (const auto &o : fdts) { Bytes all; for (const auto &s : o.second) all.insert(all.end(), s.second.begin(), s.second.end()); out.fdtInstances[o.first] = all; }
    return out;
}

static uint64_t be(const Bytes &b, size_t at, size_t n) { uint64_t v = 0; for (size_t i = 0; i < n; i++) v = (v << 8) | b.at(at + i); return v; }

/* A DCF opened by the test: whether it is one whose signature verifies, and what it holds. */
struct Opened {
    bool isDcf = false;
    bool signatureVerifies = false;
    uint32_t minorVersion = 0;
    std::string contentType;
    std::string plain;
    Bytes extendedHeaders;
};
static Opened open(const Bytes &dcf, const Bytes &ENCRYPTION_KEY, const Bytes &AUTHENTICATION_KEY)
{
    Opened o;
    try {
        if (dcf.size() < 60 || std::string(dcf.begin() + 4, dcf.begin() + 8) != "ftyp" || std::string(dcf.begin() + 8, dcf.begin() + 12) != "odcf") return o;
        o.isDcf = true;
        o.minorVersion = static_cast<uint32_t>(be(dcf, 12, 4));
        const size_t odrm_end = 20 + be(dcf, 28, 8);
        const size_t odhe = 40, odhe_size = be(dcf, odhe, 4), type_length = dcf.at(odhe + 12);
        o.contentType = std::string(dcf.begin() + odhe + 13, dcf.begin() + odhe + 13 + type_length);
        const size_t ohdr = odhe + 13 + type_length, ohdr_size = be(dcf, ohdr, 4);
        const size_t content_id_length = be(dcf, ohdr + 22, 2), issuer_length = be(dcf, ohdr + 24, 2), textual_length = be(dcf, ohdr + 26, 2);
        const size_t ext_at = ohdr + 28 + content_id_length + issuer_length + textual_length;
        o.extendedHeaders.assign(dcf.begin() + ext_at, dcf.begin() + ohdr + ohdr_size);
        const size_t odda = odhe + odhe_size, data_length = be(dcf, odda + 20, 8), data = odda + 28;
        const uint64_t plaintext_length = be(dcf, ohdr + 14, 8);
        /* the signature: odfs in the mdri that follows the container */
        const size_t mdri = odrm_end;
        const size_t odfs = mdri + 8;
        Bytes signature(dcf.begin() + odfs + 13, dcf.begin() + mdri + be(dcf, mdri, 4));
        Bytes expected(20);
        unsigned int length = 0;
        HMAC(EVP_sha1(), AUTHENTICATION_KEY.data(), static_cast<int>(AUTHENTICATION_KEY.size()), dcf.data(), odrm_end, expected.data(), &length);
        o.signatureVerifies = dcf.at(odfs + 12) == 1 && signature == expected;
        EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
        Bytes plain(data_length, 0);
        int a = 0, b = 0;
        const bool ok = EVP_DecryptInit_ex(ctx, EVP_aes_128_cbc(), nullptr, ENCRYPTION_KEY.data(), dcf.data() + data) == 1 &&
                        EVP_DecryptUpdate(ctx, plain.data(), &a, dcf.data() + data + 16, static_cast<int>(data_length - 16)) == 1 &&
                        EVP_DecryptFinal_ex(ctx, plain.data() + a, &b) == 1;
        EVP_CIPHER_CTX_free(ctx);
        if (ok && static_cast<uint64_t>(a + b) == plaintext_length) o.plain.assign(plain.begin(), plain.begin() + a + b);
        else o.signatureVerifies = false;
    } catch (const std::exception &) {
        o.isDcf = false;
    }
    return o;
}

static std::string asText(const Bytes &b) { return std::string(b.begin(), b.end()); }
static bool has(const std::string &haystack, const std::string &needle) { return haystack.find(needle) != std::string::npos; }

static std::string objectSession(const std::string &id, unsigned tunnel_port)
{
    return R"({"distSession": {"distSessionId": ")" + id + R"(", "distSessionState": "ACTIVE",
        "mbUpfTunAddr": {"ipv4Addr": "127.0.0.7", "portNumber": )" + std::to_string(tunnel_port) + R"(}, "mbr": "10 Mbps",
        "upTrafficFlowInfo": {"transportSessionId": 1001, "srcIpAddr": {"ipv4Addr": "127.0.0.7"},
                              "destIpAddr": {"ipv4Addr": "232.0.0.1"}, "portNumber": 5000},
        "objDistributionData": {"objDistributionOperatingMode": "SINGLE", "objAcquisitionMethod": "PUSH",
                                "objDistributionBaseUrl": "http://127.0.0.2/"}}})";
}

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
        std::this_thread::sleep_for(300ms);
    }
    return false;
}

/* A session of the daemon: the datagrams of its FLUTE session after the object and then the metadata unit were given to it. */

static void drain(int fd, std::chrono::milliseconds quiet) { (void)receive(fd, quiet); }


static const std::string MIKEY_URL = "urn:3gpp:mbs:mtk-message";

int main(int argc, char **argv)
{
    if (argc < 2) { std::printf("usage: %s <path of open5gs-mbstfd>\n", argv[0]); return 2; }
    const std::string daemon_path(argv[1]);
    if (!makeTestDirectory("/tmp/mbstf-mtk-XXXXXX")) { std::printf("mkdtemp failed\n"); return 2; }
    curl_global_init(CURL_GLOBAL_DEFAULT);

    const Bytes msk = miketest::Bytes{0x20,0x21,0x22,0x23,0x24,0x25,0x26,0x27,0x28,0x29,0x2a,0x2b,0x2c,0x2d,0x2e,0x2f};
    const Bytes rand = {0x90,0x91,0x92,0x93,0x94,0x95,0x96,0x97,0x98,0x99,0x9a,0x9b,0x9c,0x9d,0x9e,0x9f};
    const std::string body = "The object that is pushed to the MBSTF, a text of some length so that there is something to encrypt: 0123456789.";
    const std::string sdp = "v=0\r\no=- 1 1 IN IP4 127.0.0.7\r\ns=MBS Distribution Session\r\nt=3900000000 3900003600\r\nm=application 5000 FLUTE/UDP 0\r\n";

    /* the MTK that the MBSTF makes */
    {
        unsigned tunnel_port = 0;
        const int tunnel = udpSocket("127.0.0.7", tunnel_port);
        const unsigned api_port = freePort();
        Daemon running(daemon_path, configuration(api_port, std::string(KEYS) + GENERATED), "generated");
        const std::string url = base(api_port);
        waitForDaemon(url);
        const std::string id = "22222222-2222-4222-8222-222222222222";
        const Reply made = request("POST", url, objectSession(id, tunnel_port));
        std::smatch ingest;
        const bool have_ingest = made.status == 201 && std::regex_search(made.body, ingest, std::regex(R"re("objIngestBaseUrl":\s*"([^"]+)")re"));
        check(have_ingest, "an ACTIVE Distribution Session of the Object Distribution Method is created");
        check(waitForState(url, id, "ACTIVE", 30s), "and is ACTIVE");

        const Reply mikey = request("GET", url + "/" + id + "/in-band-metadata");
        check(mikey.answered && mikey.status == 200, "the carrier gives the MIKEY message of the MTK (200, got " + std::to_string(mikey.status) + ")");
        check(mikey.header("content-type") == "application/mikey", "typed application/mikey, the media type that IANA registered for MIKEY (got \"" + mikey.header("content-type") + "\")");
        check(mikey.header("content-location") == MIKEY_URL, "with the Content-Location that it has in the FLUTE session (got \"" + mikey.header("content-location") + "\")");
        const Bytes message(mikey.body.begin(), mikey.body.end());
        const auto d = miketest::decode(message, msk, rand);
        check(d.ok, "the message opens with the MSK and the MIKEY-RAND of the settings (" + d.why + ")");
        check(d.ok && d.keyDomainId == Bytes({0x13, 0x00, 0x62}) && d.mskId == 0x00010002 && d.mtkId == 7, "it names the Key Domain ID, the MSK ID and the MTK ID of the settings");
        check(d.ok && d.keyType == 0 && d.key.size() == 16 && !d.salt && d.counter == 1, "the key is a TGK of 16 octets, with no salt, for the download service, and the counter is 1");
        const Reply again = request("GET", url + "/" + id + "/in-band-metadata");
        check(again.status == 200 && again.body == mikey.body, "a second GET gives the same message: the MTK is made once, at start");

        /* the MTK in the message is the one that protects the objects */
        if (d.ok && have_ingest) {
            auto label = [&](uint32_t constant) {
                Bytes l = miketest::be32(constant);
                l.push_back(0x00);   // cs_id
                const Bytes csb = miketest::be32(d.csbId);
                l.insert(l.end(), csb.begin(), csb.end());
                l.insert(l.end(), rand.begin(), rand.end());
                return l;
            };
            const Bytes encryption = miketest::prf(d.key, label(0x15798CEF), 16), authentication = miketest::prf(d.key, label(0x1B5C7973), 20);
            drain(tunnel, 300ms);
            const Reply pushed = request("PUT", std::string(ingest[1]) + "payload.txt", body, {}, "text/plain", false);
            check(pushed.answered && pushed.status == 200, "an object is pushed");
            std::vector<Packet> packets;
            const Reply sent = request("POST", url + "/" + id + "/in-band-metadata", mikey.body, {"Content-Location: " + MIKEY_URL}, "application/mikey");
            check(sent.answered && sent.status == 204, "the MBSF gives the message back to the carrier to have it sent to the UEs (204, got " + std::to_string(sent.status) + ")");
            for (int rounds = 0; rounds < 3; rounds++) {
                const auto some = receive(tunnel, 2s);
                packets.insert(packets.end(), some.begin(), some.end());
            }
            const Objects objects = assemble(packets);
            bool object_opens = false, mikey_clear = false, fdt_opens = false;
            std::string object_text;
            for (const auto &o : objects.byToi) {
                const Opened opened = open(o.second, encryption, authentication);
                if (opened.isDcf && opened.signatureVerifies) { object_opens = true; object_text = opened.plain; }
                if (o.second == message) mikey_clear = true;
            }
            for (const auto &f : objects.fdtInstances) {
                const Opened opened = open(f.second, encryption, authentication);
                if (opened.isDcf && opened.signatureVerifies && has(opened.plain, "Content-Location=\"" + MIKEY_URL + "\"") && has(opened.plain, "Content-Type=\"application/mikey\"")) fdt_opens = true;
            }
            check(object_opens && object_text == body, "the object is a DCF that opens, and its signature verifies, with the keys that the key derivation of MIKEY gives for the MTK of the message: it is the MTK in use");
            check(mikey_clear, "the message that the carrier sent is in the FLUTE session as it was given, in clear");
            check(fdt_opens, "and the FDT Instance, which is a DCF under the same MTK, describes it as application/mikey under its Content-Location");
        }
        close(tunnel);
    }

    /* an MTK that the operator gives is not the MBSTF's to give */
    {
        unsigned tunnel_port = 0;
        const int tunnel = udpSocket("127.0.0.7", tunnel_port);
        const unsigned api_port = freePort();
        Daemon running(daemon_path, configuration(api_port, std::string(KEYS) + STATIC_MTK), "static");
        const std::string url = base(api_port);
        waitForDaemon(url);
        const std::string id = "22222222-2222-4222-8222-222222222222";
        request("POST", url, objectSession(id, tunnel_port));
        waitForState(url, id, "ACTIVE", 30s);
        const Reply mikey = request("GET", url + "/" + id + "/in-band-metadata");
        check(mikey.answered && mikey.status == 404, "with the MTK of the operator the carrier has no message to give (404, got " + std::to_string(mikey.status) + ")");
        const Reply wrong = request("DELETE", url + "/" + id + "/in-band-metadata");
        check(wrong.answered && wrong.status == 405 && wrong.header("allow") == "GET, POST", "a method other than GET and POST: 405 with Allow: GET, POST (got " + std::to_string(wrong.status) + ", \"" + wrong.header("allow") + "\")");
        close(tunnel);
    }

    /* what is wrong in the settings stops the daemon */
    {
        struct Bad { const char *name; std::string settings; const char *setting; };
        const std::vector<Bad> bad = {
            {"both", std::string(KEYS) + GENERATED + STATIC_MTK, "msk"},
            {"neither", std::string(KEYS), "msk"},
            {"short MSK", std::string(KEYS) + "    msk: 2021\n", "msk"},
            {"short salt", std::string(KEYS) + GENERATED + "    salt: 8081\n", "salt"},
            {"rate zero", std::string(KEYS) + GENERATED + "    srtpRocRate: 0\n", "srtpRocRate"},
        };
        for (const auto &b : bad) {
            Daemon d(daemon_path, configuration(freePort(), b.settings), std::string("bad-") + b.name);
            check(d.stoppedWithin(10s), std::string("objectProtection with ") + b.name + ": the daemon does not start");
            check(has(d.log(), b.setting), std::string("the log names ") + b.setting);
        }
    }

    curl_global_cleanup();
    std::filesystem::remove_all(g_dir);
    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
