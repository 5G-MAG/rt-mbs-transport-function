/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: the objects of a Distribution Session protected with the MTK, test of the daemon
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Case 07e4c5643a83 (the MBSTF protects the objects of a Distribution Session with the MTK): starts the real open5gs-mbstfd (its path is the first argument) with
 * mbstf.objectProtection, gives it a Distribution Session of the Object Distribution Method whose MB-UPF tunnel ends at a socket of the test, pushes an object to it,
 * and takes the datagrams of the FLUTE session apart: the FDT Instance and the object are DCFs that open with OpenSSL and the keys that RFC 3830 clause 4.1.3 gives for
 * the MTK (made apart from the MBSTF, in Python), the signature of each is the HMAC-SHA1 of OMA-TS-DRM-DCF-V2_0-20060303-A clause 5.3, and what the object was is what comes
 * out. A metadata unit that the in-band carrier sends is not protected. Without the setting the objects go out as they are. A setting that is no MTK stops the daemon at start.
 *
 * TS 33.501 V19.7.0 clause W.4.2: "Clause 6.6.2 and clause 6.6.3 in TS 33.246 [102] apply to the protection of streaming data and protection of download data, respectively."
 *
 * TS 33.246 V19.0.0 clause 6.6.3.2: "When it is required to protect MBMS download data, OMA DRM V2.0 DCF as defined in OMA DRM V2.0 DCF [15] shall be used."
 *
 * TS 33.246 V19.0.0 clause 6.6.3.2: "If the MBMS download data requires protection, see 6.3.2.1A, then the FDT of the FLUTE protocol shall be integrity protectedby wrapping the FDT in a DCF of its own."
 *
 * TS 26.346 V19.3.0 clause 5.7: "In this case each object is protected using the Protection of Download Data as described in [20]."
 *
 * TS 33.246 V19.0.0 clause 6.3.2.1A: "NOTE 2: The MBMS User Service announcements are not protected when sent over MBMS bearer."
 *
 * TS 33.246 V19.0.0 clause 6.6.3.2: "KeyIssuerPresent set to 1 if KeyIssuerURL is provided (the DCF RightsIssuerURL field is not used)"
 *
 * TS 33.246 V19.0.0 clause 6.6.3.2: "KeyID is the base64 encoded concatenation (Key Domain ID || MSK ID || MTK ID)."
 *
 * The MTK and what goes with it, and the keys that RFC 3830 clause 4.1.3 gives for it, are those of the known answers of rt-libflute's test_07e4c5643a83_mbms_download_protection.cpp.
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

using namespace apitest;
using Bytes = std::vector<uint8_t>;

static const Bytes ENCRYPTION_KEY = {0x2d, 0xe5, 0x1d, 0x3f, 0x42, 0x21, 0xc6, 0x6b, 0x36, 0x56, 0x6c, 0x38, 0xc9, 0xf3, 0xa3, 0x28};
static const Bytes AUTHENTICATION_KEY = {0x13, 0xce, 0x78, 0x2f, 0x4e, 0x60, 0x98, 0xec, 0x38, 0xeb, 0xda, 0x18, 0x09, 0xf3, 0x3c, 0xfa, 0xf4, 0x89, 0x09, 0xf0};

static const char *const PROTECTION = "  objectProtection:\n"
                                      "    keyDomainId: 130062\n"
                                      "    mskId: 00010002\n"
                                      "    mtkId: 7\n"
                                      "    mtk: 000102030405060708090a0b0c0d0e0f\n"
                                      "    csbId: 16909060\n"
                                      "    mikeyRand: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n";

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
static Opened open(const Bytes &dcf)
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

/* The OMABCASTKeyInfoBox that the DCFs of the MTK of PROTECTION have, laid out by hand from clause 13.1.1 of OMA-TS-DRM_XBS-V1_0-20090212-A: size, obki, version and flags, one key info, the flags
 * (KeyIssuerPresent in the most significant bit), KeyIDType 0x02 (3GPP MBMS), the length of the KeyID and the KeyID, which is the base64 of Key Domain ID || MSK ID || MTK ID
 * (13 00 62 || 00 01 00 02 || 00 07), and the KeyIssuerURL with its 16 bit length when there is one. */
static Bytes keyInfoBox(const std::string &issuer)
{
    const std::string key_id = "EwBiAAEAAgAH";
    Bytes content = {0x01, static_cast<uint8_t>(issuer.empty() ? 0x00 : 0x80), 0x02, static_cast<uint8_t>(key_id.size())};
    content.insert(content.end(), key_id.begin(), key_id.end());
    if (!issuer.empty()) {
        content.push_back(static_cast<uint8_t>(issuer.size() >> 8));
        content.push_back(static_cast<uint8_t>(issuer.size()));
        content.insert(content.end(), issuer.begin(), issuer.end());
    }
    const uint32_t size = static_cast<uint32_t>(8 + 4 + content.size());
    Bytes box = {static_cast<uint8_t>(size >> 24), static_cast<uint8_t>(size >> 16), static_cast<uint8_t>(size >> 8), static_cast<uint8_t>(size), 'o', 'b', 'k', 'i', 0, 0, 0, 0};
    box.insert(box.end(), content.begin(), content.end());
    return box;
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
struct Run {
    bool up = false;
    bool pushed = false;
    bool metadataSent = false;
    Objects objects;
};
static Run run(const std::string &daemon_path, const std::string &settings, const std::string &name, const std::string &body, const std::string &content_type, const std::string &sdp)
{
    Run result;
    unsigned tunnel_port = 0;
    const int tunnel = udpSocket("127.0.0.7", tunnel_port);
    const unsigned api_port = freePort();
    Daemon running(daemon_path, configuration(api_port, settings), name);
    const std::string url = base(api_port);
    waitForDaemon(url);
    const std::string id = "22222222-2222-4222-8222-222222222222";
    const Reply made = request("POST", url, objectSession(id, tunnel_port));
    std::smatch ingest;
    if (made.status != 201 || !std::regex_search(made.body, ingest, std::regex(R"re("objIngestBaseUrl":\s*"([^"]+)")re"))) { close(tunnel); return result; }
    result.up = waitForState(url, id, "ACTIVE", 30s);
    if (!result.up) { close(tunnel); return result; }
    const Reply pushed = request("PUT", std::string(ingest[1]) + "payload.txt", body, {}, content_type, false);
    result.pushed = pushed.answered && pushed.status == 200;
    const Reply sent = request("POST", url + "/" + id + "/in-band-metadata", sdp, {"Content-Location: http://mbs.example/sessions/42/session.sdp"}, "application/sdp");
    result.metadataSent = sent.answered && sent.status == 204;
    std::vector<Packet> packets;
    for (int rounds = 0; rounds < 3; rounds++) {
        const auto some = receive(tunnel, 2s);
        packets.insert(packets.end(), some.begin(), some.end());
    }
    result.objects = assemble(packets);
    close(tunnel);
    return result;
}

int main(int argc, char **argv)
{
    if (argc < 2) { std::printf("usage: %s <path of open5gs-mbstfd>\n", argv[0]); return 2; }
    const std::string daemon_path(argv[1]);
    if (!makeTestDirectory("/tmp/mbstf-protection-XXXXXX")) { std::printf("mkdtemp failed\n"); return 2; }
    curl_global_init(CURL_GLOBAL_DEFAULT);

    const std::string body = "The object that is pushed to the MBSTF, a text of some length so that there is something to encrypt: 0123456789.";
    const std::string sdp = "v=0\r\no=- 1 1 IN IP4 127.0.0.7\r\ns=MBS Distribution Session\r\nt=3900000000 3900003600\r\nm=application 5000 FLUTE/UDP 0\r\n";

    /* with the MTK set */
    {
        const Run r = run(daemon_path, PROTECTION, "protected", body, "text/plain", sdp);
        check(r.up && r.pushed && r.metadataSent, "an ACTIVE Distribution Session takes an object that is pushed and a metadata unit of the in-band carrier");
        check(!r.objects.fdtInstances.empty(), "FDT Instances of the FLUTE session were captured");
        bool fdt_opens = false, fdt_describes = false;
        std::string fdt_text, all_fdt_text;
        for (const auto &instance : r.objects.fdtInstances) {
            const Opened o = open(instance.second);
            if (!o.isDcf) { check(false, "the FDT Instance " + std::to_string(instance.first) + " is a DCF"); continue; }
            if (!o.signatureVerifies) continue;   /* a capture that began or ended in the middle of an instance */
            fdt_opens = true;
            all_fdt_text += o.plain;
            check(o.minorVersion == 2, "the FDT Instance is in a DCF of minor version 2 (got " + std::to_string(o.minorVersion) + ")");
            check(o.contentType == "application/xml", "the DCF of the FDT Instance says that it holds XML (got \"" + o.contentType + "\")");
            if (has(o.plain, "payload.txt")) { fdt_describes = true; fdt_text = o.plain; }
        }
        check(fdt_opens, "an FDT Instance is a DCF that opens with the keys of the MTK and whose signature verifies");
        check(fdt_describes, "and the FDT Instance that opens describes the object that was pushed");
        check(has(fdt_text, "Content-Location=\"http://127.0.0.2/payload.txt\""), "with its Content-Location");
        check(has(fdt_text, "Content-Type=\"application/vnd.oma.drm.dcf\""), "and the media type of a DCF, which is what the file is");
        check(has(all_fdt_text, "Content-Location=\"http://mbs.example/sessions/42/session.sdp\"") && has(all_fdt_text, "Content-Type=\"application/sdp\""), "the metadata unit is described, in an FDT Instance that is a DCF too, with its own media type and not as a DCF");

        std::string object_text, sdp_text;
        bool object_opens = false;
        for (const auto &o : r.objects.byToi) {
            const Opened opened = open(o.second);
            if (opened.isDcf && opened.signatureVerifies) {
                object_opens = true;
                object_text = opened.plain;
                check(opened.minorVersion == 2 && opened.contentType == "text/plain", "the object is a DCF of minor version 2 that says what it holds (text/plain; got \"" + opened.contentType + "\")");
                check(opened.extendedHeaders == keyInfoBox(""), "the extended headers are the key info box of the MTK: KeyIDType 0x02 and the KeyID of Key Domain ID, MSK ID and MTK ID, no key issuer");
            } else if (has(asText(o.second), "v=0")) {
                sdp_text = asText(o.second);
            }
        }
        check(object_opens, "the object is a DCF that opens with the keys of the MTK and whose signature verifies");
        check(object_text == body, "and what comes out is the object that was pushed");
        bool leaked = false;
        for (const auto &o : r.objects.byToi) leaked = leaked || has(asText(o.second), "The object that is pushed");
        check(!leaked, "the plain text of the object is nowhere in the files of the session");
        check(sdp_text == sdp, "the metadata unit is sent as it is, not protected");
    }

    /* with the key issuer URL */
    {
        const std::string issuer_settings = std::string(PROTECTION) + "    keyIssuerUrl: https://mbssf.example/keys\n";
        const Run r = run(daemon_path, issuer_settings, "keyissuer", body, "text/plain", sdp);
        bool seen = false;
        for (const auto &o : r.objects.byToi) {
            const Opened opened = open(o.second);
            if (opened.isDcf && opened.signatureVerifies && opened.plain == body) seen = opened.extendedHeaders == keyInfoBox("https://mbssf.example/keys");
        }
        check(seen, "the key issuer URL of the settings is the KeyIssuerURL of the key info box of the DCF of the object, under the signature");
    }

    /* without the setting */
    {
        const Run r = run(daemon_path, "", "plain", body, "text/plain", sdp);
        check(r.up && r.pushed, "without mbstf.objectProtection an object is pushed to an ACTIVE Distribution Session");
        bool plain_object = false, plain_fdt = false;
        for (const auto &o : r.objects.byToi) plain_object = plain_object || asText(o.second) == body;
        for (const auto &f : r.objects.fdtInstances) plain_fdt = plain_fdt || (has(asText(f.second), "<?xml") && has(asText(f.second), "payload.txt") && has(asText(f.second), "Content-Type=\"text/plain\""));
        check(plain_object, "the object is sent as it is");
        check(plain_fdt, "and the FDT Instance is the XML, with the media type of the object");
    }

    /* what is no MTK stops the daemon */
    {
        struct Bad { const char *name; std::string settings; const char *setting; };
        const std::vector<Bad> bad = {
            {"short MTK", "  objectProtection:\n    keyDomainId: 130062\n    mskId: 00010002\n    mtkId: 7\n    mtk: 0001\n    csbId: 1\n    mikeyRand: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n", "mtk"},
            {"no MIKEY-RAND", "  objectProtection:\n    keyDomainId: 130062\n    mskId: 00010002\n    mtkId: 7\n    mtk: 000102030405060708090a0b0c0d0e0f\n    csbId: 1\n", "mikeyRand"},
            {"Key Group zero", "  objectProtection:\n    keyDomainId: 130062\n    mskId: 00000002\n    mtkId: 7\n    mtk: 000102030405060708090a0b0c0d0e0f\n    csbId: 1\n    mikeyRand: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n", "mskId"},
            {"not a mapping", "  objectProtection: yes\n", "objectProtection"},
        };
        for (const auto &b : bad) {
            Daemon d(daemon_path, configuration(freePort(), b.settings), std::string("bad-") + b.name);
            check(d.stoppedWithin(10s), std::string("objectProtection with a ") + b.name + ": the daemon does not start");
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
