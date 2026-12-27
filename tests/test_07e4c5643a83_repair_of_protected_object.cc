/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: what the MBS AS hosts of an object that is sent protected with the MTK, unit test
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Case 07e4c5643a83 (the MBSTF protects the objects of a Distribution Session with the MTK), the repair half: the MBS AS hosts for repair the octets that the FLUTE session carries,
 * so that a byte range that a client asks for is a range of the object that it lost a part of. With the MTK of mbstf.objectProtection set that is the DCF of the object. Covers
 * repairObjectOf() and objectprotection::sendForm() without the daemon: test_07e4c5643a83_object_protection.cc starts one.
 *
 * TS 26.517 V19.3.0 clause 6.2.4.4: "In this case, the GZipped [41] version of the repair object shall be hosted on the MBS AS."
 *
 * That is the clause's own case of the rule that the MBS AS hosts what the FDT entry describes, the file as the session sends it (the gzipped form for an entry with the content encoding gzip,
 * the DCF for an entry of a protected session). What the session carries is the DCF, which TS 33.246 V19.0.0 clause 6.6.3.2 has protect the download data: “When it is required to protect MBMS download data, OMA DRM V2.0 DCF as defined in OMA DRM V2.0 DCF [15] shall be used.”
 * The keys are those of the known answers of the test of rt-libflute, test_07e4c5643a83_mbms_download_protection.cpp.
 */

#include <openssl/evp.h>

#include <chrono>
#include <cstdio>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <File.h>
#include <Transmitter.h>

#include "common.hh"
#include "ObjectProtection.hh"
#include "ObjectStore.hh"
#include "RepairRetention.hh"

using namespace com::fiveg_mag::ref_tools::mbstf;
using FD = LibFlute::Transmitter::FileDescription;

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

static const std::chrono::system_clock::time_point MODIFIED{std::chrono::seconds{1700000000}};
static const std::vector<uint8_t> ENCRYPTION_KEY = {0x2d, 0xe5, 0x1d, 0x3f, 0x42, 0x21, 0xc6, 0x6b, 0x36, 0x56, 0x6c, 0x38, 0xc9, 0xf3, 0xa3, 0x28};

static std::shared_ptr<LibFlute::MbmsDownloadProtection> protection()
{
    LibFlute::MbmsDownloadProtection::Mtk mtk;
    mtk.key_domain_id = {0x13, 0x00, 0x62};
    mtk.msk_id = 0x00010002;
    mtk.mtk_id = 7;
    for (int i = 0; i < 16; i++) mtk.key.push_back(static_cast<uint8_t>(i));
    mtk.csb_id = 0x01020304;
    mtk.rand = std::vector<uint8_t>(16, 0xaa);
    return std::make_shared<LibFlute::MbmsDownloadProtection>(mtk);
}

/* A stored object of 2000 octets whose FDT entry has the given location. */
static std::shared_ptr<ObjectStore::Object> stored(const std::string &location)
{
    ObjectStore::ObjectData data(2000);
    for (size_t i = 0; i < data.size(); i++) data[i] = static_cast<unsigned char>(i % 251);
    ObjectStore::Metadata metadata("1", "video/mp4", location, location, "acq", MODIFIED, std::nullopt, std::nullopt);
    auto object = std::make_shared<ObjectStore::Object>(std::move(data), std::move(metadata));
    object->second.fluteFileDescription(new FD(location, object->first));
    return object;
}

/* The octets that the DCF holds, decrypted with OpenSSL under the encryption key of the MTK; empty when they do not decrypt. */
static std::vector<unsigned char> decrypted(const std::vector<unsigned char> &dcf)
{
    auto be = [&](size_t at, size_t n) { uint64_t v = 0; for (size_t i = 0; i < n; i++) v = (v << 8) | dcf.at(at + i); return v; };
    const size_t odhe = 40, type_length = dcf.at(odhe + 12), odda = odhe + be(odhe, 4), length = be(odda + 20, 8), data = odda + 28;
    if (type_length == 0 || data + length > dcf.size() || length < 32) return {};
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    std::vector<unsigned char> plain(length);
    int a = 0, b = 0;
    const bool ok = EVP_DecryptInit_ex(ctx, EVP_aes_128_cbc(), nullptr, ENCRYPTION_KEY.data(), dcf.data() + data) == 1 &&
                    EVP_DecryptUpdate(ctx, plain.data(), &a, dcf.data() + data + 16, static_cast<int>(length - 16)) == 1 &&
                    EVP_DecryptFinal_ex(ctx, plain.data() + a, &b) == 1;
    EVP_CIPHER_CTX_free(ctx);
    if (!ok) return {};
    plain.resize(static_cast<size_t>(a + b));
    return plain;
}

int main()
{
    const std::string location = "http://distribution.example/media/segment-1.mp4";

    /* the objects are not protected: the repair copy is the object */
    {
        objectprotection::configure(nullptr);
        const auto object = stored(location);
        const auto retained = repairObjectOf(object);
        check(retained.has_value() && retained->object.data && *retained->object.data == object->first, "without mbstf.objectProtection the MBS AS hosts the object");
        check(retained && retained->object.mediaType == "video/mp4", "with its own media type");
    }

    /* the objects are protected: the repair copy is what the session carries */
    {
        objectprotection::configure(protection());
        const auto object = stored(location);
        const auto retained = repairObjectOf(object);
        check(retained.has_value() && retained->object.data, "with the MTK set the MBS AS hosts the object");
        if (retained && retained->object.data) {
            const auto &hosted = *retained->object.data;
            check(retained->object.mediaType == "application/vnd.oma.drm.dcf", "typed as a DCF, which is what the FLUTE file is (got \"" + retained->object.mediaType + "\")");
            check(hosted.size() > object->first.size() + 16 && hosted.size() > 20 && std::string(hosted.begin() + 4, hosted.begin() + 8) == "ftyp" && std::string(hosted.begin() + 8, hosted.begin() + 12) == "odcf",
                  "the octets are a DCF, longer than the object");
            check(decrypted(hosted) == object->first, "that opens, with the keys of the MTK, to the object");
            const auto sent = objectprotection::sendForm(object);
            check(sent.data && *sent.data == hosted && sent.data.get() == retained->object.data.get(), "and are the octets that the packager puts in the FLUTE file, not another DCF of the same object");
            check(sent.mediaType == retained->object.mediaType, "with the media type of the FDT entry");
            const auto again = repairObjectOf(object);
            check(again && again->object.data.get() == retained->object.data.get(), "a second look at the object gives the same octets, so that byte ranges of the copy are those of what was sent");
            check(retained->path == "/media/segment-1.mp4" || retained->path.find("segment-1.mp4") != std::string::npos, "under the path of its location (" + retained->path + ")");
        }

        /* a metadata unit of the in-band carrier is sent as it is, and so hosted */
        const auto unit = stored("http://distribution.example/session.sdp");
        objectprotection::sendUnprotected(unit);
        const auto unit_retained = repairObjectOf(unit);
        check(unit_retained && *unit_retained->object.data == unit->first && unit_retained->object.mediaType == "video/mp4", "an object marked as one that is sent as it is, is hosted as it is");

        /* the settings that hold the protection are released */
        objectprotection::configure(nullptr);
    }

    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
