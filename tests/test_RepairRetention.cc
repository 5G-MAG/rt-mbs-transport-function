/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: what the MBS AS hosts of a sent object, unit test
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Covers repairObjectOf(): the path an object is hosted under and the octets hosted, for an object sent as it is
 * (TS 26.517 V19.2.0 clause 6.2.4.4 and clause 10.2.3), and for one whose FDT entry has the content encoding gzip, which is hosted gzipped.
 */

#include <chrono>
#include <cstdio>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <algorithm>

#include <zlib.h>

#include <File.h>
#include <Transmitter.h>

#include "common.hh"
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

/* The octets that a gzip stream holds, empty when it is not one. */
static ObjectStore::ObjectData gunzip(const std::vector<unsigned char> &gz)
{
    z_stream zs{};
    if (inflateInit2(&zs, 15 | 16) != Z_OK) return {};
    ObjectStore::ObjectData out;
    zs.next_in = const_cast<Bytef *>(reinterpret_cast<const Bytef *>(gz.data()));
    zs.avail_in = static_cast<uInt>(gz.size());
    unsigned char chunk[4096];
    int status = Z_OK;
    while (status == Z_OK) {
        zs.next_out = chunk;
        zs.avail_out = sizeof(chunk);
        status = inflate(&zs, Z_NO_FLUSH);
        out.insert(out.end(), chunk, chunk + (sizeof(chunk) - zs.avail_out));
    }
    inflateEnd(&zs);
    return status == Z_STREAM_END ? out : ObjectStore::ObjectData();
}

/* A stored object of 2000 compressible octets whose FDT entry has the given location. */
static std::shared_ptr<ObjectStore::Object> stored(const std::string &location, const std::optional<std::string> &dist_base = std::nullopt, bool with_description = true)
{
    ObjectStore::ObjectData data(2000);
    for (size_t i = 0; i < data.size(); i++) data[i] = static_cast<unsigned char>(i % 7);
    ObjectStore::Metadata metadata("1", "video/mp4", location, location, "acq", MODIFIED, std::nullopt, dist_base);
    auto object = std::make_shared<ObjectStore::Object>(std::move(data), std::move(metadata));
    if (with_description) object->second.fluteFileDescription(new FD(location, object->first));
    return object;
}

int main(int argc, char *argv[])
{
    const std::optional<std::string> dist("https://dist.example/live/");

    /* An object sent as it is. */
    {
        auto o = stored("https://dist.example/live/seg/1.m4s", dist);
        o->second.fluteFileDescription()->set_etag("\"tag1\"");
        auto r = repairObjectOf(o);
        check(r && r->path == "/seg/1.m4s", "the distribution base URL is taken off the location");
        check(r && r->object.data.get() == &o->first && r->object.data->size() == 2000, "the octets are those of the object store, shared and not copied");
        check(r && r->object.entityTag == "\"tag1\"" && r->object.mediaType == "video/mp4" && r->object.lastModified == MODIFIED, "with the entity tag of the FDT entry, the media type and the modification time");
        auto q = repairObjectOf(stored("https://dist.example/live/a.mpd?x=1", dist));
        check(q && q->path == "/a.mpd", "the query part of the location is not part of the path");
        auto nobase = repairObjectOf(stored("https://dist.example/live/seg/1.m4s"));
        check(nobase && nobase->path == "/live/seg/1.m4s", "without a distribution base URL the scheme and authority are what is replaced");
    }

    /* The entity tag. */
    {
        auto o = stored("https://dist.example/live/seg/2.m4s", dist, false);
        o->second.entityTag(std::string("\"from-metadata\""));
        o->second.fluteFileDescription(new FD("https://dist.example/live/seg/2.m4s", o->first));  // the entry has no entity tag: the metadata setter ran before it existed
        auto fallback = repairObjectOf(o);
        check(fallback && fallback->object.entityTag == "\"from-metadata\"", "an object whose FDT entry has no entity tag falls back on the metadata's");
        auto none = stored("https://dist.example/live/seg/3.m4s", dist);
        check(repairObjectOf(none) && repairObjectOf(none)->object.entityTag.empty(), "an object with no entity tag anywhere is hosted without one");
    }

    /* An object whose FDT entry has a gzip content encoding: case b3e0d434101e of board card 300.
     *
     * TS 26.517 V19.3.0 clause 6.2.4.4: “Additionally, if the File@Content-Encoding attribute is present in the FDT Instance document and is set to the value gzip, then a ".gz" extension shall be appended to the path part of the repair object's location prior to the query part of the URL, if any. In this case, the GZipped [41] version of the repair object shall be hosted on the MBS AS.”
     */
    {
        auto g = stored("https://dist.example/live/seg/1.m4s?x=1", dist);
        g->second.fluteFileDescription()->set_etag("\"tag-gz\"");
        g->second.fluteFileDescription()->set_compression(FD::CompressionAlgorithm::COMPRESSION_GZIP);
        auto r = repairObjectOf(g);
        check(r && r->path == "/seg/1.m4s.gz", "the gzipped copy is hosted at the path with .gz appended, before the query part");
        check(r && r->object.data && r->object.data.get() != &g->first, "the octets hosted are the gzipped copy, not those of the object store");
        check(r && r->object.entityTag == "\"tag-gz\"" && r->object.mediaType == "application/gzip" && r->object.lastModified == MODIFIED,
              "with the entity tag of the FDT entry, which the client sends with a byte range request, and the media type of a gzip file");
        check(r && r->object.data && gunzip(*r->object.data) == g->first, "the copy is the gzip of the object: it decompresses to the object");
        LibFlute::FecOti oti{};
        oti.encoding_id = LibFlute::FecScheme::CompactNoCode;
        oti.encoding_symbol_length = 512;
        oti.max_source_block_length = 64;
        auto plain = g->first;
        LibFlute::File sent(1, oti, "https://dist.example/live/seg/1.m4s", "video/mp4", 0, reinterpret_cast<char *>(plain.data()), plain.size(), true);
        LibFlute::FileDeliveryTable::FileEntry entry{};
        entry.content_encoding = "gzip";
        entry.content_length = plain.size();
        sent.adopt_fdt_metadata(entry);
        sent.encode();
        check(r && r->object.data && r->object.data->size() == sent.meta().fec_oti.transfer_length &&
                  std::equal(r->object.data->begin(), r->object.data->end(), reinterpret_cast<const unsigned char *>(sent.buffer())),
              "the octets are those that rt-libflute sends for the entry, so that a byte range of the copy addresses what was sent");
    }

    /* Nothing to host. */
    {
        auto d = stored("https://dist.example/live/seg/1.m4s", dist);
        d->second.fluteFileDescription()->set_compression(FD::CompressionAlgorithm::COMPRESSION_DEFLATE);
        check(!repairObjectOf(d), "an object with another content encoding is not hosted: nothing specifies the octets of its copy");
        auto unpackaged = repairObjectOf(stored("https://dist.example/live/seg/1.m4s", dist, false));
        check(unpackaged && unpackaged->path == "/seg/1.m4s", "an object not yet queued for sending is hosted under the path its location will give it");
        auto swapped = stored("http://origin/live/seg/1.m4s", std::string("https://dist.example/live/"), false);
        swapped->second.objIngestBaseUrl(std::string("http://origin/live/"));
        auto sw = repairObjectOf(swapped);
        check(sw && sw->path == "/seg/1.m4s", "the ingest base URL is replaced by the distribution base URL as the packager does, before the path is taken");
        auto compressed_unpackaged = stored("https://dist.example/live/seg/1.m4s", dist, false);
        compressed_unpackaged->second.compressedSend(true);
        check(!repairObjectOf(compressed_unpackaged), "an object marked to be sent compressed is not hosted before it is queued either");
        check(!repairObjectOf(nullptr), "no object is nothing to host");
    }

    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
