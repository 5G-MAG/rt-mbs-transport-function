#ifndef MBSTF_REPAIR_RETENTION_HH
#define MBSTF_REPAIR_RETENTION_HH
/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: what the MBS AS hosts of a sent object
 ******************************************************************************
 * License: 5G-MAG Public License v1
 *
 * Licensed under the License terms and conditions for use, reproduction, and
 * distribution of 5G-MAG software (the "License").  You may not use this file
 * except in compliance with the License.  You may obtain a copy of the License at
 * https://www.5g-mag.com/reference-tools.  Unless required by applicable law or
 * agreed to in writing, software distributed under the License is distributed on
 * an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express
 * or implied.
 *
 * See the License for the specific language governing permissions and limitations
 * under the License.
 */

#include <memory>
#include <optional>
#include <string>
#include <utility>

#include <zlib.h>

#include <Transmitter.h>

#include "common.hh"
#include "ObjectProtection.hh"
#include "ObjectStore.hh"
#include "RepairObjectStore.hh"

MBSTF_NAMESPACE_START

/** An object ready to be kept by the MBS AS: the path it is hosted under and the object itself. */
struct RetainedObject {
    std::string path;
    RepairObjectStore::Object object;
};

/** The gzip form of octets, as rt-libflute makes it for a File@Content-Encoding of gzip. Empty when it cannot be made. */
inline std::shared_ptr<const RepairObjectStore::Data> gzipOf(const RepairObjectStore::Data &data)
{
    z_stream zs{};
    if (deflateInit2(&zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED, 15 | 16, 8, Z_DEFAULT_STRATEGY) != Z_OK) return nullptr;
    auto gzipped = std::make_shared<RepairObjectStore::Data>(deflateBound(&zs, static_cast<uLong>(data.size())));
    zs.next_in = const_cast<Bytef *>(reinterpret_cast<const Bytef *>(data.data()));
    zs.avail_in = static_cast<uInt>(data.size());
    zs.next_out = reinterpret_cast<Bytef *>(gzipped->data());
    zs.avail_out = static_cast<uInt>(gzipped->size());
    const int status = deflate(&zs, Z_FINISH);
    const auto produced = zs.total_out;
    deflateEnd(&zs);
    if (status != Z_STREAM_END) return nullptr;
    gzipped->resize(produced);
    return gzipped;
}

/** What the co-located MBS AS has to host for an object of the MBSTF, and where.
 *
 * TS 26.517 V19.2.0 clause 6.2.4.4 gives the location of the repair object from the File@Content-Location of the FDT Instance and the
 * distribution base URL (see repairPathOf()). The location is the one the packager gives the object: the fetched URL with the ingest base URL replaced
 * by the distribution base URL when both are set, which is also what the file description holds once the object has been queued for sending. The
 * object is hosted from the moment it is in the object store, not from the moment it has been sent: a client that has lost part of an object needs the
 * whole of it, and an object in flight when the session ends is the one most likely to need repair. The File-ETag is the entity tag of the metadata,
 * which is what the file description carries. The query part of a location is not part of the path the AS looks up. The octets of an object are shared
 * with the object store, not copied.
 *
 * For an object whose FDT entry has File@Content-Encoding gzip the MBS AS hosts the gzipped copy, under the path with ".gz" appended before the
 * query part (which the path here does not have). A sender that carries that encoding is possible (TS 26.346 clause L.4.2 allows it) although
 * rt-libflute refuses it under the 3GPP profiles (5G-MAG/Standards#212), so the copy is made here with the parameters rt-libflute compresses with
 * (zlib defaults, gzip framing): its octets are those that the FLUTE session carries, which is what a byte range of the copy has to address.
 * The copy is typed application/gzip, as a file of that name is; nothing specifies its media type. Another encoding is not hosted: nothing
 * specifies the octets of such a copy. Basis: 3GPP TS 26.517 V19.3.0, clause 6.2.4.4.
 */
inline std::optional<RetainedObject> repairObjectOf(const std::shared_ptr<ObjectStore::Object> &stored)
{
    if (!stored) return std::nullopt;
    const ObjectStore::Metadata &metadata = stored->second;
    const auto description = metadata.fluteFileDescription();

    std::string location;
    std::string etag = metadata.entityTag().value_or(std::string());
    bool gzipped = false;
    if (description) {
        const auto &entry = description->file_entry();
        if (entry.content_encoding == "gzip") gzipped = true;
        else if (!entry.content_encoding.empty()) return std::nullopt;
        location = entry.content_location;
        if (!entry.etag.empty()) etag = entry.etag;
    } else {
        if (metadata.compressedSend()) return std::nullopt;
        const std::string ingest_base = metadata.objIngestBaseUrl().value_or(std::string());
        const std::string distribution_base = metadata.objDistributionBaseUrl().value_or(std::string());
        const std::string fetched = metadata.getFetchedUrl();
        location = (!ingest_base.empty() && !distribution_base.empty() && fetched.starts_with(ingest_base))
                       ? distribution_base + fetched.substr(ingest_base.size())
                       : fetched;
    }
    if (location.empty()) return std::nullopt;

    std::string path = repairPathOf(location, metadata.objDistributionBaseUrl());
    if (const auto query = path.find('?'); query != std::string::npos) path.erase(query);

    /* What the FLUTE session carries for the object, its DCF when the objects are protected, so that a byte range of the copy fits the object that was sent.
       Basis: 3GPP TS 26.517 V19.3.0, clause 6.2.4.4. */
    const objectprotection::Form sent(objectprotection::sendForm(stored));
    RepairObjectStore::Object object;
    object.data = sent.data;
    object.entityTag = etag;
    object.mediaType = sent.mediaType;
    if (object.mediaType.empty() && description) object.mediaType = description->file_entry().content_type;
    if (gzipped) {
        /* The object sent gzipped is hosted gzipped, at the path with ".gz" appended.
           Basis: 3GPP TS 26.517 V19.3.0, clause 6.2.4.4. */
        object.data = gzipOf(*sent.data);
        if (!object.data) return std::nullopt;
        object.mediaType = "application/gzip";
        path += ".gz";
    }
    object.lastModified = metadata.modified();
    return RetainedObject{std::move(path), std::move(object)};
}

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
#endif /* MBSTF_REPAIR_RETENTION_HH */
