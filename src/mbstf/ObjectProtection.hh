#ifndef _MBS_TF_OBJECT_PROTECTION_HH_
#define _MBS_TF_OBJECT_PROTECTION_HH_
/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: the protection of the objects of a Distribution Session with the MTK
 ******************************************************************************
 * Copyright: (C)2026 British Broadcasting Corporation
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

#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "MbmsDownloadProtection.h"

#include "ObjectProtectionRules.hh"
#include "ObjectStore.hh"
#include "common.hh"

MBSTF_NAMESPACE_START

/** The protection of the objects that an Object Distribution Session sends, and of its FDT Instances, with the MTK of mbstf.objectProtection (ObjectProtectionRules.hh).
 *
 * TS 33.501 clause W.4.2 has the protection of download data of TS 33.246 clause 6.6.3 apply to MBS, and TS 26.346 clause 5.7 has each object of a generic application
 * service protected with it: the object is sent as a DCF (MbmsDownloadProtection of rt-libflute) and the FDT Instance in a DCF of its own. With no
 * mbstf.objectProtection nothing is protected and the objects are sent as they are.
 *
 * What is not protected: the metadata units that the in-band carrier sends (a Session Description, an Associated Delivery Procedure Description, the MIKEY message
 * that delivers the MTK), which are not data of the service (see sendUnprotected()).
 *
 * The octets of the DCF of an object are made once and kept with the object while it is held, so that what a carousel repeats, what the FDT Instance
 * describes and what the MBS AS hosts for repair are the same octets, and byte ranges of the repair copy fit the object that was sent.
 */
namespace objectprotection {

/** What an object is sent as. */
struct Form {
    std::shared_ptr<const ObjectStore::ObjectData> data;   ///< the octets of the file of the FLUTE session
    std::string mediaType;                                 ///< its media type, the File@Content-Type
};

/** The MTK of the Distribution Sessions, none when the objects are not protected. Set once, at start. */
inline std::shared_ptr<const LibFlute::MbmsDownloadProtection> &protection()
{
    static std::shared_ptr<const LibFlute::MbmsDownloadProtection> instance;
    return instance;
}

/** Protect with the MTK given, or with none. */
inline void configure(const std::shared_ptr<const LibFlute::MbmsDownloadProtection> &protect)
{
    protection() = protect;
}

/** The octets of the FDT Instance as they are sent: the DCF of them when the objects are protected, as they are otherwise.
 *  Basis: 3GPP TS 33.246 V19.0.0, clause 6.6.3.2. */
inline std::string wrapFdt(const std::string &fdt)
{
    const auto protect = protection();
    if (!protect) return fdt;
    const auto dcf = protect->protect("application/xml", reinterpret_cast<const uint8_t*>(fdt.data()), fdt.size());
    return std::string(dcf.begin(), dcf.end());
}

namespace detail {
struct Entry {
    std::weak_ptr<ObjectStore::Object> object;
    std::shared_ptr<const ObjectStore::ObjectData> data;     ///< the DCF, when the object is protected
    const LibFlute::MbmsDownloadProtection *protectedWith = nullptr;
    const unsigned char *source = nullptr;
    size_t sourceSize = 0;
    bool unprotected = false;
};
inline std::mutex &mutex() { static std::mutex m; return m; }
inline std::map<const void*, Entry> &entries() { static std::map<const void*, Entry> e; return e; }
inline void prune()
{
    for (auto it = entries().begin(); it != entries().end();) {
        it = it->second.object.expired() ? entries().erase(it) : std::next(it);
    }
}
}

/** Mark an object as one that is sent as it is, protected or not (a metadata unit, not data of the service). */
inline void sendUnprotected(const std::shared_ptr<ObjectStore::Object> &object)
{
    if (!object) return;
    std::lock_guard<std::mutex> guard(detail::mutex());
    detail::prune();
    detail::Entry &entry = detail::entries()[object.get()];
    entry.object = object;
    entry.unprotected = true;
}

/** The octets that go in the FLUTE file for an object, and its media type: the DCF of the object under the MTK when the objects are protected, the object when not.
 *  Basis: 3GPP TS 33.246 V19.0.0, clause 6.6.3.2. */
inline Form sendForm(const std::shared_ptr<ObjectStore::Object> &object)
{
    const auto protect = protection();
    Form form;
    form.mediaType = object->second.mediaType();
    form.data = std::shared_ptr<const ObjectStore::ObjectData>(object, &object->first);
    if (!protect) return form;

    std::lock_guard<std::mutex> guard(detail::mutex());
    detail::prune();
    detail::Entry &entry = detail::entries()[object.get()];
    if (entry.unprotected) return form;
    const ObjectStore::ObjectData &plain = object->first;
    if (!entry.data || entry.protectedWith != protect.get() || entry.source != plain.data() || entry.sourceSize != plain.size()) {
        const auto dcf = protect->protect(form.mediaType.empty() ? "application/octet-stream" : form.mediaType, plain.data(), plain.size());
        entry.object = object;
        entry.data = std::make_shared<const ObjectStore::ObjectData>(dcf.begin(), dcf.end());
        entry.protectedWith = protect.get();
        entry.source = plain.data();
        entry.sourceSize = plain.size();
    }
    form.data = entry.data;
    form.mediaType = LibFlute::MbmsDownloadProtection::media_type;
    return form;
}

}

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
#endif /* _MBS_TF_OBJECT_PROTECTION_HH_ */
