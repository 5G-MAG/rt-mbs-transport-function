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

#include <openssl/rand.h>

#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

#include "MbmsDownloadProtection.h"

#include "MikeyMtkMessage.hh"
#include "ObjectProtectionRules.hh"
#include "ObjectStore.hh"
#include "Srtp.hh"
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

using Bytes = std::vector<uint8_t>;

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

/** The sender of SRTP for the streaming data of the Packet Distribution Sessions, none when there is no master salt. */
inline std::shared_ptr<srtp::Sender> &srtpSender()
{
    static std::shared_ptr<srtp::Sender> instance;
    return instance;
}

/** What the MIKEY message of an MTK that the MBSTF made is made of, and the message itself, one for a download service and one for a streaming service; none when the MTK is the
 * operator's. */
struct Made {
    mikeymtk::Message message;
    Bytes msk;
    Bytes rand;
};
inline std::optional<Made> &made()
{
    static std::optional<Made> instance;
    return instance;
}

/** The Content-Location that the MIKEY message of the MTK has in the FLUTE session, an URN, as the specifications name none. */
inline const char *const MTK_MESSAGE_LOCATION = "urn:3gpp:mbs:mtk-message";

/** The MIKEY message that carries the MTK that the MBSTF made, for a download service (the MTK as a TGK) or a streaming service (a TEK with the salt of SRTP); none when the MTK is
 * the operator's, or the salt is not there for a streaming service. */
inline std::optional<mikeymtk::Bytes> mtkMessage(bool streaming)
{
    if (!made()) return std::nullopt;
    mikeymtk::Message message = made()->message;
    if (!streaming) message.salt.reset();
    else if (!message.salt) return std::nullopt;
    return mikeymtk::build(message, made()->msk, made()->rand);
}

/** Protect with the MTK given, or with none. */
inline void configure(const std::shared_ptr<const LibFlute::MbmsDownloadProtection> &protect)
{
    protection() = protect;
    if (!protect) {
        srtpSender().reset();
        made().reset();
    }
}

/** Protect as the settings of mbstf.objectProtection say: the MTK is the operator's, or made here (a random MTK, with a random CSB ID when none was given and a random salt when none was
 * given) and put in a MIKEY message under the MSK; the master salt, with the MTK, is for SRTP.
 *  Basis: 3GPP TS 33.501 V19.7.0, clause W.4.1.2. */
inline void configure(Settings settings)
{
    if (!settings.mtkGiven) {
        settings.mtk.key.resize(16);
        if (RAND_bytes(settings.mtk.key.data(), 16) != 1) throw std::runtime_error("no random MTK");
        if (!settings.csbIdGiven) {
            uint32_t csb = 0;
            if (RAND_bytes(reinterpret_cast<unsigned char *>(&csb), sizeof(csb)) != 1) throw std::runtime_error("no random CSB ID");
            settings.mtk.csb_id = csb;
        }
        if (!settings.saltGiven) {
            settings.salt.resize(14);
            if (RAND_bytes(settings.salt.data(), 14) != 1) throw std::runtime_error("no random salt");
        }
    }
    const auto protect = std::make_shared<const LibFlute::MbmsDownloadProtection>(settings.mtk);
    protection() = protect;
    srtpSender().reset();
    if (!settings.salt.empty()) {
        Bytes mki(6);
        mki[0] = static_cast<uint8_t>(settings.mtk.msk_id >> 24);
        mki[1] = static_cast<uint8_t>(settings.mtk.msk_id >> 16);
        mki[2] = static_cast<uint8_t>(settings.mtk.msk_id >> 8);
        mki[3] = static_cast<uint8_t>(settings.mtk.msk_id);
        mki[4] = static_cast<uint8_t>(settings.mtk.mtk_id >> 8);
        mki[5] = static_cast<uint8_t>(settings.mtk.mtk_id);
        srtp::Policy policy;
        policy.rocRate = settings.rocRate;
        srtpSender() = std::make_shared<srtp::Sender>(settings.mtk.key, settings.salt, mki, policy);
    }
    made().reset();
    if (!settings.mtkGiven) {
        Made m;
        m.message.keyDomainId = settings.mtk.key_domain_id;
        m.message.mskId = settings.mtk.msk_id;
        m.message.mtkId = settings.mtk.mtk_id;
        m.message.mtk = settings.mtk.key;
        if (!settings.salt.empty()) m.message.salt = settings.salt;
        m.message.csbId = settings.mtk.csb_id;
        m.message.counter = 1;
        m.msk = settings.msk;
        m.rand = settings.mtk.rand;
        made() = m;
    }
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
