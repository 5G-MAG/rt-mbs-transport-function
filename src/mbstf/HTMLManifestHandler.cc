/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: HTML Manifest Handler class
 ******************************************************************************
 * License: 5G-MAG Public License v1
 *
 * For full license terms please see the LICENSE file distributed with this
 * program. If this file is missing then the license can be retrieved from
 * https://drive.google.com/file/d/1cinCiA778IErENZ3JN52VFW-1ffHpx7Z/view
 */
#include <algorithm>
#include <chrono>
#include <format>
#include <list>
#include <stdexcept>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include <uuid/uuid.h>

#include "ogs-app.h"
#include "ogs-sbi.h" // include before "common.hh" to ensure correct logging domain

#include <libmpd++/BaseURL.hh>
#include <libmpd++/URI.hh>

#include "common.hh"
#include "App.hh"
#include "Context.hh"
#include "DistributionSession.hh"
#include "HtmlReferences.hh"
#include "ManifestHandler.hh"
#include "ManifestHandlerFactory.hh"
#include "ManifestRepetition.hh"
#include "ObjectController.hh"
#include "ObjectManifestHandler.hh"
#include "ObjectStore.hh"
#include "Open5GSYamlIter.hh"
#include "PullObjectIngester.hh"

#include "HTMLManifestHandler.hh"

LIBMPDPP_NAMESPACE_USING(BaseURL);
LIBMPDPP_NAMESPACE_USING(URI);

MBSTF_NAMESPACE_START

namespace {
static struct {
    std::optional<std::chrono::milliseconds> resourceRepetitionRate = std::nullopt;
} g_config;

std::optional<std::string> resolve_uri(const std::string &base, const std::string &uri)
{
    try {
        return URI(uri).resolveUsingBaseURLs(std::list<BaseURL>{BaseURL(base)}).str();
    } catch (const std::exception &ex) {
        ogs_warn("Ignoring the reference \"%s\" of the HTML document %s: %s", uri.c_str(), base.c_str(), ex.what());
    }
    return std::nullopt;
}

std::string lower_case(std::string text)
{
    for (char &c : text) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return text;
}

enum class DocumentKind { OTHER, HTML, CSS };

/* What an ingested resource is read as: by its media type, and by the end of its URL when the media type says nothing. */
DocumentKind kind_of(const ObjectStore::Object &object)
{
    const std::string media_type = lower_case(object.second.mediaType());
    if (media_type.rfind("text/css", 0) == 0) return DocumentKind::CSS;
    if (media_type.rfind("text/html", 0) == 0 || media_type.rfind("application/xhtml+xml", 0) == 0) return DocumentKind::HTML;
    if (!media_type.empty() && media_type.rfind("application/octet-stream", 0) != 0) return DocumentKind::OTHER;
    std::string path = lower_case(object.second.getOriginalUrl());
    path = path.substr(0, path.find_first_of("?#"));
    const auto ends_with = [&path](const char *suffix) { const std::string s(suffix); return path.size() >= s.size() && path.compare(path.size() - s.size(), s.size(), s) == 0; };
    if (ends_with(".css")) return DocumentKind::CSS;
    if (ends_with(".html") || ends_with(".htm") || ends_with(".xhtml")) return DocumentKind::HTML;
    return DocumentKind::OTHER;
}
}

HTMLManifestHandler::HTMLManifestHandler(const std::shared_ptr<ObjectStore::Object> &object, ObjectController *controller,
                                         bool pull_distribution)
    :ManifestHandler(controller, pull_distribution)
    ,m_mutex()
    ,m_entryUrl()
    ,m_readUrls()
    ,m_schedule()
    ,m_distributionOffset()
{
    std::lock_guard<std::recursive_mutex> lock(m_mutex);
    readEntryPoint(object, std::chrono::system_clock::now());
}

HTMLManifestHandler::~HTMLManifestHandler()
{
}

void HTMLManifestHandler::distributionOffset(const std::optional<std::chrono::milliseconds> &offset)
{
    std::lock_guard<std::recursive_mutex> lock(m_mutex);
    m_distributionOffset = offset;
}

std::pair<ManifestHandler::time_type, ManifestHandler::ingest_list> HTMLManifestHandler::nextIngestItems()
{
    ManifestHandler::ingest_list ingest_items;
    const auto now = std::chrono::system_clock::now();

    std::lock_guard<std::recursive_mutex> lock(m_mutex);
    if (m_schedule.empty()) return std::make_pair(ManifestHandler::time_type(), ingest_items);

    /* Everything that is due goes together; when nothing is due yet, whatever is due soonest does. */
    auto fetch_time = std::min_element(m_schedule.begin(), m_schedule.end(), [](const auto &a, const auto &b) {
                                            return a.second.due < b.second.due;
                                        })->second.due;
    if (fetch_time < now) fetch_time = now;

    const auto &object_store = m_controller->objectStore();
    const auto &obj_ingest_base_url = m_controller->distributionSession().getObjectIngestBaseUrl();
    const auto &obj_dist_base_url = m_controller->distributionSession().objectDistributionBaseUrl();
    static const std::string no_acquisition_id;

    for (auto &[url, entry] : m_schedule) {
        if (entry.due > fetch_time) continue;
        std::optional<PullObjectIngester::IngestItem> item;
        const auto existing = object_store->findMetadataByURL(url);
        if (existing) {
            item.emplace(*existing, std::nullopt, false, true, false);
            /* an object that is fetched again is dated again from the first byte of the new fetch */
            item->availabilityStartTime(std::nullopt).availabilityEndTime(std::nullopt);
        } else {
            item.emplace(nextObjectId(), url, no_acquisition_id, obj_ingest_base_url, obj_dist_base_url, std::nullopt, false, true, false);
        }
        /* An HTML page gives no availability times, so an object is dated from its first byte with the configured offset.
           Basis: 3GPP TS 26.517 V19.3.0, clause 6.2.3.5. */
        item->distributionOffset(m_distributionOffset.value_or(std::chrono::milliseconds(0)));
        entry.issuedUrl = item->url();
        ingest_items.push_back(*item);
    }

    return std::make_pair(fetch_time, ingest_items);
}

ManifestHandler::durn_type HTMLManifestHandler::getDefaultDeadline()
{
    return std::chrono::seconds(10);
}

bool HTMLManifestHandler::update(const std::shared_ptr<ObjectStore::Object> &new_manifest)
{
    {
        std::lock_guard<std::recursive_mutex> lock(m_mutex);
        readEntryPoint(new_manifest, std::chrono::system_clock::now());
    }

    ObjectManifestHandler::ObjectManifestChangeEvent evt;
    sendEventSynchronous(evt);

    return true; // update completed successfully
}

void HTMLManifestHandler::startedFetch(const PullObjectIngester::IngestItem &item)
{
    const auto now = std::chrono::system_clock::now();
    std::lock_guard<std::recursive_mutex> lock(m_mutex);
    for (auto it = m_schedule.begin(); it != m_schedule.end(); ++it) {
        if (it->second.url != item.url() && it->second.issuedUrl != item.url()) continue;
        if (it->second.repeat) {
            it->second.due = now + *it->second.repeat;
        } else {
            m_schedule.erase(it);
        }
        return;
    }
}

void HTMLManifestHandler::objectIngested(const std::shared_ptr<ObjectStore::Object> &object)
{
    if (!object) return;
    const DocumentKind kind = kind_of(*object);
    if (kind == DocumentKind::OTHER) return;
    bool changed = false;
    {
        std::lock_guard<std::recursive_mutex> lock(m_mutex);
        const std::set<std::string> known = reachable();
        std::string key;
        for (const std::string &url : {object->second.getOriginalUrl(), object->second.getFetchedUrl()}) {
            if (!url.empty() && known.contains(url)) { key = url; break; }
        }
        if (key.empty()) return; /* not a resource of the entry point (the entry point has update()) */

        const std::string text(reinterpret_cast<const char*>(object->first.data()), object->first.size());
        const htmlrefs::Document document = kind == DocumentKind::CSS ? htmlrefs::parseCss(text) : htmlrefs::parseHtml(text);
        /* The resources that a resource refers to are resources of the entry point as well.
           Basis: 3GPP TS 26.517 V19.3.0, clause 5.2.6A. */
        addResources(key, kind == DocumentKind::CSS ? std::nullopt : document.base, document.references, std::chrono::system_clock::now());
        reconcile();
        changed = true;
    }
    if (changed) {
        ObjectManifestHandler::ObjectManifestChangeEvent evt;
        sendEventSynchronous(evt);
    }
}

std::string HTMLManifestHandler::nextObjectId()
{
    return generateUUID();
}

std::string HTMLManifestHandler::generateUUID()
{
    uuid_t uuid;
    uuid_generate_random(uuid);
    char uuid_str[37];
    uuid_unparse(uuid, uuid_str);
    return std::string(uuid_str);
}

std::optional<std::chrono::milliseconds> HTMLManifestHandler::repetitionRate() const
{
    std::optional<std::chrono::milliseconds> streaming_rate;
    if (!g_config.resourceRepetitionRate) {
        auto &context = App::self().context();
        if (context && context->manifestGlobals.manifestRepetitionRate) {
            streaming_rate = context->manifestGlobals.manifestRepetitionRate;
        }
    }
    const auto rate = manifestRepetitionRate(g_config.resourceRepetitionRate, streaming_rate);
    if (rate.count() <= 0) return std::nullopt;
    return rate;
}

/* private: */

void HTMLManifestHandler::readEntryPoint(const std::shared_ptr<ObjectStore::Object> &object, const std::chrono::system_clock::time_point &now)
{
    const std::string text(reinterpret_cast<const char*>(object->first.data()), object->first.size());
    const htmlrefs::Document document = htmlrefs::parseHtml(text);
    m_entryUrl = object->second.getFetchedUrl();
    if (m_entryUrl.empty()) m_entryUrl = object->second.getOriginalUrl();
    const auto rate = repetitionRate();

    /* The resources that the entry point refers to are ancillary objects of it: ingested, and sent again with it at the repetition rate.
       Basis: 3GPP TS 26.502 V19.6.0, clause 6.1. */
    addResources(m_entryUrl, document.base, document.references, now);
    if (rate) {
        schedule(m_entryUrl, now + *rate, rate);
        m_schedule[m_entryUrl].due = now + *rate;
    } else {
        m_schedule.erase(m_entryUrl);
    }
    reconcile();
}

void HTMLManifestHandler::addResources(const std::string &document_url, const std::optional<std::string> &base, const std::vector<std::string> &references,
                                       const std::chrono::system_clock::time_point &now)
{
    std::string reference_base = document_url;
    if (base) {
        if (const auto resolved = resolve_uri(document_url, *base)) reference_base = *resolved;
    }
    std::set<std::string> resources;
    for (const std::string &reference : references) {
        const auto resolved = resolve_uri(reference_base, reference);
        if (resolved && *resolved != document_url) resources.insert(*resolved);
    }
    m_readUrls[document_url] = resources;
    const auto rate = repetitionRate();
    for (const std::string &url : resources) {
        if (!m_schedule.contains(url)) schedule(url, now, rate);
    }
}

void HTMLManifestHandler::schedule(const std::string &url, const std::chrono::system_clock::time_point &due, const std::optional<std::chrono::milliseconds> &repeat)
{
    auto it = m_schedule.find(url);
    if (it == m_schedule.end()) {
        m_schedule.emplace(url, Entry{url, due, repeat, std::string()});
    } else {
        it->second.repeat = repeat;
    }
}

std::set<std::string> HTMLManifestHandler::reachable() const
{
    std::set<std::string> found;
    std::list<std::string> pending{m_entryUrl};
    std::set<std::string> visited;
    while (!pending.empty()) {
        const std::string url = pending.front();
        pending.pop_front();
        if (!visited.insert(url).second) continue;
        const auto it = m_readUrls.find(url);
        if (it == m_readUrls.end()) continue;
        for (const std::string &resource : it->second) {
            found.insert(resource);
            pending.push_back(resource);
        }
    }
    return found;
}

void HTMLManifestHandler::reconcile()
{
    /* What the entry point no longer refers to, directly or through a resource, is dropped with what it brought. */
    const std::set<std::string> found = reachable();
    for (auto it = m_readUrls.begin(); it != m_readUrls.end();) {
        if (it->first != m_entryUrl && !found.contains(it->first)) {
            it = m_readUrls.erase(it);
        } else {
            ++it;
        }
    }
    for (auto it = m_schedule.begin(); it != m_schedule.end();) {
        if (it->first != m_entryUrl && !found.contains(it->first)) {
            it = m_schedule.erase(it);
        } else {
            ++it;
        }
    }
}

/* ManifestHandler registration and configuration */

const char *HTMLManifestHandler::manifestHandlerTypeName()
{
    static const char *const type = "HTML page";
    return type;
}

bool HTMLManifestHandler::parseConfiguration(const std::string &section_name, Open5GSYamlIter &iter)
{
    if (section_name == "htmlManifestHandler") {
        Open5GSYamlIter html_iter(iter);
        while (html_iter.next()) {
            std::string html_key(html_iter.key());
            if (html_key == "resourceRepetitionRate") {
                Open5GSYamlIter rep_rate_iter(html_iter);
                if (rep_rate_iter.type() == YAML_SCALAR_NODE) {
                    try {
                        g_config.resourceRepetitionRate = Context::parseDuration(rep_rate_iter.value());
                    } catch (std::out_of_range &ex) {
                        throw std::out_of_range(std::format("Bad configuration data type for mbstf.htmlManifestHandler.resourceRepetitionRate: {}", ex.what()));
                    }
                } else {
                    throw std::out_of_range("Bad data type in configuration at mbstf.htmlManifestHandler.resourceRepetitionRate");
                }
            } else {
                ogs_warn("Unknown key `mbstf.htmlManifestHandler.%s` in configuration", html_key.c_str());
            }
        }
        return true;
    }
    return false;
}

void HTMLManifestHandler::resourceRepetitionRate(const std::optional<std::chrono::milliseconds> &rate)
{
    g_config.resourceRepetitionRate = rate;
}

void HTMLManifestHandler::tidyConfiguration()
{
    g_config.resourceRepetitionRate = std::nullopt;
}

/* The media types that an HTML page is served with (text/html, and application/xhtml+xml for XHTML). */
static bool g_registered1 = ManifestHandlerFactory::registerManifestHandler("text/html", new ManifestHandlerConstructorClass<HTMLManifestHandler>(), SUITABLE_FOR_STREAMING);
static bool g_registered2 = ManifestHandlerFactory::registerManifestHandler("application/xhtml+xml", new ManifestHandlerConstructorClass<HTMLManifestHandler>(), SUITABLE_FOR_STREAMING);

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
