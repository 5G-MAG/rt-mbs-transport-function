#ifndef _MBS_TF_HTML_MANIFEST_HANDLER_HH_
#define _MBS_TF_HTML_MANIFEST_HANDLER_HH_
/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: HTML Manifest Handler class
 ******************************************************************************
 * License: 5G-MAG Public License v1
 *
 * For full license terms please see the LICENSE file distributed with this
 * program. If this file is missing then the license can be retrieved from
 * https://drive.google.com/file/d/1cinCiA778IErENZ3JN52VFW-1ffHpx7Z/view
 */
#include <chrono>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "common.hh"
#include "HtmlReferences.hh"
#include "ManifestHandler.hh"
#include "ObjectStore.hh"
#include "Open5GSYamlIter.hh"
#include "PullObjectIngester.hh"

MBSTF_NAMESPACE_START

/** The manifest handler of a session whose Application Service Entry Point is an HTML page (text/html or application/xhtml+xml).
 *
 * The resources that the page refers to (HtmlReferences.hh says which references are taken) are ancillary objects of the entry point: the handler has them
 * ingested at once and sent again at the repetition rate, together with the entry point itself. A resource that is read in its turn when it has been ingested gives the
 * resources that it refers to, which are ancillary objects of the entry point as well (indirect references): a style sheet (@import, url()), an HTML page of a frame.
 * The resources are fetched where the references lead, resolved against the URL of the entry point and the base element.
 *
 * The objects are given the distribution offset to work their availability start time from, as those of the other handlers of a segment stream; they are sent again
 * and again and have no end of availability.
 */
class HTMLManifestHandler : public ManifestHandler {
public:
    HTMLManifestHandler() = delete;
    HTMLManifestHandler(const std::shared_ptr<ObjectStore::Object> &object, ObjectController *controller, bool pull_distribution);
    HTMLManifestHandler(const HTMLManifestHandler &) = delete;
    HTMLManifestHandler(HTMLManifestHandler &&) = delete;

    virtual ~HTMLManifestHandler();

    HTMLManifestHandler &operator=(const HTMLManifestHandler &) = delete;
    HTMLManifestHandler &operator=(HTMLManifestHandler &&) = delete;

    virtual std::pair<ManifestHandler::time_type, ManifestHandler::ingest_list> nextIngestItems() override;
    virtual ManifestHandler::durn_type getDefaultDeadline() override;
    virtual bool update(const std::shared_ptr<ObjectStore::Object> &new_manifest) override;
    virtual void startedFetch(const PullObjectIngester::IngestItem &item) override;
    virtual void objectIngested(const std::shared_ptr<ObjectStore::Object> &object) override;

    /** The configured distribution offset that the objects are given to work their availability start time from, as for the other handlers of a segment stream;
     *  an unset offset is an offset of zero. */
    void distributionOffset(const std::optional<std::chrono::milliseconds> &offset);

    virtual std::string nextObjectId();

    static unsigned int factoryPriority() { return 100; };
    static const char *manifestHandlerTypeName();
    virtual const char *manifestHandlerType() const override { return manifestHandlerTypeName(); };
    static bool parseConfiguration(const std::string &section_name, Open5GSYamlIter &iter);
    static void tidyConfiguration();

    /** Set the interval at which the entry point and its resources are sent again, as mbstf.htmlManifestHandler.resourceRepetitionRate does; unset leaves it to
     *  mbstf.manifestHandler.manifestRepetitionRate and then to the default, and zero is no repetition.
     */
    static void resourceRepetitionRate(const std::optional<std::chrono::milliseconds> &rate);

private:
    /** An object to be ingested: when it is due, and whether it comes round again. */
    struct Entry {
        std::string url;
        std::chrono::system_clock::time_point due;
        std::optional<std::chrono::milliseconds> repeat;
        std::string issuedUrl; ///< the URL of the item that was last made for the entry, which the object store can give as that of the stored object
    };

    std::string generateUUID();
    /** The interval at which the entry point and its resources are sent again; none is no repetition. */
    std::optional<std::chrono::milliseconds> repetitionRate() const;
    /* The following are called with m_mutex held. */
    void readEntryPoint(const std::shared_ptr<ObjectStore::Object> &object, const std::chrono::system_clock::time_point &now);
    void addResources(const std::string &document_url, const std::optional<std::string> &base, const std::vector<std::string> &references,
                      const std::chrono::system_clock::time_point &now);
    void schedule(const std::string &url, const std::chrono::system_clock::time_point &due, const std::optional<std::chrono::milliseconds> &repeat);
    /** The URLs that the entry point refers to directly or through the documents that were read. */
    std::set<std::string> reachable() const;
    void reconcile();

    mutable std::recursive_mutex m_mutex;
    std::string m_entryUrl;
    std::map<std::string, std::set<std::string>> m_readUrls;   ///< the resources that a document refers to, by the URL of the document (the entry point and the resources that were read)
    std::map<std::string, Entry> m_schedule;
    std::optional<std::chrono::milliseconds> m_distributionOffset;
};

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
#endif /* _MBS_TF_HTML_MANIFEST_HANDLER_HH_ */
