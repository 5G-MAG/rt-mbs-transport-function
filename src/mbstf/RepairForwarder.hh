#ifndef MBSTF_REPAIR_FORWARDER_HH
#define MBSTF_REPAIR_FORWARDER_HH
/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: publishing ingested objects to the ingest endpoint of an MBS AS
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

#include <chrono>
#include <condition_variable>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <utility>

#include <curl/curl.h>
#include <ogs-core.h>

#include "common.hh"
#include "Curl.hh"
#include "RepairObjectStore.hh"

MBSTF_NAMESPACE_START

/** Push-based ingest of objects by an MBS AS at reference point MBS-12: the MBSTF publishes the objects it has ingested to the MBS AS.
 *
 * The MBS AS ingest endpoint comes with the configuration of the Distribution Session at Nmb2: it is the objRepairIngestBaseUrl of the
 * ObjDistributionData. Basis: 3GPP TS 26.502 V19.6.0, clause 4.3.4, and 3GPP TS 29.581 V19.3.0, clause 6.1.6.2.5.
 * Neither clause names the HTTP method of a publication. The push of objects at Nmb8 uses HTTP PUT (3GPP TS 26.502 V19.6.0, Annex B.2.2), so PUT is
 * the method unless the operator chooses POST (mbstf.repairIngestMethod); the MBS AS that the MBSTF is deployed with is the operator's to know.
 *
 * An object is published to the ingest base URL followed by the path of its repair location (see repairPathOf()), with its media type as the
 * Content-Type, and once for each version of it: the same object reported again (when it has been sent, or its metadata changed) is not published
 * again. The publications are made in the order of the objects by one worker thread, so that a slow or absent MBS AS holds nothing else up. A
 * publication that fails for a reason that can pass (no connection, 408, 429 or a 5xx answer) is repeated after one, two and four seconds; the others
 * (any other answer) are final. A queue that is full drops the oldest publication, which is reported.
 */
class RepairForwarder {
public:
    enum class Method { PUT, POST };

    /** The method of every publication of this process, set once from the configuration. */
    static Method &method() { static Method value = Method::PUT; return value; }

    RepairForwarder() = default;
    RepairForwarder(const RepairForwarder &) = delete;
    RepairForwarder &operator=(const RepairForwarder &) = delete;

    ~RepairForwarder()
    {
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_stop = true;
        }
        m_wake.notify_all();
        if (m_thread.joinable()) m_thread.join();
    }

    /** What is wrong with \p url as an MBS AS ingest base URL, or an empty string when it is usable: an absolute http or https URL with a host, and
     * no query or fragment (the path of an object is appended to it). */
    static std::string baseUrlProblem(const std::string &url)
    {
        CURLU *parsed = curl_url();
        if (!parsed) return "the URL could not be examined";
        std::string problem;
        if (curl_url_set(parsed, CURLUPART_URL, url.c_str(), 0) != CURLUE_OK) {
            problem = "it is not an absolute URL";
        } else {
            char *part = nullptr;
            if (curl_url_get(parsed, CURLUPART_SCHEME, &part, 0) != CURLUE_OK || !part ||
                (std::string(part) != "http" && std::string(part) != "https")) {
                problem = "its scheme is not http or https";
            }
            curl_free(part);
            part = nullptr;
            if (problem.empty() && (curl_url_get(parsed, CURLUPART_HOST, &part, 0) != CURLUE_OK || !part || !*part)) problem = "it has no host";
            curl_free(part);
            part = nullptr;
            if (problem.empty() && curl_url_get(parsed, CURLUPART_QUERY, &part, 0) == CURLUE_OK && part) problem = "it has a query";
            curl_free(part);
            part = nullptr;
            if (problem.empty() && curl_url_get(parsed, CURLUPART_FRAGMENT, &part, 0) == CURLUE_OK && part) problem = "it has a fragment";
            curl_free(part);
        }
        curl_url_cleanup(parsed);
        return problem;
    }

    /** Queues the publication of \p object at \p path to the ingest base URL \p base_url, unless this version of it was queued before.
     * Returns whether it was queued. */
    bool publish(const std::string &base_url, const std::string &path, const RepairObjectStore::Object &object)
    {
        if (!object.data) return false;
        std::string url = base_url;
        while (!url.empty() && url.back() == '/') url.pop_back();
        url += path.empty() || path.front() != '/' ? "/" + path : path;

        std::lock_guard<std::mutex> lock(m_mutex);
        Version &version = m_published[url];
        if (version.data.lock() == object.data && version.entityTag == object.entityTag && version.mediaType == object.mediaType) return false;
        version = Version{object.data, object.entityTag, object.mediaType};

        if (m_queue.size() >= MAX_QUEUED) {
            ogs_error("The queue of objects to publish to the MBS AS is full: the publication of %s is dropped", m_queue.front().url.c_str());
            m_queue.pop_front();
        }
        m_queue.push_back(Job{std::move(url), object.mediaType, object.data});
        if (!m_thread.joinable()) m_thread = std::thread([this] { run(); });
        m_wake.notify_all();
        return true;
    }

private:
    static constexpr std::size_t MAX_QUEUED = 1024;
    static constexpr int MAX_ATTEMPTS = 4;

    struct Job {
        std::string url;
        std::string mediaType;
        std::shared_ptr<const RepairObjectStore::Data> data;
    };

    /* The version of an object that was last queued for a URL. The octets are held weakly: an object that has been dropped is a new one when it is
       reported again, and one that is still held cannot have its address used by another. */
    struct Version {
        std::weak_ptr<const RepairObjectStore::Data> data;
        std::string entityTag;
        std::string mediaType;
    };

    enum class Outcome { Done, Retry, Failed };

    static size_t discard(char *, size_t size, size_t count, void *) { return size * count; }

    static Outcome attempt(const Job &job)
    {
        CURL *curl = curl_easy_init();
        if (!curl) return Outcome::Retry;
        struct curl_slist *headers = curl_slist_append(nullptr, ("Content-Type: " + (job.mediaType.empty() ? std::string("application/octet-stream") : job.mediaType)).c_str());
        const char *verb = method() == Method::POST ? "POST" : "PUT";
        curl_easy_setopt(curl, CURLOPT_URL, job.url.c_str());
        curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, verb);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, reinterpret_cast<const char *>(job.data->data()));
        curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE_LARGE, static_cast<curl_off_t>(job.data->size()));
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, discard);
        curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
        curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 10L);
        curl_easy_setopt(curl, CURLOPT_TIMEOUT, 120L);
        const std::string ca_file = Curl::caFile();
        if (!ca_file.empty()) curl_easy_setopt(curl, CURLOPT_CAINFO, ca_file.c_str());

        Outcome outcome = Outcome::Retry;
        const CURLcode result = curl_easy_perform(curl);
        if (result == CURLE_OK) {
            long status = 0;
            curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
            if (status >= 200 && status < 300) {
                outcome = Outcome::Done;
            } else {
                ogs_warn("The MBS AS answered %ld to the %s of %s", status, verb, job.url.c_str());
                outcome = (status == 408 || status == 429 || status >= 500) ? Outcome::Retry : Outcome::Failed;
            }
        } else {
            ogs_warn("The %s of %s to the MBS AS failed: %s", verb, job.url.c_str(), curl_easy_strerror(result));
        }
        curl_slist_free_all(headers);
        curl_easy_cleanup(curl);
        return outcome;
    }

    /* Waits for \p delay, or until the forwarder is stopped. Returns false when it was stopped. */
    bool pause(std::chrono::seconds delay)
    {
        std::unique_lock<std::mutex> lock(m_mutex);
        return !m_wake.wait_for(lock, delay, [this] { return m_stop; });
    }

    void run()
    {
        for (;;) {
            Job job;
            {
                std::unique_lock<std::mutex> lock(m_mutex);
                m_wake.wait(lock, [this] { return m_stop || !m_queue.empty(); });
                if (m_stop) return;
                job = std::move(m_queue.front());
                m_queue.pop_front();
            }
            for (int tries = 1;; tries++) {
                const Outcome outcome = attempt(job);
                if (outcome == Outcome::Done) {
                    ogs_debug("Object published to the MBS AS at %s", job.url.c_str());
                    break;
                }
                if (outcome == Outcome::Failed || tries >= MAX_ATTEMPTS) {
                    ogs_error("The object at %s was not accepted by the MBS AS%s", job.url.c_str(), outcome == Outcome::Failed ? "" : ": it is not published again");
                    break;
                }
                if (!pause(std::chrono::seconds(1 << (tries - 1)))) return;
            }
        }
    }

    std::mutex m_mutex;
    std::condition_variable m_wake;
    std::deque<Job> m_queue;
    std::map<std::string, Version> m_published;
    bool m_stop = false;
    std::thread m_thread;
};

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
#endif /* MBSTF_REPAIR_FORWARDER_HH */
