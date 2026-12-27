/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: the HTTP server of the co-located MBS AS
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

#include <curl/curl.h>
#include <microhttpd.h>

#include <algorithm>
#include <chrono>
#include <cctype>
#include <cstdio>
#include <fstream>
#include <functional>
#include <mutex>
#include <random>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

#include "ogs-sbi.h" // include before "common.hh" to ensure correct logging domain

#include "common.hh"
#include "Curl.hh"
#include "MbsAsResponse.hh"
#include "MbsAsServer.hh"
#include "MbsAsTimeService.hh"
#include "RepairRedirect.hh"

MBSTF_NAMESPACE_START

bool MbsAsServer::splitUrl(const std::string &url, std::string &session_id, std::string &path)
{
    if (url.size() < 4 || url.front() != '/') return false;
    const auto slash = url.find('/', 1);
    if (slash == std::string::npos || slash == 1 || slash + 1 >= url.size()) return false;
    session_id = url.substr(1, slash - 1);
    path = url.substr(slash);
    return true;
}

namespace {

/* What the request handler needs, which lives as long as the daemon does. */
struct MbsAsContext {
    std::shared_ptr<RepairRegistry> registry;
    std::string serverHeader;
    MbsAsIngest::Settings ingest;
    MbsAsPull::Settings pull;
    MbsAsSessions sessions;
    std::mutex fetchMutex;  //!< one fetch at a time, so that the requests for an object that is being fetched wait for it and then find it
};

/* A publication that is being received: the request that is refused as soon as its header fields say so is kept as \p status, and the body that
   comes after it is dropped. */
struct Upload {
    unsigned status = 0;
    std::vector<unsigned char> body;
};

std::optional<std::string> requestHeader(struct MHD_Connection *connection, const char *name)
{
    const char *value = MHD_lookup_connection_value(connection, MHD_HEADER_KIND, name);
    if (!value) return std::nullopt;
    return std::string(value);
}

std::string makeBoundary()
{
    static std::mutex mutex;
    static std::mt19937_64 generator{std::random_device{}()};
    uint64_t a, b;
    {
        std::lock_guard<std::mutex> lock(mutex);
        a = generator();
        b = generator();
    }
    char text[48];
    std::snprintf(text, sizeof(text), "mbsas-%016llx%016llx", static_cast<unsigned long long>(a), static_cast<unsigned long long>(b));
    return text;
}

MHD_Result queue(struct MHD_Connection *connection, const mbsas::Reply &reply, const std::string &server_header)
{
    struct MHD_Response *response = MHD_create_response_from_buffer(reply.body.size(),
            const_cast<unsigned char *>(reply.body.data()), MHD_RESPMEM_MUST_COPY);
    if (!response) return MHD_NO;
    for (const auto &header : reply.headers) MHD_add_response_header(response, header.first.c_str(), header.second.c_str());
    if (!server_header.empty()) MHD_add_response_header(response, "Server", server_header.c_str());
    const MHD_Result result = MHD_queue_response(connection, reply.status, response);
    MHD_destroy_response(response);
    return result;
}

/* A request is over, whatever the way it ended: what was kept for the publication of it goes. */
void requestCompleted(void *, struct MHD_Connection *, void **con_cls, enum MHD_RequestTerminationCode)
{
    delete static_cast<Upload *>(*con_cls);
    *con_cls = nullptr;
}

std::string trimmed(std::string text)
{
    const auto first = text.find_first_not_of(" \t");
    if (first == std::string::npos) return std::string();
    text.erase(0, first);
    while (!text.empty() && (text.back() == ' ' || text.back() == '\t')) text.pop_back();
    return text;
}

/* A publication of an object to the MBS AS (PUT or POST), taken in as the request comes: the object is kept at the session and path of the URL, with the
   Content-Type of the request as its media type and its ETag, if it has one, as its entity tag. The answer is 201 for an object that was not held and 204
   for one that is replaced, as RFC 9110 clause 9.3.4 gives for PUT; one that is refused is answered 403 (the client is not one that may publish), 404 (the
   URL has no session or no path), 400 (a Content-Range, which a PUT must not carry), 413 (more than a session may keep) or 507 (nothing can be kept).
   Basis: 3GPP TS 26.502 V19.6.0, clause 4.3.4. */
MHD_Result publication(MbsAsContext &context, struct MHD_Connection *connection, const std::string &url, const char *upload_data,
                       size_t *upload_data_size, void **con_cls, const std::function<MHD_Result(const mbsas::Reply &)> &answer)
{
    auto *upload = static_cast<Upload *>(*con_cls);
    if (!upload) {
        // The header fields are in; what they allow to be decided is decided here, so that a body that is refused is not kept.
        upload = new Upload;
        *con_cls = upload;
        const union MHD_ConnectionInfo *peer = MHD_get_connection_info(connection, MHD_CONNECTION_INFO_CLIENT_ADDRESS);
        std::string session_id, path;
        const auto length = requestHeader(connection, "Content-Length");
        if (!peer || !context.ingest.allows(peer->client_addr)) {
            upload->status = 403;
        } else if (!MbsAsServer::splitUrl(url, session_id, path) || path.back() == '/') {
            upload->status = 404;
        } else if (!context.sessions.takesPublicationFor(session_id)) {
            // A standalone MBS AS takes publications for the sessions that it is told of.
            // Basis: 3GPP TS 26.502 V19.6.0, clause 4.3.4.
            upload->status = 404;
        } else if (requestHeader(connection, "Content-Range")) {
            upload->status = 400;
        } else if (length && !length->empty() && length->find_first_not_of("0123456789") == std::string::npos && length->size() <= 18 &&
                   std::stoull(*length) > context.registry->maxOctetsPerSession()) {
            upload->status = 413;
        }
        return MHD_YES;
    }
    if (*upload_data_size != 0) {
        if (!upload->status) {
            if (upload->body.size() + *upload_data_size > context.registry->maxOctetsPerSession()) {
                upload->status = 413;
                std::vector<unsigned char>().swap(upload->body);
            } else {
                upload->body.insert(upload->body.end(), upload_data, upload_data + *upload_data_size);
            }
        }
        *upload_data_size = 0;
        return MHD_YES;
    }

    mbsas::Reply reply;
    if (upload->status) {
        reply.status = upload->status;
        return answer(reply);
    }
    std::string session_id, path;
    MbsAsServer::splitUrl(url, session_id, path);
    RepairObjectStore::Object object;
    object.data = std::make_shared<const RepairObjectStore::Data>(std::move(upload->body));
    object.mediaType = trimmed(requestHeader(connection, "Content-Type").value_or(std::string()));
    object.entityTag = trimmed(requestHeader(connection, "ETag").value_or(std::string()));
    object.lastModified = std::chrono::system_clock::now();
    const auto now = RepairObjectStore::clock_type::now();
    const bool replaces = context.registry->get(session_id, path, now) != nullptr;
    if (!context.registry->put(session_id, path, std::move(object), now)) {
        reply.status = 507;
    } else {
        reply.status = replaces ? 204 : 201;
    }
    return answer(reply);
}

/* What came back from the MBSTF for an object. */
struct FetchState {
    long status = 0;
    std::vector<unsigned char> body;
    std::size_t limit = 0;
    bool tooLarge = false;
    std::string entityTag;
    std::string mediaType;
    std::string lastModified;
};

size_t onFetchedBody(char *data, size_t size, size_t count, void *user)
{
    auto *state = static_cast<FetchState *>(user);
    if (state->body.size() + size * count > state->limit) {
        state->tooLarge = true;
        return 0;
    }
    state->body.insert(state->body.end(), reinterpret_cast<unsigned char *>(data), reinterpret_cast<unsigned char *>(data) + size * count);
    return size * count;
}

size_t onFetchedHeader(char *data, size_t size, size_t count, void *user)
{
    auto *state = static_cast<FetchState *>(user);
    const std::string line(data, size * count);
    if (line.starts_with("HTTP/")) {
        // a new response (an interim one, or the one that follows it): what was read of the earlier one does not apply
        state->entityTag.clear();
        state->mediaType.clear();
        state->lastModified.clear();
        return size * count;
    }
    const auto colon = line.find(':');
    if (colon == std::string::npos) return size * count;
    std::string name = line.substr(0, colon);
    std::transform(name.begin(), name.end(), name.begin(), [](unsigned char c) { return std::tolower(c); });
    std::string value = trimmed(line.substr(colon + 1));
    while (!value.empty() && (value.back() == '\r' || value.back() == '\n')) value.pop_back();
    if (name == "etag") state->entityTag = value;
    else if (name == "content-type") state->mediaType = value;
    else if (name == "last-modified") state->lastModified = value;
    return size * count;
}

/* An object fetched from the MBSTF, or the status that says why not: 404 when the MBSTF does not have it, 504 when it did not answer in time, 502 for any
   other failure (it cannot be reached, it answers an error or a redirection, or the object is longer than a session may keep). */
struct Fetched {
    unsigned failure = 0;
    RepairObjectStore::Object object;
};

Fetched fetchObject(const MbsAsContext &context, const std::string &url)
{
    Fetched result;
    CURL *curl = curl_easy_init();
    if (!curl) {
        result.failure = 502;
        return result;
    }
    FetchState state;
    state.limit = context.registry->maxOctetsPerSession();
    const long timeout_ms = static_cast<long>(context.pull.timeout.count()) * 1000;
    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, onFetchedBody);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &state);
    curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, onFetchedHeader);
    curl_easy_setopt(curl, CURLOPT_HEADERDATA, &state);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, timeout_ms);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, std::min(timeout_ms, 10000L));
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
    curl_easy_setopt(curl, CURLOPT_PATH_AS_IS, 1L);
    const std::string ca_file = Curl::caFile();
    if (!ca_file.empty()) curl_easy_setopt(curl, CURLOPT_CAINFO, ca_file.c_str());
    const CURLcode code = curl_easy_perform(curl);
    curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &state.status);
    curl_easy_cleanup(curl);

    if (code == CURLE_OPERATION_TIMEDOUT) {
        ogs_warn("MBS AS: the MBSTF did not answer within %lld s for %s", static_cast<long long>(context.pull.timeout.count()), url.c_str());
        result.failure = 504;
    } else if (code != CURLE_OK) {
        ogs_warn("MBS AS: %s could not be fetched from the MBSTF: %s%s", url.c_str(), curl_easy_strerror(code), state.tooLarge ? " (the object is longer than a session may keep)" : "");
        result.failure = 502;
    } else if (state.status == 404 || state.status == 410) {
        result.failure = 404;
    } else if (state.status != 200) {
        ogs_warn("MBS AS: the MBSTF answered %ld for %s", state.status, url.c_str());
        result.failure = 502;
    } else {
        result.object.data = std::make_shared<const RepairObjectStore::Data>(std::move(state.body));
        result.object.entityTag = state.entityTag;
        result.object.mediaType = state.mediaType;
        const auto modified = state.lastModified.empty() ? std::nullopt : mbsas::detail::parseHttpDate(state.lastModified);
        result.object.lastModified = modified ? std::chrono::system_clock::from_time_t(*modified) : std::chrono::system_clock::now();
    }
    return result;
}

/* The object that a request names, from the registry or, when the server is set to pull and has not got it, from the MBSTF: what is fetched is kept in
   the registry as any object is (so it is not asked for again until its retention has run out), and only one fetch runs at a time, so that the requests
   that came while it ran find the object when they get their turn. Returns the object, or the status to answer when there is none.
   Basis: 3GPP TS 26.502 V19.6.0, clause 4.3.4. */
std::shared_ptr<const RepairObjectStore::Object> findObject(MbsAsContext &context, const std::string &session_id, const std::string &path, unsigned &failure)
{
    failure = 404;
    auto object = context.registry->get(session_id, path, RepairObjectStore::clock_type::now());
    if (object || !context.pull.enabled()) return object;
    if (!context.sessions.fetchesFor(session_id)) return nullptr; // not a session that this MBS AS is told of
    const auto source = context.pull.urlFor(session_id, path);
    if (!source) return nullptr;

    std::lock_guard<std::mutex> lock(context.fetchMutex);
    object = context.registry->get(session_id, path, RepairObjectStore::clock_type::now());
    if (object) return object;
    Fetched fetched = fetchObject(context, *source);
    if (fetched.failure) {
        failure = fetched.failure;
        return nullptr;
    }
    object = std::make_shared<const RepairObjectStore::Object>(fetched.object);
    context.registry->put(session_id, path, std::move(fetched.object), RepairObjectStore::clock_type::now());
    return object;
}

}  // namespace

static MHD_Result handleRequest(void *cls, struct MHD_Connection *connection, const char *url, const char *method,
                                const char *version, const char *upload_data, size_t *upload_data_size, void **con_cls)
{
    auto *server = static_cast<MbsAsContext *>(cls);
    const std::string http_method(method ? method : "");
    const std::string request_url(url ? url : "");
    /* Every answer is logged at debug level with the request that was made and the status given, which is what shows a repair at work. */
    auto answer = [&](const mbsas::Reply &reply) -> MHD_Result {
        const char *range = MHD_lookup_connection_value(connection, MHD_HEADER_KIND, "Range");
        ogs_debug("MBS AS: %s %s%s%s -> %u (%zu octets)", http_method.c_str(), request_url.c_str(), range ? " Range: " : "", range ? range : "", reply.status, reply.body.size());
        return queue(connection, reply, server->serverHeader);
    };

    // The objects that the MBSTF publishes are taken in, when the server is set to ingest them.
    if ((http_method == "PUT" || http_method == "POST") && server->ingest.enabled && request_url != mbsas::timeservice::path()) {
        return publication(*server, connection, request_url, upload_data, upload_data_size, con_cls, answer);
    }

    // A request has no body here; one that carries data has it taken and ignored, as libmicrohttpd asks of a handler.
    if (*upload_data_size != 0) {
        *upload_data_size = 0;
        return MHD_YES;
    }

    if (http_method != "GET" && http_method != "HEAD") {
        mbsas::Reply reply;
        reply.status = 405;
        reply.headers.emplace_back("Allow", server->ingest.enabled ? "GET, HEAD, PUT, POST" : "GET, HEAD");
        return answer(reply);
    }

    // The MBS AS hosts a time service, which the MBS Client may use to synchronise its clock.
    // Basis: 3GPP TS 26.502 V19.6.0, clause 4.2.7.
    if (request_url == mbsas::timeservice::path()) return answer(mbsas::timeservice::respond(http_method, std::chrono::system_clock::now()));

    std::string session_id, path;
    std::shared_ptr<const RepairObjectStore::Object> object;
    unsigned failure = 404;
    if (url && MbsAsServer::splitUrl(url, session_id, path)) object = findObject(*server, session_id, path, failure);
    if (!object) {
        mbsas::Reply reply;
        reply.status = failure;
        return answer(reply);
    }

    /* Many requests for the objects of a session may be better served by the broadcast/multicast repair session.
       Basis: 3GPP TS 26.346 V19.3.0, clause 9.3.7.3. */
    if (const auto redirect = RepairRedirect::decide(session_id, http_method == "GET", std::chrono::steady_clock::now())) {
        return answer(mbsas::redirectToRepairSession(redirect->uri, redirect->sessionDescription));
    }

    mbsas::Conditions conditions;
    conditions.ifMatch = requestHeader(connection, "If-Match");
    conditions.ifNoneMatch = requestHeader(connection, "If-None-Match");
    conditions.ifModifiedSince = requestHeader(connection, "If-Modified-Since");
    conditions.ifRange = requestHeader(connection, "If-Range");
    conditions.range = requestHeader(connection, "Range");
    return answer(mbsas::respond(http_method, conditions, *object, makeBoundary()));
}

MbsAsServer::MbsAsServer(const struct sockaddr_storage &address, const std::shared_ptr<RepairRegistry> &registry, const std::string &server_header,
                         std::chrono::seconds housekeeping, const std::optional<TlsFiles> &tls, const MbsAsIngest::Settings &ingest,
                         const MbsAsPull::Settings &pull, const MbsAsSessions &sessions)
    :m_daemon(nullptr), m_context(nullptr), m_registry(registry), m_tlsEnabled(tls.has_value()), m_housekeepingStop(false)
{
    if (tls) {
        /* Never a cleartext fallback: a certificate that cannot be used leaves the server off. */
        std::string error;
        if (!loadTlsPem(*tls, m_tlsPem, error)) {
            ogs_error("The MBS AS is configured for TLS but %s", error.c_str());
            return;
        }
    }
    // The daemon's own copy of what the handler needs: a pointer that lives as long as the daemon does.
    auto *context = new MbsAsContext{registry, server_header, ingest, pull, sessions};
    /* MHD_USE_ERROR_LOG: without it a refusal to start returns NULL with no reason given. */
    /* A fetch from the MBSTF takes as long as the MBSTF does, so a server that pulls gives each connection a thread, and closes one that has
       been idle for a minute. */
    const unsigned flags = MHD_USE_SELECT_INTERNALLY | MHD_USE_ERROR_LOG | (pull.enabled() ? MHD_USE_THREAD_PER_CONNECTION : 0);
    m_daemon = startMhdDaemon(flags, handleRequest, context, reinterpret_cast<const struct sockaddr *>(&address), requestCompleted, nullptr,
                              tls ? &m_tlsPem : nullptr, pull.enabled() ? 60 : 0);
    if (!m_daemon) {
        ogs_error(tls ? "The MBS AS could not start with TLS: its address is in use, or the TLS library refused the certificate or the key"
                      : "The MBS AS could not listen on its configured address");
        delete context;
        return;
    }
    m_context = context;
    if (housekeeping.count() > 0) {
        m_housekeeping = std::thread([this, housekeeping]() {
            std::unique_lock<std::mutex> lock(m_housekeepingMutex);
            while (!m_housekeepingStop) {
                if (m_housekeepingWake.wait_for(lock, housekeeping, [this]() { return m_housekeepingStop; })) break;
                lock.unlock();
                const auto dropped = m_registry->purgeExpired(RepairObjectStore::clock_type::now());
                if (dropped) ogs_debug("MBS AS: dropped %zu repair objects whose retention had run out", dropped);
                lock.lock();
            }
        });
    }
}

MbsAsServer::~MbsAsServer()
{
    {
        std::lock_guard<std::mutex> lock(m_housekeepingMutex);
        m_housekeepingStop = true;
    }
    m_housekeepingWake.notify_all();
    if (m_housekeeping.joinable()) m_housekeeping.join();
    if (m_daemon) MHD_stop_daemon(m_daemon);
    delete static_cast<MbsAsContext *>(m_context);
}

uint16_t MbsAsServer::port() const
{
    if (!m_daemon) return 0;
    const union MHD_DaemonInfo *info = MHD_get_daemon_info(m_daemon, MHD_DAEMON_INFO_BIND_PORT);
    return info ? info->port : 0;
}

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
