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

#include <microhttpd.h>

#include <chrono>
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
    if (url && MbsAsServer::splitUrl(url, session_id, path)) {
        object = server->registry->get(session_id, path, RepairObjectStore::clock_type::now());
    }
    if (!object) {
        mbsas::Reply reply;
        reply.status = 404;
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
                         std::chrono::seconds housekeeping, const std::optional<TlsFiles> &tls, const MbsAsIngest::Settings &ingest)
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
    auto *context = new MbsAsContext{registry, server_header, ingest};
    /* MHD_USE_ERROR_LOG: without it a refusal to start returns NULL with no reason given. */
    m_daemon = startMhdDaemon(MHD_USE_SELECT_INTERNALLY | MHD_USE_ERROR_LOG, handleRequest, context,
                              reinterpret_cast<const struct sockaddr *>(&address), requestCompleted, nullptr, tls ? &m_tlsPem : nullptr);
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
