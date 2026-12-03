/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: Push Object Ingester
 ******************************************************************************
 * Copyright: (C)2025 British Broadcasting Corporation
 * Author(s): Dev Audsin <dev.audsin@bbc.co.uk>
 * License: 5G-MAG Public License v1
 *
 * For full license terms please see the LICENSE file distributed with this
 * program. If this file is missing then the license can be retrieved from
 * https://drive.google.com/file/d/1cinCiA778IErENZ3JN52VFW-1ffHpx7Z/view
 */

#include <arpa/inet.h>
#include <sys/socket.h>

#include <memory>
#include <stdexcept>
#include <utility>
#include <chrono>
#include <format>
#include <iostream>
#include <string>

#include <microhttpd.h>
#include <netdb.h>
#include <uuid/uuid.h>

#include "ogs-sbi.h" // include before "common.hh" to ensure correct logging domain

#include "common.hh"
#include "App.hh"
#include "Open5GSSBIServer.hh"
#include "hash.hh"
#include "ObjectListController.hh"
#include "ObjectStore.hh"
#include "ServerIdentification.hh"
#include "mbstf-version.h"

#include "PushObjectIngester.hh"

MBSTF_NAMESPACE_START

//static MHD_Result gatherHeaders(void *cls, MHD_ValueKind kind, char const *key, char const *value);
static void request_completion_callback(void *cls, struct MHD_Connection *connection, void **con_cls,
                                        enum MHD_RequestTerminationCode termination_code);
static MHD_Result handle_request(void *cls, struct MHD_Connection *connection, const char *url, const char *method,
                                 const char *version, const char *upload_data, size_t *upload_data_size, void **con_cls);
static std::optional<PushObjectIngester::Request::time_type> parse_http_date_time(const std::optional<std::string> &date_time_str);
static void add_server_header(struct MHD_Response *response);

/********************** PushObjectIngester::Request ***********************/

PushObjectIngester::Request::Request(struct MHD_Connection *mhd_connection, PushObjectIngester &poi)
    :m_mhdConnection(mhd_connection)
    ,m_mhdResponse(nullptr)
    ,m_pushObjectIngester(poi)
    ,m_objectId()
    ,m_method()
    ,m_urlPath()
    ,m_protocolVersion()
    ,m_etag()
    ,m_contentType()
    ,m_expires()
    ,m_lastModified()
    ,m_bodyBlocks()
    ,m_totalBodySize(0)
    ,m_statusCode(0)
    ,m_errorReason()
    ,m_errorDetail()
    ,m_noMoreBodyData(false)
    ,m_mutex(new std::recursive_mutex)
    ,m_condVar()
{
}

bool PushObjectIngester::Request::addBodyBlock(const std::vector<unsigned char> &body_block)
{
    std::lock_guard<std::recursive_mutex> lock(*m_mutex);
    m_bodyBlocks.push_back(body_block);
    m_totalBodySize += body_block.size();

    return true;
}

void PushObjectIngester::Request::completed(struct MHD_Connection *connection,
                                            enum MHD_RequestTerminationCode term_code)
{
    std::lock_guard<std::recursive_mutex> lock(*m_mutex);

    ogs_debug("PushObjectIngester::Request::terminated(%p, %u)", connection, term_code);
    ogs_info("End of request for %s", std::string(m_urlPath).c_str());
    m_noMoreBodyData = true;
    m_condVar.notify_all();
    // if (term_code != MHD_REQUEST_TERMINATED_COMPLETED_OK) m_pushObjectIngester.emitObjectIngestFailedEvent();
}

bool PushObjectIngester::Request::setError(unsigned int status_code, const std::string &reason,
                                           const std::string &detail)
{
    if (m_noMoreBodyData) return false;
    m_statusCode = status_code;
    m_errorReason = reason;
    m_errorDetail = detail;
    return true;
}

std::optional<std::string> PushObjectIngester::Request::getHeader(const std::string &field) const
{
    std::lock_guard<std::recursive_mutex> lock(*m_mutex);

    const char *ret = MHD_lookup_connection_value(m_mhdConnection, MHD_HEADER_KIND, field.c_str());

    if (ret == nullptr) {
        return std::nullopt; // No value found
    }

    return std::string(ret); // Wrap the string in std::optional
}

void PushObjectIngester::Request::processRequest()
{
    auto now = std::chrono::system_clock::now();
    const auto &last_modified = m_lastModified.value_or(now);

    /* An object with no media type cannot be described conformantly: TS 26.517 V18.6.0 clause 6.2.1
       binds the MBSTF to the MBMS Download Profile, and TS 26.346 V18.2.0 clause L.4.2 lists
       Content-Type first among the attributes that “shall be carried in the FDT sent by the FLUTE
       sender”.

       A pushing client that sends none is refused (400) rather than inferred from the object name
       or guessed from its content. This reference implementation is what an MBS Application
       Provider integrates against, and covering for one that omits Content-Type would hide the
       shortcoming an integrator needs to see. Raised by review on
       5G-MAG/rt-mbs-transport-function#74, which had this MBSTF inferring the type before this. */
    if (!m_contentType || m_contentType->empty()) {
        throw std::runtime_error(std::string("the pushed object [") + m_urlPath +
                                 "] carried no Content-Type; an object with no media type cannot be "
                                 "carried in a conformant FDT");
    }
    std::string content_type(*m_contentType);

    std::string url(m_urlPath);
    if (url.front() == '/') {
        url = m_pushObjectIngester.getIngestServerPrefix() + url.substr(1,url.size()-1);
    }

    std::optional<std::string> object_distrib_base_url = std::nullopt;
    try {
        ObjectController &control(dynamic_cast<ObjectController&>(m_pushObjectIngester.controller()));
        object_distrib_base_url = control.getObjectDistributionBaseUrl();
    } catch (std::bad_cast &ex) {
        // Ignore bad cast, we just won't set the distribution base url if this happens
    }

    {
        std::ostringstream oss;
        oss << "Object transferring to ObjectStore: content-type=" << content_type << ", url=" << url << ", id=" << m_urlPath << ", modified=" << last_modified;
        ogs_debug("%s", oss.str().c_str());
    }

    ObjectStore::Metadata metadata(m_objectId, content_type, url, url, m_urlPath, last_modified, m_pushObjectIngester.getIngestServerPrefix(), object_distrib_base_url);
    metadata.cacheExpires(m_expires?m_expires.value():(std::chrono::system_clock::now() + std::chrono::minutes(ObjectStore::Metadata::cacheExpiry())));

    // Pull all body blocks together into one vector
    std::vector<unsigned char> body;
    ogs_debug("Building body of %zu bytes", m_totalBodySize);
    body.reserve(m_totalBodySize);
    for (auto& block : m_bodyBlocks) {
        ogs_debug("Adding body block of %zu bytes", block.size());
        body.insert(body.end(), block.begin(), block.end());
    }

    if (m_objectId.empty()) {
        m_objectId = m_pushObjectIngester.controller().nextObjectId();
    }

    m_pushObjectIngester.objectStore()->addObject(m_objectId, std::move(body), std::move(metadata), true);
    m_statusCode = 200;
}

void PushObjectIngester::Request::requestHandler(struct MHD_Connection *connection)
{
    std::lock_guard<std::recursive_mutex> lock(*m_mutex);
    m_mhdConnection = connection;
    m_mhdResponse = MHD_create_response_from_buffer(0, NULL, MHD_RESPMEM_PERSISTENT);

    ogs_debug("Request::requestHandler: url = %s, method = %s", m_urlPath.c_str(), m_method.c_str());

    //if (m_urlPath.substr(0, 4) != "http" || m_urlPath.substr(0, 2) == "//") {
    //    setError(404, "Not Found");
    //} else
    if (m_method != "PUSH" && m_method != "PUT" && m_method != "POST") {
        setError(405, "Method Not Allowed");
    } else {
        try {
            processRequest();
        } catch (std::runtime_error &ex) {
            ogs_warn("Failed to accept pushed object: %s", ex.what());
            setError(400, "Bad Request", ex.what());
        }
    }

    if (m_statusCode >= 400 && m_statusCode <= 499) {
        m_pushObjectIngester.emitObjectIngestFailedEvent(m_urlPath, ObjectIngester::IngestFailedEvent::CLIENT_ERROR);
    } else if (m_statusCode >= 500 && m_statusCode <= 599) {
        m_pushObjectIngester.emitObjectIngestFailedEvent(m_urlPath, ObjectIngester::IngestFailedEvent::SERVER_ERROR);
    }

    /* setError() recorded a detail: the empty response created above answers nothing back to the
       pushing client, which is no better than the bare status code review on
       5G-MAG/rt-mbs-transport-function#74 asked this not to be -- an integrator whose object was
       refused needs to be told why, not left to read the MBSTF's own log. Replaced rather than
       reused: MHD ties a response object to the memory mode it was created with, and the original
       was created MHD_RESPMEM_PERSISTENT over a zero-length, static buffer. MHD_RESPMEM_MUST_COPY
       copies m_errorDetail's bytes immediately, so the response remains valid once this function
       returns and the string is destroyed. No ProblemDetails structure: TS 26.517 does not define
       an error body for this interface, so inventing one here would be a schema resting on
       nothing; plain text says exactly what went wrong without asserting a format nobody defined. */
    if (!m_errorDetail.empty()) {
        MHD_destroy_response(m_mhdResponse);
        m_mhdResponse = MHD_create_response_from_buffer(m_errorDetail.size(),
                                                        const_cast<char*>(m_errorDetail.data()),
                                                        MHD_RESPMEM_MUST_COPY);
        MHD_add_response_header(m_mhdResponse, "Content-Type", "text/plain");
    }

    add_server_header(m_mhdResponse);

    ogs_info("Queue response (%u) for %s to microhttpd", m_statusCode, m_urlPath.c_str());
    // Queue the request
    MHD_queue_response(connection, m_statusCode, m_mhdResponse);
    MHD_destroy_response(m_mhdResponse);
}

MHD_Result PushObjectIngester::Request::queueRefusal(struct MHD_Connection *connection)
{
    std::lock_guard<std::recursive_mutex> lock(*m_mutex);
    if (m_statusCode < 400) setError(500, "Internal Server Error", "the push was refused");
    /* Same body rule as requestHandler(): the recorded detail as plain text, copied so it outlives
       this call. */
    struct MHD_Response *response = MHD_create_response_from_buffer(m_errorDetail.size(),
                                                                    const_cast<char*>(m_errorDetail.data()),
                                                                    MHD_RESPMEM_MUST_COPY);
    if (!m_errorDetail.empty()) MHD_add_response_header(response, "Content-Type", "text/plain");
    add_server_header(response);
    ogs_info("Refusing push of %s with %u %s", m_urlPath.c_str(), m_statusCode, m_errorReason.c_str());
    /* Reported as requestHandler() reports a failed push, so a refused push also counts toward
       mbstf.consecutiveIngestFailuresBeforeDeactivate. */
    if (m_statusCode >= 400 && m_statusCode <= 499) {
        m_pushObjectIngester.emitObjectIngestFailedEvent(m_urlPath, ObjectIngester::IngestFailedEvent::CLIENT_ERROR);
    } else if (m_statusCode >= 500 && m_statusCode <= 599) {
        m_pushObjectIngester.emitObjectIngestFailedEvent(m_urlPath, ObjectIngester::IngestFailedEvent::SERVER_ERROR);
    }
    MHD_Result rv = MHD_queue_response(connection, m_statusCode, response);
    MHD_destroy_response(response);
    return rv;
}

std::string PushObjectIngester::Request::reprString() const
{
    std::ostringstream oss;
    oss << "PushObjectIngester::Request().method(\"" << m_method << "\").urlPath(\"" << m_urlPath << "\").protocolVersion(\""
        << m_protocolVersion << "\")";
    if (m_etag) {
        oss << ".etag(\"" << m_etag.value() << "\")";
    }
    if (m_contentType) {
        oss << ".contentType(\"" << m_contentType.value() << "\")";
    }
    if (m_expires) {
        oss << ".expiryTime(\"" << m_expires.value() << "\")";
    }
    if (m_lastModified) {
        oss << ".lastModified(\"" << m_lastModified.value() << "\")";
    }

    return oss.str();
}

/********************** PushObjectIngester::ObjectPushEvent ***************/

PushObjectIngester::ObjectPushEvent *PushObjectIngester::ObjectPushEvent::makeStartEvent(const std::shared_ptr<Request> &request)
{
    return new PushObjectIngester::ObjectPushEvent(PushObjectIngester::ObjectPushEvent::start_event_name, request);
}

PushObjectIngester::ObjectPushEvent *PushObjectIngester::ObjectPushEvent::makeBlockReceivedEvent(const std::shared_ptr<Request> &request)
{
    return new PushObjectIngester::ObjectPushEvent(PushObjectIngester::ObjectPushEvent::block_received_event_name, request);
}

PushObjectIngester::ObjectPushEvent *PushObjectIngester::ObjectPushEvent::makeTrailersReceivedEvent(const std::shared_ptr<Request> &request)
{
    return new PushObjectIngester::ObjectPushEvent(PushObjectIngester::ObjectPushEvent::trailers_received_event_name, request);
}

PushObjectIngester::ObjectPushEvent::~ObjectPushEvent()
{
}

PushObjectIngester::ObjectPushEvent::ObjectPushEvent(const std::string &typ, const std::shared_ptr<Request> &request)
    :Event(typ)
    ,m_request(request)
{
}

/********************** PushObjectIngester ********************************/

PushObjectIngester::~PushObjectIngester()
{
    abort(); // Stop the worker thread first
    stop();  // Then stop the HTTP daemon
}

/* PushObjectIngester::generateUUID() was declared but never defined, so nothing could call it. The
   body matches the other four definitions of the same helper in this component
   (ObjectListController.cc:163 and the rest), rather than introducing a different scheme. */
std::string PushObjectIngester::generateUUID() {
    uuid_t uuid;
    uuid_generate_random(uuid);
    char uuid_str[37];
    uuid_unparse(uuid, uuid_str);
    return std::string(uuid_str);
}

/* Shared-port mode statics. See the declarations in PushObjectIngester.hh for why this exists. */
std::mutex PushObjectIngester::s_sharedLifecycleMtx;
std::recursive_mutex PushObjectIngester::s_sharedMtx;
struct MHD_Daemon *PushObjectIngester::s_sharedDaemon = nullptr;
std::map<std::string, std::shared_ptr<PushObjectIngester::SharedLink> > PushObjectIngester::s_sharedIngesters;
struct sockaddr_storage PushObjectIngester::s_sharedSockaddr = {};
TlsPem PushObjectIngester::s_sharedTlsPem;
bool PushObjectIngester::s_sharedTls = false;

bool PushObjectIngester::sharedPortConfigured()
{
    /* A fixed port, not merely a configured address. mbstf.httpPushIngest with "port: 0" asks for an
       ephemeral port, which is what the per-ingester daemons already give and is what the shipped
       demo configuration sets; treating that as shared mode would move those deployments onto one
       daemon while still not giving them a port they can publish, which is the whole point of the
       option. So port zero keeps the previous behaviour. */
    auto ctx = App::self().context();
    if (!ctx) return false;
    const auto &address = ctx->pushIngest.address;
    if (!address.has_value()) return false;
    return sockaddrPort(&address.value()) != 0;
}

struct sockaddr_storage PushObjectIngester::ownDaemonAddress(const std::optional<struct sockaddr_storage> &configured)
{
    struct sockaddr_storage address = {};
    if (configured) {
        address = *configured;
        if (address.ss_family == AF_INET) {
            reinterpret_cast<struct sockaddr_in *>(&address)->sin_port = htons(0);
        } else if (address.ss_family == AF_INET6) {
            reinterpret_cast<struct sockaddr_in6 *>(&address)->sin6_port = htons(0);
        }
        return address;
    }
    address.ss_family = AF_INET;
    reinterpret_cast<struct sockaddr_in *>(&address)->sin_addr.s_addr = htonl(INADDR_ANY);
    reinterpret_cast<struct sockaddr_in *>(&address)->sin_port = htons(0);
    return address;
}

std::string PushObjectIngester::ownDaemonUrlHost(bool tls, const std::optional<std::string> &advertise, bool bound_to_wildcard,
                                                 const std::string &domain, const std::string &ip_address)
{
    const auto bracketed = [](const std::string &host) { return host.find(':') != std::string::npos ? "[" + host + "]" : host; };
    /* Under TLS the clients check the name against the certificate, so the advertised name, when one is configured, is the host of the URL;
       without TLS the URL is what it always was. */
    if (tls && advertise && !advertise->empty()) return bracketed(*advertise);
    /* A daemon bound to one address is reached at that address. The name that a reverse lookup of it gives need not lead back to it: every
       address of 127.0.0.0/8 is "localhost" on some hosts, which is 127.0.0.1. */
    if (!bound_to_wildcard && !ip_address.empty()) return bracketed(ip_address);
    if (!domain.empty()) return domain;
    return ip_address;
}

uint16_t PushObjectIngester::sockaddrPort(const void *addr)
{
    const struct sockaddr_storage *ss = reinterpret_cast<const struct sockaddr_storage*>(addr);
    if (!ss) return 0;
    if (ss->ss_family == AF_INET) {
        return ntohs(reinterpret_cast<const struct sockaddr_in*>(ss)->sin_port);
    }
    if (ss->ss_family == AF_INET6) {
        return ntohs(reinterpret_cast<const struct sockaddr_in6*>(ss)->sin6_port);
    }
    return 0;
}

bool PushObjectIngester::splitSharedPath(const char *url, std::string &segment, std::string &object_path)
{
    if (!url || url[0] != '/') return false;
    const std::string path(url + 1);                 /* drop the leading '/' */
    const auto slash = path.find('/');
    segment = path.substr(0, slash);
    if (segment.empty()) return false;               /* "/" or "//..." routes to nothing */

    /* What follows the discriminator keeps its leading '/', so a child sees exactly the path it
       would have seen on a port of its own. A push straight to the discriminator with nothing after
       it addresses the session's root, which is "/". */
    object_path = (slash == std::string::npos) ? std::string("/") : path.substr(slash);
    return true;
}

std::shared_ptr<PushObjectIngester::SharedLink> PushObjectIngester::routeSharedRequest(const char *url, std::string &object_path)
{
    std::string segment;
    if (!splitSharedPath(url, segment, object_path)) return nullptr;

    std::lock_guard<std::recursive_mutex> lock(s_sharedMtx);
    auto it = s_sharedIngesters.find(segment);
    if (it == s_sharedIngesters.end()) return nullptr;
    return it->second;
}

std::string PushObjectIngester::joinSharedDaemon()
{
    std::lock_guard<std::mutex> lifecycle(s_sharedLifecycleMtx);
    std::lock_guard<std::recursive_mutex> lock(s_sharedMtx);

    if (!s_sharedDaemon) {
        auto ctx = App::self().context();
        if (!ctx || !ctx->pushIngest.address.has_value()) return std::string();
        memcpy(&s_sharedSockaddr, &ctx->pushIngest.address.value(), sizeof(s_sharedSockaddr));

        /* TS 26.517 V19.3.0 clause 8.2.1.3: the endpoint of the MBSTF at Nmb8 "shall comply with the general provisions specified in
           clause 8.2.1.1", which has TLS supported. With a tls block the server is HTTPS and nothing else; a certificate that cannot be
           used leaves it off, and an ingest session then finds no server (its own daemon would need the same certificate). */
        s_sharedTls = false;
        if (ctx->pushIngest.tls) {
            std::string error;
            if (!loadTlsPem(*ctx->pushIngest.tls, s_sharedTlsPem, error)) {
                ogs_error("The object push server is configured for TLS but %s", error.c_str());
                return std::string();
            }
            s_sharedTls = true;
        }
        s_sharedDaemon = startMhdDaemon(MHD_USE_SELECT_INTERNALLY | MHD_USE_ERROR_LOG, handle_request, nullptr,
                                        reinterpret_cast<const struct sockaddr *>(&s_sharedSockaddr),
                                        request_completion_callback, nullptr, s_sharedTls ? &s_sharedTlsPem : nullptr);
        if (!s_sharedDaemon) {
            ogs_error("Could not bind the configured object push address%s; falling back to an "
                      "ephemeral port of the same address for this ingest session", s_sharedTls ? " with its TLS certificate" : "");
            s_sharedTls = false;
            return std::string();
        }
        ogs_info("Object push server listening on the configured address for all ingest sessions (%s)", s_sharedTls ? "HTTPS" : "HTTP");
    }

    /* A fresh discriminator per ingester, which is what keeps sessions apart on one port. */
    std::string segment;
    do {
        segment = generateUUID();
    } while (s_sharedIngesters.count(segment));
    m_sharedLink = std::make_shared<SharedLink>(this);
    s_sharedIngesters[segment] = m_sharedLink;
    return segment;
}

void PushObjectIngester::leaveSharedDaemon()
{
    std::lock_guard<std::mutex> lifecycle(s_sharedLifecycleMtx);
    std::string segment;
    std::shared_ptr<SharedLink> link;
    {
        std::lock_guard<std::recursive_mutex> lock(m_mtx);
        segment = m_sharedPathSegment;
        link = m_sharedLink;
    }
    if (segment.empty()) return;

    /* Taken out of the registry first, so no new request is routed to this ingester. */
    {
        std::lock_guard<std::recursive_mutex> lock(s_sharedMtx);
        s_sharedIngesters.erase(segment);
    }
    /* A handler that is working on this ingester holds the link's lock, so this waits for the chunk it is
       handling and no longer; after it the link says there is no ingester, and a later chunk of an upload
       still in progress, or its completion, refuses or skips instead of touching a freed object. Not
       called with m_mtx held, which that handler also takes. */
    if (link) {
        std::lock_guard<std::recursive_mutex> lock(link->mtx);
        link->ingester = nullptr;
    }
    {
        std::lock_guard<std::recursive_mutex> lock(m_mtx);
        m_sharedPathSegment.clear();
        m_sharedLink.reset();
    }

    /* The daemon is stopped without s_sharedMtx held: stopping joins the daemon's thread, and a handler
       on that thread takes s_sharedMtx to route a request. */
    struct MHD_Daemon *daemon = nullptr;
    {
        std::lock_guard<std::recursive_mutex> lock(s_sharedMtx);
        if (s_sharedIngesters.empty() && s_sharedDaemon) {
            daemon = s_sharedDaemon;
            s_sharedDaemon = nullptr;
        }
    }
    if (daemon) {
        MHD_stop_daemon(daemon);
        ogs_info("Object push server stopped, no ingest sessions remain");
    }
}

bool PushObjectIngester::start()
{
    if (m_mhdDaemon) return false;
    if (!m_sharedPathSegment.empty()) return false;   /* already attached to the shared daemon */

    /* With an address configured, every ingest session is reached through one daemon on it and told
       apart by a path segment, so a container can publish a port it knows in advance. Falls through
       to a daemon of its own when nothing is configured, or when binding the configured address
       failed, which keeps an existing deployment working exactly as before. */
    if (sharedPortConfigured()) {
        std::string segment = joinSharedDaemon();
        if (!segment.empty()) {
            std::lock_guard<std::recursive_mutex> lock(m_mtx);
            m_sharedPathSegment = segment;
            m_condVar.notify_all();     /* getIngestServerPrefix() waits on this */
            return true;
        }
    }

    ogs_info("PushObjectIngester[%p]::start(): Starting MHD", this);
    const auto ctx = App::self().context();
    m_sockaddr = ownDaemonAddress(ctx ? ctx->pushIngest.address : std::nullopt);

    {
        std::lock_guard<std::recursive_mutex> lock(m_mtx);
        /* The same certificate as the shared daemon would use (clause 8.2.1.3 of TS 26.517 V19.3.0, as there): no certificate that works, no
           daemon, and not a cleartext one in its place. */
        m_tls = false;
        bool tls_usable = true;
        if (ctx && ctx->pushIngest.tls) {
            std::string error;
            tls_usable = loadTlsPem(*ctx->pushIngest.tls, m_tlsPem, error);
            if (tls_usable) m_tls = true;
            else ogs_error("The object push server is configured for TLS but %s", error.c_str());
        }
        /* MHD_USE_ERROR_LOG: without it MHD_start_daemon() fails silently, returning NULL with no
           reason given, which left a refusal to start indistinguishable from any other. */
        m_mhdDaemon = tls_usable ? startMhdDaemon(MHD_USE_SELECT_INTERNALLY | MHD_USE_ERROR_LOG, handle_request, this,
                                                  reinterpret_cast<const struct sockaddr *>(&m_sockaddr),
                                                  request_completion_callback, this, m_tls ? &m_tlsPem : nullptr)
                                 : nullptr;
        if (!m_mhdDaemon && tls_usable && ctx && ctx->pushIngest.address) {
            /* The configured address is the only one that is tried: not the wildcard address in its place, which would put the push server on
               every interface of the host. */
            char host[NI_MAXHOST] = "?";
            getnameinfo(reinterpret_cast<const struct sockaddr *>(&m_sockaddr), sizeof(m_sockaddr), host, sizeof(host), nullptr, 0, NI_NUMERICHOST);
            ogs_error("Could not bind the configured object push address %s (mbstf.httpPushIngest) for this ingest session; no other address is "
                      "used in its place", host);
        }
        m_condVar.notify_all();
        // emitObjectPushListeningEvent();
    }
    ogs_debug("PushObjectIngester[%p]::start(): Started MHD (%p)", this, m_mhdDaemon);

    return m_mhdDaemon != 0;
}

bool PushObjectIngester::stop()
{
    bool shared;
    {
        std::lock_guard<std::recursive_mutex> lock(m_mtx);
        m_stopped = true;
        m_condVar.notify_all();     /* ends a wait in getIngestServerPrefix() */
        shared = !m_sharedPathSegment.empty();
    }

    /* Without m_mtx: a handler holding the link takes m_mtx, and leaving waits for that handler. */
    if (shared) {
        leaveSharedDaemon();
        return true;
    }

    std::lock_guard<std::recursive_mutex> lock(m_mtx);

    ogs_debug("PushObjectIngester[%p]::stop(): Stopping MHD (%p)", this, m_mhdDaemon);

    if (m_mhdDaemon == 0) return false;

    MHD_stop_daemon(m_mhdDaemon);
    // emitObjectPushClosedEvent();

    m_activeRequests.clear();

    // Forget the old daemon
    m_mhdDaemon = 0;

    return true;
}

bool PushObjectIngester::addRequest(const std::shared_ptr<PushObjectIngester::Request> &req)
{
    {
        std::lock_guard<std::recursive_mutex> lock(m_mtx);
        m_activeRequests.push_back(req);
        ogs_debug( "Added new request, there are now %ld active requests", m_activeRequests.size());
    }
    ObjectPushEvent *evt = ObjectPushEvent::makeStartEvent(req);
    bool result = sendEventSynchronous(*evt);
    if (result) {
        ogs_debug("Request accepted, receiving...");
    }
    delete evt;
    return result;
}

void PushObjectIngester::removeRequest(const std::shared_ptr<PushObjectIngester::Request> &req)
{

    std::lock_guard<std::recursive_mutex> lock(m_mtx);
    for (std::list<std::shared_ptr<PushObjectIngester::Request> >::iterator it = m_activeRequests.begin();
         it != m_activeRequests.end();
         ++it) {
        if (*it == req) {
            it = m_activeRequests.erase(it);
            ogs_info("Removing request. There are now %ld active requests.", m_activeRequests.size());
            break;
        }
    }
}

void PushObjectIngester::doObjectIngest() {
    if (workerCancelled()) return;
    if (start()) {
        /* The worker thread is no longer needed once the push server runs, but the event thread is:
           the server reports push failures through it (requestHandler() emits IngestFailedEvent
           asynchronously), and abort() stopped it, so every failure reported after a successful start
           was dropped and none reached the MBSF as DATA_INGEST_FAILURE. The destructor's abort() still
           stops it at teardown. */
        endWorkerLoop();
        return;
    }
    /* start() failed: MHD would not start a daemon for this ingest point. ObjectIngester::workerLoop()
       calls this again at once, so returning here retried without pause, for ever: the thread spun at
       full load, the process stopped answering in time, and its NRF registration lapsed, so every MBSF
       then reported "No MBSTF was found in the network". Nothing sets a retry interval or a retry
       limit, so rather than invent one this reports the failure and stops. */
    ogs_error("PushObjectIngester[%p]: could not start the push ingest server; reporting the session as "
              "failed to start rather than retrying", this);
    /* Not reported as a failed ingest: no data was ingested or refused, the session could not start.
       The Distribution Session reads startFailed() once set-up completes and records
       SERVICE_MANAGEMENT_FAILURE. An IngestFailedEvent here raced that, and when it arrived after the
       subscriptions also reported DATA_INGEST_FAILURE. */
    {
        /* getIngestServerPrefix() is waiting for a daemon that will now never exist, on the thread
           setting up the Distribution Session; without this it waited for ever and the MBSTF stopped
           serving altogether, which is what the MBSF then reported as no MBSTF in the network. */
        std::lock_guard<std::recursive_mutex> lock(m_mtx);
        m_startFailed = true;
        m_condVar.notify_all();
    }
    endWorkerLoop();
}

void PushObjectIngester::addedBodyBlock(const std::shared_ptr<Request> &request, std::vector<unsigned char>::size_type block_size,
                        std::vector<unsigned char>::size_type body_size)
{
    std::shared_ptr<Event> evt(ObjectPushEvent::makeBlockReceivedEvent(request));
    sendEventAsynchronous(evt);
}

const std::string &PushObjectIngester::getIngestServerPrefix()
{
    /* Shared-port mode has no daemon of its own, so the address comes from what the shared one was
       bound to and the UUID segment is appended. */
    std::string shared_segment;
    {
        /* start() runs on another thread, so this may be asked before it has chosen between the shared daemon
           and one of its own. Either outcome ends the wait; shared mode never sets m_mhdDaemon. Only while the
           prefix is not known yet, and not after stop() or a cancelled worker, which would never end it. */
        std::lock_guard<std::recursive_mutex> lock(m_mtx);
        while (m_urlPrefix.empty() && !m_mhdDaemon && !m_startFailed && m_sharedPathSegment.empty() &&
               !m_stopped && !workerCancelled()) {
            m_condVar.wait_for(m_mtx, std::chrono::milliseconds(100));
        }
        shared_segment = m_sharedPathSegment;
    }
    if (!shared_segment.empty()) {
        if (m_urlPrefix.empty()) {
            std::lock_guard<std::recursive_mutex> lock(s_sharedMtx);
            socklen_t addr_len = sizeof(s_sharedSockaddr);
            char host[NI_MAXHOST];
            std::string addr;
            if (getnameinfo(reinterpret_cast<struct sockaddr*>(&s_sharedSockaddr), addr_len, host,
                            sizeof(host), nullptr, 0, NI_NUMERICHOST) == 0) {
                addr = host;
            }
            unsigned port = 0;
            if (s_sharedSockaddr.ss_family == AF_INET) {
                port = ntohs(reinterpret_cast<struct sockaddr_in*>(&s_sharedSockaddr)->sin_port);
            } else if (s_sharedSockaddr.ss_family == AF_INET6) {
                port = ntohs(reinterpret_cast<struct sockaddr_in6*>(&s_sharedSockaddr)->sin6_port);
            }
            if (!addr.empty() && port) {
                /* The segment is what tells the shared handler which ingest session a push belongs
                   to, so the URL the Application Provider is given has to carry it. */
                /* An advertised name or address, when configured, is what the Application Provider can reach; the
                   bound address may be a wildcard or an internal one. */
                const auto &advertise = App::self().context()->pushIngest.advertise;
                if (advertise && !advertise->empty()) addr = *advertise;
                const bool literal_v6 = (addr.find(':') != std::string::npos);
                m_urlPrefix = std::string(s_sharedTls ? "https://" : "http://") + (literal_v6 ? "[" : "") + addr +
                              (literal_v6 ? "]" : "") + ":" + std::to_string(port) + "/" +
                              shared_segment + "/";
            } else {
                ogs_error("Could not render the configured object push address as a URL");
            }
        }
        return m_urlPrefix;
    }

    if (m_urlPrefix.empty()) {
        {
            // Wait for microhttpd to start up
            std::lock_guard<std::recursive_mutex> lock(m_mtx);
            while (!m_mhdDaemon && !m_startFailed && !m_stopped && !workerCancelled()) {
                m_condVar.wait_for(m_mtx, std::chrono::milliseconds(100));
            }
        }
        if (!m_mhdDaemon) {
            ogs_error("PushObjectIngester[%p]: no push ingest server, so no ingest URL to offer", this);
            return m_urlPrefix;
        }

        // Get the server details from microhttpd
        const union MHD_DaemonInfo *daemon_info = MHD_get_daemon_info(m_mhdDaemon, MHD_DAEMON_INFO_LISTEN_FD);
        if (daemon_info != nullptr && daemon_info->listen_fd != -1) {
            int sock_fd = daemon_info->listen_fd;
            socklen_t addr_len = sizeof(m_sockaddr);
            if (getsockname(sock_fd, reinterpret_cast<struct sockaddr*>(&m_sockaddr), &addr_len) == 0) {
                bool wildcard_bound = false; // the daemon listens on every address, so the URL has to name one that reaches it
                switch(m_sockaddr.ss_family ) {
                case AF_INET:
                    {
                        struct sockaddr_in *sin = reinterpret_cast<struct sockaddr_in*>(&m_sockaddr);
                        m_port = ntohs(sin->sin_port);
                        // If bind address is ANY, use the default route local address
                        if (sin->sin_addr.s_addr == INADDR_ANY) {
                            wildcard_bound = true;
                            int def_route_sock = socket(AF_INET, SOCK_DGRAM|SOCK_CLOEXEC, 0);
                            static const struct sockaddr_in known_public_ipv4 = {
                                .sin_family=AF_INET,
                                .sin_port=htons(53),
                                .sin_addr={static_cast<in_addr_t>(0x08080808)} /* 8.8.8.8 (dns.google.com) */
                            };
                            struct sockaddr_in local_def_route;
                            socklen_t local_def_route_len = sizeof(local_def_route);
                            connect(def_route_sock, reinterpret_cast<const struct sockaddr*>(&known_public_ipv4),
                                        sizeof(known_public_ipv4));
                            getsockname(def_route_sock, reinterpret_cast<struct sockaddr*>(&local_def_route),
                                        &local_def_route_len);
                            close(def_route_sock);
                            sin->sin_addr.s_addr = local_def_route.sin_addr.s_addr;
                        }
                    }
                    break;
                case AF_INET6:
                    {
                        struct sockaddr_in6 *sin6 = reinterpret_cast<struct sockaddr_in6*>(&m_sockaddr);
                        m_port = ntohs(sin6->sin6_port);
                        // If bind address is ANY, use the default route local address
                        if (IN6_IS_ADDR_UNSPECIFIED(&sin6->sin6_addr)) {
                            wildcard_bound = true;
                            int def_route_sock = socket(AF_INET6, SOCK_DGRAM|SOCK_CLOEXEC, 0);
                            static const struct sockaddr_in6 known_public_ipv6 = {
                                .sin6_family=AF_INET6,
                                .sin6_port=htons(53),
                                .sin6_addr={ { { 0x20,0x01,0x48,0x60,0x48,0x60,0,0,0,0,0,0,0,0,0x88,0x88 } } } /* 2001:4860:4860::8888 (dns.google.com) */
                            };
                            struct sockaddr_in6 local_def_route;
                            socklen_t local_def_route_len = sizeof(local_def_route);
                            connect(def_route_sock, reinterpret_cast<const struct sockaddr*>(&known_public_ipv6),
                                        sizeof(known_public_ipv6));
                            getsockname(def_route_sock, reinterpret_cast<struct sockaddr*>(&local_def_route),
                                        &local_def_route_len);
                            close(def_route_sock);
                            memcpy(&sin6->sin6_addr, &local_def_route.sin6_addr, sizeof(struct in6_addr));
                        }
                    }
                    break;
                default:
                    ogs_error("The Push Server address family not understood %i", m_sockaddr.ss_family);
                    m_urlPrefix.clear();
                    return m_urlPrefix;
                }
                ogs_info("PUSH SERVER PORT: %d", m_port);

                // Get the IP address
                char host[NI_MAXHOST];
                if (getnameinfo(reinterpret_cast<struct sockaddr*>(&m_sockaddr), addr_len, host, sizeof(host), nullptr, 0, 0) == 0) {
                    m_domain = host;
                }
                if (getnameinfo(reinterpret_cast<struct sockaddr*>(&m_sockaddr), addr_len, host, sizeof(host), nullptr, 0, NI_NUMERICHOST) == 0) {
                    m_IPAddress = host;
                }
                /* Under TLS the clients check the name against the certificate, so the advertised name, when one is configured, is
                   the host of the URL; without TLS the URL is what it always was. */
                const auto &tls_advertise = App::self().context()->pushIngest.advertise;
                const std::string scheme(m_tls ? "https://" : "http://");
                const std::string url_host = ownDaemonUrlHost(m_tls, tls_advertise, wildcard_bound, m_domain, m_IPAddress);
                if (!url_host.empty()) {
                    m_urlPrefix = scheme + url_host + ":" + std::to_string(m_port) + "/";
                } else {
                    ogs_error("getnameinfo error: %d", errno);
                }
            }
        } else {
            ogs_error("Failed to get daemon info from microhttpd");
        }
    }

    return m_urlPrefix;
}

/********* private functions **********/

static void add_server_header(struct MHD_Response *response)
{
    // Every answer of the push endpoint identifies the MBSTF to the pushing client, whether it acknowledges the object or refuses it.
    // Basis: 3GPP TS 26.517 V19.3.0, clauses 8.2.3.3.1 and 8.2.3.3.3.
    static const std::string value = serverident::headerValue("MBSTF", serverident::localHostName(),
                                                              std::format("{}/{}; microhttpd/{}", MBSTF_NAME, MBSTF_VERSION, MHD_get_version()));
    MHD_add_response_header(response, "Server", value.c_str());
}

#if 0
static MHD_Result gatherHeaders(void *cls, MHD_ValueKind kind, char const *key, char const *value)
{
    std::list<std::pair<std::string, std::string> > *headers =
        reinterpret_cast<std::list<std::pair<std::string, std::string> >*>(cls);

    headers->push_back(std::make_pair(std::string(key), std::string(value)));

    return MHD_YES;
}
#endif

static void request_completion_callback(void *cls, struct MHD_Connection *connection, void **con_cls, enum MHD_RequestTerminationCode termination_code)
{
    /* A request refused before it was given to an ingester (an unknown path on the shared port) has no record. */
    if (!*con_cls) return;

    // Convert *con_cls into a shared pointer
    std::shared_ptr<PushObjectIngester::Request> &req = *reinterpret_cast<std::shared_ptr<PushObjectIngester::Request>*>(*con_cls);

    ogs_debug("request_completion_callback[%u]", termination_code);

    req->completed(connection, termination_code);

    /* cls is null on the shared daemon, so the record says which ingester the request went to; if that
       ingester has gone, there is nothing left to remove the request from. */
    if (const auto &link = req->sharedLink()) {
        std::lock_guard<std::recursive_mutex> lock(link->mtx);
        if (link->ingester) link->ingester->removeRequest(req);
    } else {
        req->ingester().removeRequest(req);
    }

    delete reinterpret_cast<std::shared_ptr<PushObjectIngester::Request>*>(*con_cls);
    *con_cls = nullptr;
}

static MHD_Result handle_request(void *cls, struct MHD_Connection *connection, const char *url, const char *method, const char *version, const char *upload_data, size_t *upload_data_size, void **con_cls)
{
    PushObjectIngester *ingester = reinterpret_cast<PushObjectIngester*>(cls);

    /* The shared daemon registers no ingester of its own, so cls is null there and the leading path
       segment says which ingest session a new request belongs to; a request already in progress carries
       its link. What is left after that segment is the object path, so a child sees exactly what it
       would have seen on a port of its own. An unrecognised segment belongs to no session and is
       refused, and so is a request whose session has since gone. The link's lock is held while the
       ingester is used, so it cannot be freed under this handler. */
    std::string shared_object_path;
    std::shared_ptr<PushObjectIngester::SharedLink> link;
    std::unique_lock<std::recursive_mutex> link_lock;
    if (!ingester) {
        if (*con_cls) {
            link = (*reinterpret_cast<std::shared_ptr<PushObjectIngester::Request>*>(*con_cls))->sharedLink();
        } else {
            link = PushObjectIngester::routeSharedRequest(url, shared_object_path);
        }
        if (link) {
            link_lock = std::unique_lock<std::recursive_mutex>(link->mtx);
            ingester = link->ingester;
        }
        if (!ingester) {
            ogs_warn("Object push to %s refused: no such ingest session", url ? url : "(none)");
            struct MHD_Response *resp = MHD_create_response_from_buffer(0, (void*)"", MHD_RESPMEM_PERSISTENT);
            add_server_header(resp);
            MHD_Result rv = MHD_queue_response(connection, *con_cls ? MHD_HTTP_SERVICE_UNAVAILABLE : MHD_HTTP_NOT_FOUND, resp);
            MHD_destroy_response(resp);
            *upload_data_size = 0;
            return rv;
        }
        if (!*con_cls) url = shared_object_path.c_str();
    }

    ogs_debug("handle_request[%p, %p, %s, %s, %s, %p, %lu, %p]", cls, connection, url, method, version, upload_data, *upload_data_size, *con_cls);

    if (*con_cls == nullptr) {
        ogs_debug("handle_request: creating new PushObjectIngester::Request('%s', '%s', '%s')", url, method, version);
        PushObjectIngester::Request *req = new PushObjectIngester::Request(connection, *ingester);
        if (link) req->sharedLink(link);
        req->urlPath(url);
        req->method(method);
        req->protocolVersion(version);
        req->etag(req->getHeader("ETag"));
        req->contentType(req->getHeader("Content-Type"));
        std::optional<std::string> cache_control(req->getHeader("Cache-Control"));
        if (cache_control) {
            const std::string &cache_control_value(cache_control.value());
            if (cache_control_value.starts_with("max-age=")) {
                std::optional<std::string> age(req->getHeader("Age"));
                unsigned long max_age = std::stoul(cache_control_value.substr(8,cache_control_value.size()-8));
                if (age) {
                    unsigned long age_val = std::stoul(age.value());
                    if (age_val >= max_age) {
                        max_age = 0;
                    } else {
                        max_age -= age_val;
                    }
                }
                req->expiryTime(std::chrono::system_clock::now() + std::chrono::seconds(max_age));
            }
        }
        req->lastModified(parse_http_date_time(req->getHeader("Last-Modified")));
        std::shared_ptr<PushObjectIngester::Request> *req_ptr = new std::shared_ptr<PushObjectIngester::Request>(req);
        *con_cls = req_ptr;
        if(ingester->addRequest(*req_ptr)) return MHD_YES;
        /* An ObjectPushStart handler refused the push, having recorded why with setError(), as the
           URL check does with 400. Returning MHD_NO here made MHD drop the connection instead ("Application
           reported internal error, closing connection"), so the pushing client got no status at all. */
        return (*req_ptr)->queueRefusal(connection);
    }

    std::shared_ptr<PushObjectIngester::Request> req = *reinterpret_cast<std::shared_ptr<PushObjectIngester::Request>*>(*con_cls);

    if (*upload_data_size > 0) {
        ogs_debug("handle_request: Adding %zu bytes of ingest data", *upload_data_size);
        req->addBodyBlock(std::vector<unsigned char>(upload_data, upload_data + *upload_data_size));
        ingester->addedBodyBlock(req, *upload_data_size, req->bodySize());
        *upload_data_size = 0;
    } else if (*upload_data_size == 0) {
        ogs_debug("handle_request: Completed request processing.");
        ogs_info("Received client %s request for %s", method, url);
        req->requestHandler(connection);
    } else if (*upload_data_size < 0) {
        ogs_info("handle_request: Request cancelled.");
        *upload_data_size = 0;
        return MHD_NO;
    }

    ogs_debug("handle_request: Request processed.");

    return MHD_YES;
}

static std::optional<PushObjectIngester::Request::time_type> parse_http_date_time(const std::optional<std::string> &date_time_str)
{
    if (!date_time_str.has_value()) return std::nullopt;

    PushObjectIngester::Request::time_type date_time;
    std::istringstream iss(date_time_str.value());
    iss.imbue(std::locale("C"));
    iss >> std::chrono::parse("%a, %d %b %Y %H:%M:%S GMT", date_time); // RFC822/RFC1123
    if (iss.fail()) {
        iss.str(date_time_str.value());
        iss >> std::chrono::parse("%A, %d-%b-%y %H:%M:%S GMT", date_time); // RFC1036
        if (iss.fail()) {
            iss.str(date_time_str.value());
            iss >> std::chrono::parse("%a %b %d %H:%M:%S %Y", date_time); // ANSI C asctime format
        }
    }
    if (iss.fail()) return std::nullopt;

    return date_time;
}

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
