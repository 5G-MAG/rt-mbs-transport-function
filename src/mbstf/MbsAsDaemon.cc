/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: the standalone MBS AS (open5gs-mbsasd)
 ******************************************************************************
 * Copyright: (C)2026 British Broadcasting Corporation
 * License: 5G-MAG Public License v1
 *
 * For full license terms please see the LICENSE file distributed with this
 * program. If this file is missing then the license can be retrieved from
 * https://drive.google.com/file/d/1cinCiA778IErENZ3JN52VFW-1ffHpx7Z/view
 */

/* The MBS AS as an entity of its own, which TS 26.502 V19.6.0 clause 4.3.4 allows: the server that
 * the MBSTF has inside it (MbsAsServer) without the MBSTF. It takes the objects that an MBSTF publishes to it (push-based ingest at MBS-12) or fetches
 * them from an endpoint of an MBSTF (pull-based ingest), keeps them, and serves them to the MBS Client at MBS-4-UC with the byte ranges of the Object
 * Repair; it has the time service as well. Its configuration is the section mbsasd of a file in the form of the Open5GS ones (see mbsasd.yaml.in);
 * what the MBSF configures at MBS-9 is not further defined by the specification, so nothing is taken from the MBSF: the sessions that it serves are
 * listed in the file.
 *
 * It is started by the main of the Open5GS applications, which reads the configuration file, takes the signals, and calls app_initialize() and
 * app_terminate() as it does for the other network functions.
 */

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <chrono>
#include <cstring>
#include <format>
#include <memory>
#include <stdexcept>
#include <string>

#include "ogs-core.h"
#include "ogs-app.h"
#include "ogs-sbi.h" // include before "common.hh" to ensure correct logging domain

#include "common.hh"
#include "Curl.hh"
#include "MbsAsConfig.hh"
#include "MbsAsServer.hh"
#include "Open5GSYamlDocument.hh"
#include "Open5GSYamlIter.hh"
#include "RepairRegistry.hh"
#include "ServerIdentification.hh"
#include "mbstf-version.h"

#include <microhttpd.h>

MBSTF_NAMESPACE_USING;

namespace {

struct Configuration {
    std::optional<struct sockaddr_storage> address;
    std::optional<MbsAsServer::TlsFiles> tls;
    std::chrono::seconds retention{3600};
    std::size_t maxOctetsPerSession{536870912};
    MbsAsIngest::Settings ingest;
    MbsAsPull::Settings pull;
    MbsAsSessions sessions;
};

long long numberOf(Open5GSYamlIter &iter, const std::string &name, long long minimum, long long maximum)
{
    if (iter.type() != YAML_SCALAR_NODE) throw std::out_of_range("Bad configuration node at mbsasd." + name);
    const std::string text(iter.value());
    size_t idx = 0;
    long long value = 0;
    try {
        value = std::stoll(text, &idx);
    } catch (const std::logic_error &) {
        throw std::out_of_range("Bad configuration value at mbsasd." + name);
    }
    if (idx != text.size() || value < minimum || value > maximum) throw std::out_of_range("Bad configuration value at mbsasd." + name);
    return value;
}

Configuration readConfiguration()
{
    Configuration configuration;
    std::string address_text;
    long long port = 8889;
    std::string tls_pem, tls_key;
    std::optional<std::string> tls_password;
    bool has_tls = false, found = false;

    Open5GSYamlDocument document(ogs_app()->document);
    Open5GSYamlIter root(document);
    while (root.next()) {
        if (std::string(root.key()) != "mbsasd") continue;
        found = true;
        Open5GSYamlIter section(root);
        while (section.next()) {
            const std::string key(section.key());
            Open5GSYamlIter child(section);
            if (key == "addr") {
                if (child.type() != YAML_SCALAR_NODE) throw std::out_of_range("Bad configuration node at mbsasd.addr");
                address_text = child.value();
            } else if (key == "port") {
                port = numberOf(child, "port", 0, 65535);
            } else if (key == "tls") {
                has_tls = true;
                while (child.next()) {
                    const std::string tls_name(child.key());
                    if (!child.value()) continue;
                    if (tls_name == "pem") tls_pem = child.value();
                    else if (tls_name == "key") tls_key = child.value();
                    else if (tls_name == "password") tls_password = std::string(child.value());
                    else ogs_warn("Unknown key `mbsasd.tls.%s` in configuration", tls_name.c_str());
                }
            } else if (key == "repairRetentionSeconds") {
                configuration.retention = std::chrono::seconds(numberOf(child, key, 0, 31536000));
            } else if (key == "repairMaxOctetsPerSession") {
                configuration.maxOctetsPerSession = static_cast<std::size_t>(numberOf(child, key, 0, 1LL << 50));
            } else if (key == "tlsCaFile") {
                if (child.type() != YAML_SCALAR_NODE) throw std::out_of_range("Bad configuration node at mbsasd.tlsCaFile");
                const std::string ca_file(child.value() ? child.value() : "");
                const std::string problem = ca_file.empty() ? std::string() : caFileProblem(ca_file);
                if (!problem.empty()) throw std::runtime_error(std::format("mbsasd.tlsCaFile \"{}\" {}", ca_file, problem));
                Curl::setCaFile(ca_file);
            } else if (key == "sessions") {
                if (child.type() != YAML_SEQUENCE_NODE) throw std::out_of_range("Bad configuration node at mbsasd.sessions");
                while (child.next()) {
                    Open5GSYamlIter entry(child);
                    if (entry.type() != YAML_SCALAR_NODE || !entry.value() || !*entry.value()) throw std::out_of_range("Bad configuration node at mbsasd.sessions");
                    configuration.sessions.listed.insert(entry.value());
                }
            } else if (key == "createSessionsOnPush") {
                if (child.type() != YAML_SCALAR_NODE) throw std::out_of_range("Bad configuration node at mbsasd.createSessionsOnPush");
                configuration.sessions.createOnPush = child.valueBool();
            } else if (key == "ingest") {
                if (child.type() != YAML_MAPPING_NODE) throw std::out_of_range("Bad configuration node at mbsasd.ingest");
                configuration.ingest = parseMbsAsIngest(child, "mbsasd.ingest");
            } else if (key == "pull") {
                if (child.type() != YAML_MAPPING_NODE) throw std::out_of_range("Bad configuration node at mbsasd.pull");
                configuration.pull = parseMbsAsPull(child, "mbsasd.pull");
            } else {
                ogs_warn("Unknown key `mbsasd.%s` in configuration", key.c_str());
            }
        }
    }
    if (!found) throw std::out_of_range("The configuration file has no mbsasd section");
    if (address_text.empty()) throw std::out_of_range("mbsasd.addr is needed: the address that the MBS AS listens on");

    struct sockaddr_storage storage = {};
    auto *in4 = reinterpret_cast<struct sockaddr_in *>(&storage);
    auto *in6 = reinterpret_cast<struct sockaddr_in6 *>(&storage);
    if (inet_pton(AF_INET, address_text.c_str(), &in4->sin_addr) == 1) {
        in4->sin_family = AF_INET;
        in4->sin_port = htons(static_cast<uint16_t>(port));
    } else if (inet_pton(AF_INET6, address_text.c_str(), &in6->sin6_addr) == 1) {
        in6->sin6_family = AF_INET6;
        in6->sin6_port = htons(static_cast<uint16_t>(port));
    } else {
        throw std::out_of_range("Bad configuration value at mbsasd.addr: \"" + address_text + "\" is not an IP address");
    }
    configuration.address = storage;
    /* A tls block selects HTTPS. A file that it lacks is kept so that the MBS AS refuses to start and says which file it could not read, and never serves cleartext HTTP where TLS was asked for. */
    if (has_tls) configuration.tls = MbsAsServer::TlsFiles{tls_pem, tls_key, tls_password};

    // The MBS AS is configured for each Distribution Session, so it serves the listed ones only.
    // Basis: 3GPP TS 26.502 V19.6.0, clause 4.3.4.
    configuration.sessions.restricted = true;
    for (const auto &entry : configuration.pull.sessions) configuration.sessions.listed.insert(entry.first);
    if (!configuration.ingest.enabled && !configuration.pull.enabled()) {
        throw std::out_of_range("mbsasd needs ingest or pull: an MBS AS that neither takes publications nor fetches has no objects to serve");
    }
    if (configuration.sessions.listed.empty() && !configuration.sessions.createOnPush) {
        throw std::out_of_range("mbsasd needs sessions (the Distribution Sessions that it serves), or createSessionsOnPush");
    }
    return configuration;
}

std::shared_ptr<RepairRegistry> g_registry;
std::unique_ptr<MbsAsServer> g_server;

} // anonymous namespace

extern "C" int app_initialize(const char *const argv[])
{
    (void)argv;
    if (g_server) {
        ogs_error("Attempt to initalise the application whilst already initialised");
        return OGS_ERROR;
    }
    try {
        initialise_logging();
        ogs_log_config_domain(ogs_app()->logger.domain, ogs_app()->logger.level);
        const Configuration configuration = readConfiguration();
        g_registry = std::make_shared<RepairRegistry>(configuration.retention, configuration.maxOctetsPerSession);
        // The MBS AS names itself MBSAS, with the host name and the release number.
        // Basis: 3GPP TS 26.517 V19.3.0, clause 8.2.3.3.5.
        const std::string host_name = serverident::localHostName();
        const std::string header = serverident::headerValue("MBSAS", host_name, std::format("{}/{}; microhttpd/{}", MBSTF_NAME, MBSTF_VERSION, MHD_get_version()));
        g_server = std::make_unique<MbsAsServer>(configuration.address.value(), g_registry, header, std::chrono::seconds(60), configuration.tls,
                                                 configuration.ingest, configuration.pull, configuration.sessions);
        if (!g_server->running()) {
            g_server.reset();
            g_registry.reset();
            ogs_error("The MBS AS is not running: the address at mbsasd.addr could not be used%s", configuration.tls ? ", or its TLS certificate and key could not" : "");
            return OGS_ERROR;
        }
        ogs_info("MBS AS listening on port %u (%s), %zu Distribution Session(s) listed%s; objects are kept %lld s, at most %zu octets per Distribution Session",
                 static_cast<unsigned>(g_server->port()), g_server->tlsEnabled() ? "HTTPS" : "HTTP", configuration.sessions.listed.size(),
                 configuration.sessions.createOnPush ? ", others are created by a publication" : "", static_cast<long long>(configuration.retention.count()),
                 configuration.maxOctetsPerSession);
    } catch (const std::exception &err) {
        ogs_error("Fatal error: %s", err.what());
        return OGS_ERROR;
    }
    return OGS_OK;
}

extern "C" void app_terminate(void)
{
    g_server.reset();
    g_registry.reset();
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
