/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: App context class
 ******************************************************************************
 * Copyright: (C)2024-2026 British Broadcasting Corporation
 * Author(s): David Waring <david.waring2@bbc.co.uk>
 * License: 5G-MAG Public License v1
 *
 * Licensed under the License terms and conditions for use, reproduction, and
 * distribution of 5G-MAG software (the “License”).  You may not use this file
 * except in compliance with the License.  You may obtain a copy of the License at
 * https://www.5g-mag.com/reference-tools.  Unless required by applicable law or
 * agreed to in writing, software distributed under the License is distributed on
 * an “AS IS” BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express
 * or implied.
 *
 * See the License for the specific language governing permissions and limitations
 * under the License.
 */

#include <arpa/inet.h>
#include <microhttpd.h>

#include <chrono>
#include <format>
#include <map>
#include <regex>
#include <memory>
#include <string>
#include <cstring>
#include <stdexcept>
#include "ogs-sbi.h"
#include "ogs-app.h"

#include "common.hh"
#include "mbstf-version.h"
#include "AdmissionControl.hh"
#include "RedirectControl.hh"
#include "RepairExposure.hh"
#include "HttpUrl.hh"
#include "RepairForwarder.hh"
#include "RepairRedirect.hh"
#include "App.hh"
#include "Controller.hh"
#include "DistributionSession.hh"
#include "ManifestHandlerFactory.hh"
#include "Open5GSNetworkFunction.hh"
#include "DistributionSessionSubscription.hh"
#include "PacketIngester.hh"
#include "Open5GSSBIServer.hh"
#include "Open5GSSockAddr.hh"
#include "Open5GSYamlDocument.hh"
#include "Open5GSYamlIter.hh"
#include "openapi/model/DistSessionState.h"

#include <fstream>
#include <sstream>

#include "Context.hh"
#include "Availability.hh"
#include "ClientCredentials.hh"
#include "ObjectProtection.hh"
#include "MbsAsConfig.hh"
#include "Curl.hh"
#include "ServerIdentification.hh"

using reftools::mbstf::DistSessionState;

MBSTF_NAMESPACE_START

Context::Context()
    :distributionSessions()
    ,servers()
    ,cacheControl({60, 60})
    ,totalMaxBitRateSoftLimit(100)
    ,pathMtu(std::nullopt)
    ,consecutiveIngestFailuresBeforeDeactivate(5)
    ,notifyRetryAttempts(5)
    ,notifyRetryDelay(5)
    ,packetModeSchedulingQueueSize(128*1024) // 128KB queue for rate smoothing
    ,maxConcurrentPullIngesters(kDefaultMaxConcurrentPullIngesters)
    ,minimumObjectExpiry(kDefaultMinimumObjectExpiry)
    ,objectSessionRequiresInitialObject(false)
    ,packetSessionRequiresFirstPacket(false)
    ,manifestGlobals()
{
}

Context::~Context()
{
    for (auto &svrs : servers) {
        for (auto &svr: svrs) {
            svr.reset();
        }
    }

}

bool Context::checkSbiConfig()
{
    // The SBI configuration parser takes mbstf.sbi as the sections server and client. The older form, a list of
    // addr and port, would stop it on an assertion.
    Open5GSYamlDocument doc(App::self().configDocument());
    Open5GSYamlIter root_iter(doc);
    while (root_iter.next()) {
        if (std::string(root_iter.key()) != "mbstf") continue;
        Open5GSYamlIter mbstf_iter(root_iter);
        while (mbstf_iter.next()) {
            if (std::string(mbstf_iter.key()) == "sbi" && Open5GSYamlIter(mbstf_iter).type() == YAML_SEQUENCE_NODE) {
                ogs_error("mbstf.sbi is a list of addresses: it has to be the sections server and client "
                          "(mbstf.sbi.server, mbstf.sbi.client.nrf), as for the other network functions");
                return false;
            }
        }
    }
    return true;
}

bool Context::parseConfig()
{
    Open5GSYamlDocument doc(App::self().configDocument());
    Open5GSYamlIter root_iter(doc);
    while (root_iter.next()) {
        std::string root_key(root_iter.key());
        if (root_key == "mbstf") {
            Open5GSYamlIter mbstf_iter(root_iter);
            while (mbstf_iter.next()) {
                std::string mbstf_key(mbstf_iter.key());
                if (mbstf_key == "sbi" || mbstf_key == "service_name" || mbstf_key == "discovery" ||
                    mbstf_key == "default" || mbstf_key == "oauth2") {
                    // Handled by SBI config parser
                } else if (mbstf_key == "serverResponseCacheControl") {
                    Open5GSYamlIter cc_array(mbstf_iter);
                    if (cc_array.type() == YAML_MAPPING_NODE) {
                        parseCacheControl(cc_array);
                    } else if (cc_array.type() == YAML_SEQUENCE_NODE) {
                        if (!cc_array.next()) break;
                        Open5GSYamlIter cc_iter(cc_array);
                        parseCacheControl(cc_iter);
                    } else if (cc_array.type() == YAML_SCALAR_NODE) {
                        break;
                    } else {
                        throw std::out_of_range("Bad configuration node at mbstf.serverResponseCacheControl");
                     }

                } else if (mbstf_key == "distSessionAPI" || mbstf_key == "httpPushIngest" || mbstf_key == "packetIngest" || mbstf_key == "rtpIngest" || mbstf_key == "mbsAs") {
                    if (mbstf_key == "rtpIngest") {
                        ogs_warn("mbstf.rtpIngest is the former name of mbstf.packetIngest; please rename it");
                        mbstf_key = "packetIngest";
                    }
                    Open5GSYamlIter distSess_array(mbstf_iter);
                    do {
                        if (distSess_array.type() == YAML_MAPPING_NODE) {
                            parseConfiguration(mbstf_key, distSess_array);
                        } else if (distSess_array.type() == YAML_SEQUENCE_NODE) {
                            if (!distSess_array.next()) break;
                            Open5GSYamlIter distSess_iter(distSess_array);
                            parseConfiguration(mbstf_key, distSess_iter);
                        } else if (distSess_array.type() == YAML_SCALAR_NODE) {
                            break;
                        } else {
                            throw std::out_of_range("Bad configuration node at mbstf.distSessionAPI");
                        }

                    } while (distSess_array.type() == YAML_SEQUENCE_NODE);

                } else if (mbstf_key == "totalMaxBitRateSoftLimit") {
                    Open5GSYamlIter total_max_iter(mbstf_iter);
                    if (total_max_iter.type() == YAML_SCALAR_NODE) {
                        std::string limit_val(total_max_iter.value());
                        size_t idx = 0;
                        totalMaxBitRateSoftLimit = std::stoi(limit_val, &idx);
                        if (idx != limit_val.size()) {
                            throw std::out_of_range("Bad configuration value at mbstf.totalMaxBitRateSoftLimit");
                        }
                    } else {
                        throw std::out_of_range("Bad configuration node at mbstf.totalMaxBitRateSoftLimit");
                    }
                } else if (mbstf_key == "tlsCaFile") {
                    Open5GSYamlIter ca_iter(mbstf_iter);
                    if (ca_iter.type() != YAML_SCALAR_NODE) throw std::out_of_range("Bad configuration node at mbstf.tlsCaFile");
                    const std::string ca_file(ca_iter.value() ? ca_iter.value() : "");
                    /* A file that cannot hold a certificate is refused at start, rather than showing as every HTTPS request failing its handshake. */
                    if (!ca_file.empty()) {
                        const std::string problem = caFileProblem(ca_file);
                        if (!problem.empty()) throw std::runtime_error(std::format("mbstf.tlsCaFile \"{}\" {}", ca_file, problem));
                    }
                    Curl::setCaFile(ca_file);
                } else if (mbstf_key == "repairRetentionSeconds") {
                    Open5GSYamlIter retention_iter(mbstf_iter);
                    if (retention_iter.type() != YAML_SCALAR_NODE) throw std::out_of_range("Bad configuration node at mbstf.repairRetentionSeconds");
                    std::string num_val(retention_iter.value());
                    size_t idx = 0;
                    const long long seconds_val = std::stoll(num_val, &idx);
                    if (idx != num_val.size() || seconds_val < 0) throw std::out_of_range("Bad configuration value at mbstf.repairRetentionSeconds");
                    repairRetention = std::chrono::seconds(seconds_val);
                } else if (mbstf_key == "repairIngestMethod") {
                    /* the HTTP method that publishes an object to the ingest endpoint of an MBS AS; see RepairForwarder.hh */
                    Open5GSYamlIter method_iter(mbstf_iter);
                    if (method_iter.type() != YAML_SCALAR_NODE) throw std::out_of_range("Bad configuration node at mbstf.repairIngestMethod");
                    const std::string method_name(method_iter.value());
                    if (method_name == "PUT") {
                        RepairForwarder::method() = RepairForwarder::Method::PUT;
                    } else if (method_name == "POST") {
                        RepairForwarder::method() = RepairForwarder::Method::POST;
                    } else {
                        throw std::out_of_range("Bad configuration value at mbstf.repairIngestMethod (PUT or POST)");
                    }
                } else if (mbstf_key == "repairExposureBaseUrl") {
                    /* the base URL of the content server that an MBS AS ingesting by pull fetches from; see Context.hh */
                    Open5GSYamlIter exposure_iter(mbstf_iter);
                    if (exposure_iter.type() != YAML_SCALAR_NODE) throw std::out_of_range("Bad configuration node at mbstf.repairExposureBaseUrl");
                    const std::string exposure(exposure_iter.value());
                    const std::string problem = RepairForwarder::baseUrlProblem(exposure);
                    if (!problem.empty()) throw std::out_of_range("Bad configuration value at mbstf.repairExposureBaseUrl: " + problem);
                    RepairExposure::baseUrl(exposure);
                } else if (mbstf_key == "mbsAsIngest") {
                    /* the clients that may publish objects to the MBS AS server of this MBSTF (push-based ingest at MBS-12); see MbsAsIngest.hh */
                    Open5GSYamlIter ingest_iter(mbstf_iter);
                    if (ingest_iter.type() != YAML_MAPPING_NODE) throw std::out_of_range("Bad configuration node at mbstf.mbsAsIngest");
                    parseMbsAsIngest(ingest_iter);
                } else if (mbstf_key == "mbsAsPull") {
                    /* the endpoint of the MBSTF that the MBS AS server fetches the objects it does not hold from (pull-based ingest at MBS-12); see MbsAsPull.hh */
                    Open5GSYamlIter pull_iter(mbstf_iter);
                    if (pull_iter.type() != YAML_MAPPING_NODE) throw std::out_of_range("Bad configuration node at mbstf.mbsAsPull");
                    parseMbsAsPull(pull_iter);
                } else if (mbstf_key == "packetFec") {
                    /* the symbol size, source block length, source block duration and repair port of the MBMS FEC scheme of a Packet Distribution Session; see Context.hh */
                    Open5GSYamlIter packet_fec_iter(mbstf_iter);
                    if (packet_fec_iter.type() != YAML_MAPPING_NODE) throw std::out_of_range("Bad configuration node at mbstf.packetFec");
                    parsePacketFec(packet_fec_iter);
                } else if (mbstf_key == "objectProtection") {
                    /* the MTK that protects the objects of the Distribution Sessions; see ObjectProtectionRules.hh */
                    Open5GSYamlIter protection_iter(mbstf_iter);
                    if (protection_iter.type() != YAML_MAPPING_NODE) throw std::out_of_range("Bad configuration node at mbstf.objectProtection");
                    parseObjectProtection(protection_iter);
                } else if (mbstf_key == "broadcastRepair") {
                    /* the redirection of repair requests to a broadcast/multicast repair session; see RepairRedirect.hh */
                    Open5GSYamlIter repair_iter(mbstf_iter);
                    if (repair_iter.type() != YAML_MAPPING_NODE) throw std::out_of_range("Bad configuration node at mbstf.broadcastRepair");
                    parseBroadcastRepair(repair_iter);
                } else if (mbstf_key == "repairMaxOctetsPerSession") {
                    Open5GSYamlIter octets_iter(mbstf_iter);
                    if (octets_iter.type() != YAML_SCALAR_NODE) throw std::out_of_range("Bad configuration node at mbstf.repairMaxOctetsPerSession");
                    std::string num_val(octets_iter.value());
                    size_t idx = 0;
                    if (!num_val.empty() && num_val.front() == '-') throw std::out_of_range("Bad configuration value at mbstf.repairMaxOctetsPerSession");
                    const unsigned long long octets_val = std::stoull(num_val, &idx);
                    if (idx != num_val.size()) throw std::out_of_range("Bad configuration value at mbstf.repairMaxOctetsPerSession");
                    repairMaxOctetsPerSession = static_cast<std::size_t>(octets_val);
                } else if (mbstf_key == "pathMtu") {
                    Open5GSYamlIter mtu_iter(mbstf_iter);
                    if (mtu_iter.type() == YAML_SCALAR_NODE) {
                        std::string num_val(mtu_iter.value());
                        size_t idx = 0;
                        const int mtu = std::stoi(num_val, &idx);
                        if (idx != num_val.size() || mtu <= 0) {
                            throw std::out_of_range("Bad configuration value at mbstf.pathMtu");
                        }
                        pathMtu = mtu;
                    } else {
                        throw std::out_of_range("Bad configuration node at mbstf.pathMtu");
                    }
                } else if (mbstf_key == "notifyRetryDelay") {
                    std::string num_val(mbstf_iter.value());
                    size_t idx = 0;
                    notifyRetryDelay = std::stoi(num_val, &idx);
                    if (idx != num_val.size()) {
                        throw std::out_of_range("Bad configuration value at mbstf.notifyRetryDelay");
                    }
                } else if (mbstf_key == "notifyRetryAttempts") {
                    std::string num_val(mbstf_iter.value());
                    size_t idx = 0;
                    notifyRetryAttempts = std::stoi(num_val, &idx);
                    if (idx != num_val.size()) {
                        throw std::out_of_range("Bad configuration value at mbstf.notifyRetryAttempts");
                    }
                } else if (mbstf_key == "consecutiveIngestFailuresBeforeDeactivate") {
                    Open5GSYamlIter failures_iter(mbstf_iter);
                    if (failures_iter.type() == YAML_SCALAR_NODE) {
                        std::string num_val(failures_iter.value());
                        size_t idx = 0;
                        consecutiveIngestFailuresBeforeDeactivate = std::stoi(num_val, &idx);
                        if (idx != num_val.size()) {
                            throw std::out_of_range("Bad configuration value at mbstf.consecutiveIngestFailuresBeforeDeactivate");
                        }
                    } else {
                        throw std::out_of_range("Bad configuration node at mbstf.consecutiveIngestFailuresBeforeDeactivate");
                    }
                } else if (mbstf_key == "packetModeSchedulingQueueSize") {
                    Open5GSYamlIter queue_size_iter(mbstf_iter);
                    if (queue_size_iter.type() == YAML_SCALAR_NODE) {
                        std::string num_val(mbstf_iter.value());
                        size_t idx = 0;
                        packetModeSchedulingQueueSize = std::stoi(num_val, &idx);
                        if (idx != num_val.size()) {
                            throw std::out_of_range("Bad configuration value at mbstf.packetModeSchedulingQueueSize");
                        }
                    } else {
                        throw std::out_of_range("Bad configuration node at mbstf.packetModeSchedulingQueueSize");
                    }
                } else if (mbstf_key == "maxConcurrentPullIngesters") {
                    Open5GSYamlIter ingesters_iter(mbstf_iter);
                    if (ingesters_iter.type() == YAML_SCALAR_NODE) {
                        std::string num_val(ingesters_iter.value());
                        size_t idx = 0;
                        long value = std::stol(num_val, &idx);
                        if (idx != num_val.size() || value < 1) {
                            throw std::out_of_range("Bad configuration value at mbstf.maxConcurrentPullIngesters");
                        }
                        maxConcurrentPullIngesters = static_cast<size_t>(value);
                    } else {
                        throw std::out_of_range("Bad configuration node at mbstf.maxConcurrentPullIngesters");
                    }
                } else if (mbstf_key == "maxDistributionSessions" || mbstf_key == "maxRequestRate" || mbstf_key == "maxResources" || mbstf_key == "maxNfRequestRate" || mbstf_key == "retryAfter") {
                    /* the limits with which requests are turned away when the MBSTF would be overloaded; see AdmissionControl.hh */
                    Open5GSYamlIter limit_iter(mbstf_iter);
                    if (limit_iter.type() != YAML_SCALAR_NODE) throw std::out_of_range("Bad configuration node at mbstf." + mbstf_key);
                    std::string num_val(limit_iter.value());
                    size_t idx = 0;
                    long value = 0;
                    try {
                        value = std::stol(num_val, &idx);
                    } catch (const std::logic_error &) {
                        throw std::out_of_range("Bad configuration value at mbstf." + mbstf_key);
                    }
                    if (idx != num_val.size() || value < 1) throw std::out_of_range("Bad configuration value at mbstf." + mbstf_key);
                    if (mbstf_key == "maxDistributionSessions") {
                        AdmissionControl::maxDistributionSessions(static_cast<size_t>(value));
                    } else if (mbstf_key == "maxResources") {
                        AdmissionControl::maxResources(static_cast<size_t>(value));
                    } else if (mbstf_key == "maxNfRequestRate") {
                        AdmissionControl::maxNfRequestRate(static_cast<unsigned>(value));
                    } else if (mbstf_key == "retryAfter") {
                        if (value > 86400) throw std::out_of_range("Bad configuration value at mbstf.retryAfter, it is 1 to 86400 seconds");
                        AdmissionControl::retryAfter(static_cast<unsigned>(value));
                    } else {
                        AdmissionControl::maxRequestRate(static_cast<unsigned>(value));
                    }
                } else if (mbstf_key == "updateResponse") {
                    /* the success response to the PATCH of a Distribution Session: 200 with the representation, or 204 with no content; see UpdateResponseRules.hh */
                    Open5GSYamlIter style_iter(mbstf_iter);
                    if (style_iter.type() != YAML_SCALAR_NODE) throw std::out_of_range("Bad configuration node at mbstf.updateResponse");
                    const std::optional<updateresponse::Style> style(updateresponse::parseConfiguration(std::string(style_iter.value())));
                    if (!style) throw std::out_of_range("Bad configuration value at mbstf.updateResponse, it is 200 or 204");
                    updateResponseStyle = *style;
                } else if (mbstf_key == "unsupportedQueryParameters") {
                    /* what a safe request with a query parameter gets: the parameter ignored, or the request rejected; see QueryParameterRules.hh */
                    Open5GSYamlIter mode_iter(mbstf_iter);
                    if (mode_iter.type() != YAML_SCALAR_NODE) throw std::out_of_range("Bad configuration node at mbstf.unsupportedQueryParameters");
                    const std::optional<bool> reject(queryparameters::parseMode(std::string(mode_iter.value())));
                    if (!reject) throw std::out_of_range("Bad configuration value at mbstf.unsupportedQueryParameters, it is ignore or reject");
                    rejectUnsupportedQueryParameters = *reject;
                } else if (mbstf_key == "clientCredentialsTrustAnchors") {
                    /* A file that holds no certificate is refused at start, rather than showing as every Client Credentials Assertion failing to verify. */
                    const std::string anchors_file(mbstf_iter.value() ? mbstf_iter.value() : "");
                    const std::string problem = clientcredentials::configureTrustAnchors(anchors_file);
                    if (!problem.empty()) throw std::runtime_error(std::format("mbstf.clientCredentialsTrustAnchors \"{}\" {}", anchors_file, problem));
                } else if (mbstf_key == "unavailable") {
                    /* A name that is neither the NF nor a service of the MBSTF is refused at start, rather than leaving the service in service. */
                    const std::string unavailable(mbstf_iter.value() ? mbstf_iter.value() : "");
                    const std::string problem = availability::configure(unavailable);
                    if (!problem.empty()) throw std::runtime_error(std::format("mbstf.unavailable {}", problem));
                } else if (mbstf_key == "redirect") {
                    /* the places that requests of the Nmbstf-distsession API are sent to instead of being served; see RedirectControl.hh */
                    Open5GSYamlIter redirect_iter(mbstf_iter);
                    if (redirect_iter.type() != YAML_MAPPING_NODE) throw std::out_of_range("Bad configuration node at mbstf.redirect");
                    parseRedirect(redirect_iter);
                } else if (mbstf_key == "minimumObjectExpiry") {
                    Open5GSYamlIter expiry_iter(mbstf_iter);
                    if (expiry_iter.type() == YAML_SCALAR_NODE) {
                        minimumObjectExpiry = parseDuration(expiry_iter.value());
                        if (minimumObjectExpiry.count() < 0) {
                            throw std::out_of_range("Bad configuration value at mbstf.minimumObjectExpiry");
                        }
                    } else {
                        throw std::out_of_range("Bad configuration node at mbstf.minimumObjectExpiry");
                    }
                } else if (mbstf_key == "objectSessionRequiresInitialObject") {
                    Open5GSYamlIter initial_object_iter(mbstf_iter);
                    if (initial_object_iter.type() != YAML_SCALAR_NODE) {
                        throw std::out_of_range("Bad configuration node at mbstf.objectSessionRequiresInitialObject");
                    }
                    objectSessionRequiresInitialObject = initial_object_iter.valueBool();
                } else if (mbstf_key == "packetSessionRequiresFirstPacket") {
                    Open5GSYamlIter first_packet_iter(mbstf_iter);
                    if (first_packet_iter.type() != YAML_SCALAR_NODE) {
                        throw std::out_of_range("Bad configuration node at mbstf.packetSessionRequiresFirstPacket");
                    }
                    packetSessionRequiresFirstPacket = first_packet_iter.valueBool();
                } else if (mbstf_key == "manifestHandler") {
                    Open5GSYamlIter manifest_handler_iter(mbstf_iter);
                    if (manifest_handler_iter.type() == YAML_MAPPING_NODE) {
                        parseManifestHandlerGlobals(mbstf_key, manifest_handler_iter);
                    } else {
                        throw std::out_of_range("Bad configuration node at mbstf.manifestHandler");
                    }
                } else if (!ManifestHandlerFactory::parseConfiguration(mbstf_key, mbstf_iter)) {
                    ogs_warn("Unknown key `mbstf.%s` in configuration", mbstf_key.c_str());
                }
            }
        }
    }

    //if (!validate()) {
    //    return false;
    //}

    checkTlsSettings();
    if (mbsAsIngest.enabled && !mbsAs.address) {
        throw std::out_of_range("mbstf.mbsAsIngest feeds the MBS AS server of the MBSTF, which is started by mbstf.mbsAs");
    }
    if (mbsAsPull.enabled() && !mbsAs.address) {
        throw std::out_of_range("mbstf.mbsAsPull is the endpoint that the MBS AS server of the MBSTF fetches from, which is started by mbstf.mbsAs");
    }
    if (RepairExposure::baseUrl() && !mbsAs.address) {
        throw std::out_of_range("mbstf.repairExposureBaseUrl names the MBS AS server of the MBSTF, which is started by mbstf.mbsAs");
    }

    return true;
}

/* One repair session of mbstf.broadcastRepair: the URI of its Session Description, which has to be a URL, and the file that holds the Session Description
 * when it is given. */
static RepairRedirect::Target repairTarget(const std::string &where, const std::string &uri, const std::optional<std::string> &file)
{
    RepairRedirect::Target target;
    target.uri = uri;
    if (!uri.empty()) {
        const std::string problem = httpUrlProblem(uri, false);
        if (!problem.empty()) throw std::out_of_range("Bad configuration value at " + where + ".sessionDescriptionUri: " + problem);
    }
    if (file) {
        std::ifstream in(*file, std::ios::binary);
        std::ostringstream text;
        text << in.rdbuf();
        if (!in || text.str().empty()) throw std::out_of_range("Bad configuration value at " + where + ".sessionDescriptionFile: the file cannot be read or is empty");
        target.sessionDescription = text.str();
    }
    return target;
}

void Context::parseMbsAsIngest(Open5GSYamlIter &iter)
{
    mbsAsIngest = MBSTF_NAMESPACE::parseMbsAsIngest(iter, "mbstf.mbsAsIngest");
}

void Context::parseMbsAsPull(Open5GSYamlIter &iter)
{
    mbsAsPull = MBSTF_NAMESPACE::parseMbsAsPull(iter, "mbstf.mbsAsPull");
}

void Context::parseObjectProtection(Open5GSYamlIter &iter)
{
    std::map<std::string, std::string> values;
    while (iter.next()) {
        const std::string key(iter.key());
        Open5GSYamlIter child(iter);
        if (child.type() != YAML_SCALAR_NODE) throw std::out_of_range("Bad configuration node at mbstf.objectProtection." + key);
        values[key] = child.value() ? child.value() : "";
    }
    std::string problem;
    const auto settings = objectprotection::parse(values, problem);
    if (!settings) throw std::out_of_range("Bad configuration at " + problem);
    objectprotection::configure(*settings);
    ogs_info("The objects of the Distribution Sessions are protected with the %s of KeyID %s%s", settings->mtkGiven ? "MTK" : "MTK that the MBSTF made",
             LibFlute::MbmsDownloadProtection::key_id(settings->mtk).c_str(),
             objectprotection::srtpSender() ? ", and the streaming data of the Packet Distribution Sessions with SRTP" : ", the streaming data is not protected for want of a salt");
    if (!settings->mtkGiven) {
        if (settings->mtkLifetime) ogs_info("The MTK is renewed every %lld seconds", static_cast<long long>(settings->mtkLifetime->count()));
        ogs_info("The MIKEY message of the MTK is multicast in each ACTIVE Distribution Session with a FLUTE session, and to UDP port 2269 at the IP destination address of the RTP traffic of each ACTIVE Packet Distribution Session with SRTP, when it is activated%s",
                 settings->mtkRepeat.count() > 0 ? (", and every " + std::to_string(settings->mtkRepeat.count()) + " seconds").c_str() : "");
    }
}

void Context::parsePacketFec(Open5GSYamlIter &iter)
{
    PacketFecOptions options;
    while (iter.next()) {
        const std::string key(iter.key());
        Open5GSYamlIter child(iter);
        if (key == "symbolSize" || key == "maxSourceBlockLength" || key == "sourceBlockMilliseconds" || key == "repairPort") {
            if (child.type() != YAML_SCALAR_NODE) throw std::out_of_range("Bad configuration node at mbstf.packetFec." + key);
            const std::string text(child.value());
            size_t idx = 0;
            long value = 0;
            try {
                value = std::stol(text, &idx);
            } catch (const std::logic_error &) {
                throw std::out_of_range("Bad configuration value at mbstf.packetFec." + key);
            }
            if (idx != text.size()) throw std::out_of_range("Bad configuration value at mbstf.packetFec." + key);
            if (key == "symbolSize") {
                if (value < 1 || value > 65535) throw std::out_of_range("Bad configuration value at mbstf.packetFec.symbolSize: it is 1 to 65535 octets");
                options.symbolSize = static_cast<uint16_t>(value);
            } else if (key == "maxSourceBlockLength") {
                /* RFC 6681 clause 6.2.1.2 limits it to less than 8192 for the Raptor scheme, and RFC 5053 clause 5.7 starts a source block at 4 symbols. */
                if (value < 4 || value > 8191) throw std::out_of_range("Bad configuration value at mbstf.packetFec.maxSourceBlockLength: it is 4 to 8191 symbols");
                options.maxSourceBlockLength = static_cast<uint16_t>(value);
            } else if (key == "sourceBlockMilliseconds") {
                if (value < 1 || value > 3600000) throw std::out_of_range("Bad configuration value at mbstf.packetFec.sourceBlockMilliseconds: it is 1 to 3600000");
                options.sourceBlockMilliseconds = static_cast<unsigned>(value);
            } else {
                if (value < 1 || value > 65535) throw std::out_of_range("Bad configuration value at mbstf.packetFec.repairPort: it is a UDP port, 1 to 65535");
                options.repairPort = static_cast<uint16_t>(value);
            }
        } else {
            ogs_warn("Unknown key `mbstf.packetFec.%s` in configuration", key.c_str());
        }
    }
    packetFec = options;
}

void Context::parseBroadcastRepair(Open5GSYamlIter &iter)
{
    RepairRedirect::Settings settings;
    std::string default_uri;
    std::optional<std::string> default_file;
    while (iter.next()) {
        const std::string key(iter.key());
        Open5GSYamlIter child(iter);
        if (key == "requests" || key == "windowSeconds") {
            if (child.type() != YAML_SCALAR_NODE) throw std::out_of_range("Bad configuration node at mbstf.broadcastRepair." + key);
            const std::string text(child.value());
            size_t idx = 0;
            long value = 0;
            try {
                value = std::stol(text, &idx);
            } catch (const std::logic_error &) {
                throw std::out_of_range("Bad configuration value at mbstf.broadcastRepair." + key);
            }
            if (idx != text.size() || value < 1) throw std::out_of_range("Bad configuration value at mbstf.broadcastRepair." + key);
            if (key == "requests") {
                settings.requests = static_cast<unsigned>(value);
            } else {
                settings.window = std::chrono::seconds(value);
            }
        } else if (key == "sessionDescriptionUri" || key == "sessionDescriptionFile") {
            if (child.type() != YAML_SCALAR_NODE) throw std::out_of_range("Bad configuration node at mbstf.broadcastRepair." + key);
            if (key == "sessionDescriptionUri") {
                default_uri = child.value();
            } else {
                default_file = std::string(child.value());
            }
        } else if (key == "sessions") {
            if (child.type() != YAML_SEQUENCE_NODE) throw std::out_of_range("Bad configuration node at mbstf.broadcastRepair.sessions");
            while (child.next()) {
                Open5GSYamlIter entry(child);
                if (entry.type() != YAML_MAPPING_NODE) throw std::out_of_range("Bad configuration node at mbstf.broadcastRepair.sessions");
                std::string id, uri;
                std::optional<std::string> file;
                while (entry.next()) {
                    const std::string field(entry.key());
                    Open5GSYamlIter value(entry);
                    if (value.type() != YAML_SCALAR_NODE) throw std::out_of_range("Bad configuration node at mbstf.broadcastRepair.sessions." + field);
                    if (field == "distSessionId") {
                        id = value.value();
                    } else if (field == "sessionDescriptionUri") {
                        uri = value.value();
                    } else if (field == "sessionDescriptionFile") {
                        file = std::string(value.value());
                    } else {
                        ogs_warn("Unknown key `mbstf.broadcastRepair.sessions.%s` in configuration", field.c_str());
                    }
                }
                if (id.empty()) throw std::out_of_range("mbstf.broadcastRepair.sessions has an entry with no distSessionId");
                if (uri.empty()) throw std::out_of_range("mbstf.broadcastRepair.sessions has an entry with no sessionDescriptionUri");
                settings.sessionTargets[id] = repairTarget("mbstf.broadcastRepair.sessions", uri, file);
            }
        } else {
            ogs_warn("Unknown key `mbstf.broadcastRepair.%s` in configuration", key.c_str());
        }
    }
    if (settings.requests == 0) throw std::out_of_range("mbstf.broadcastRepair needs requests");
    if (!default_uri.empty()) {
        settings.defaultTarget = repairTarget("mbstf.broadcastRepair", default_uri, default_file);
    } else if (default_file) {
        throw std::out_of_range("mbstf.broadcastRepair.sessionDescriptionFile needs sessionDescriptionUri");
    }
    if (!settings.defaultTarget && settings.sessionTargets.empty()) {
        throw std::out_of_range("mbstf.broadcastRepair needs sessionDescriptionUri, or sessions that have one");
    }
    RepairRedirect::configure(settings);
}

void Context::checkTlsSettings() const
{
    /* TS 26.517 V19.3.0 clause 8.2.1.1: "TLS [24] shall be supported on these interfaces"; the clause says nothing of how a server behaves when its TLS settings cannot be
       used. That the MBSTF does not start is this implementation's choice, the same as for mbstf.tlsCaFile and as the MBSF makes for the
       co-located MBS AF. */
    auto check = [](const char *section, const TlsFiles &files) {
        std::string error, warning;
        if (!checkTlsFiles(files, error, warning)) throw std::runtime_error(std::format("{} tls: {}", section, error));
        if (!warning.empty()) ogs_warn("%s tls: %s", section, warning.c_str());
    };
    if (mbsAs.tls) check("mbstf.mbsAs", *mbsAs.tls);
    if (pushIngest.tls) check("mbstf.httpPushIngest", *pushIngest.tls);
}

void Context::startMbsAs()
{
    if (!mbsAs.address.has_value() || m_mbsAsServer) return;
    auto registry = std::make_shared<RepairRegistry>(repairRetention, repairMaxOctetsPerSession);
    /* TS 26.517 V19.2.0 clauses 8.2.3.3.1 and 8.2.3.3.5: the MBS AS names itself MBSAS, with the host name and the release number. */
    const std::string host_name = serverident::localHostName();
    if (host_name.empty()) ogs_warn("The host name of this machine cannot be read, the Server header of the MBS AS carries none");
    const std::string header = serverident::headerValue("MBSAS", host_name, std::format("{}/{}; microhttpd/{}", MBSTF_NAME, MBSTF_VERSION, MHD_get_version()));
    auto server = std::make_unique<MbsAsServer>(mbsAs.address.value(), registry, header, std::chrono::seconds(60), mbsAs.tls, mbsAsIngest, mbsAsPull);
    if (!server->running()) {
        ogs_error("The MBS AS is not running: the address configured at mbstf.mbsAs could not be used%s. Objects are not kept for repair.",
                  mbsAs.tls.has_value() ? ", or its TLS certificate and key could not (it is not started as cleartext HTTP)" : "");
        return;
    }
    m_mbsAsServer = std::move(server);
    repairRegistry = registry;
    if (!RepairExposure::baseUrl()) {
        /* A session that is ingested by pull is told the endpoint of the MBSTF, which is the address that its MBS AS server listens on when the
           operator does not name another; a wildcard address is not one that an MBS AS can reach.
           Basis: 3GPP TS 26.502 V19.6.0, clause 5.3. */
        const auto *address = reinterpret_cast<const struct sockaddr *>(&*mbsAs.address);
        char host[INET6_ADDRSTRLEN] = "";
        bool wildcard = false;
        if (address->sa_family == AF_INET6) {
            const auto *in6 = reinterpret_cast<const struct sockaddr_in6 *>(address);
            wildcard = IN6_IS_ADDR_UNSPECIFIED(&in6->sin6_addr);
            inet_ntop(AF_INET6, &in6->sin6_addr, host, sizeof(host));
        } else {
            const auto *in4 = reinterpret_cast<const struct sockaddr_in *>(address);
            wildcard = in4->sin_addr.s_addr == htonl(INADDR_ANY);
            inet_ntop(AF_INET, &in4->sin_addr, host, sizeof(host));
        }
        if (wildcard) {
            ogs_warn("mbstf.mbsAs listens on a wildcard address that an MBS AS cannot fetch from: set mbstf.repairExposureBaseUrl, or a session that is ingested by pull is given no endpoint");
        } else {
            RepairExposure::baseUrl(std::format("{}://{}{}{}:{}", m_mbsAsServer->tlsEnabled() ? "https" : "http", address->sa_family == AF_INET6 ? "[" : "", host,
                                                address->sa_family == AF_INET6 ? "]" : "", static_cast<unsigned>(m_mbsAsServer->port())));
        }
    }
    RepairExposure::served(true);
    if (mbsAsPull.enabled()) ogs_info("MBS AS fetches the objects it does not hold from the MBSTF endpoint of mbstf.mbsAsPull");
    if (mbsAsIngest.enabled) ogs_info("MBS AS takes the objects that an MBSTF publishes to it (PUT or POST) from the clients of mbstf.mbsAsIngest.allowFrom");
    ogs_info("MBS AS listening on port %u (%s); objects are kept %lld s, at most %zu octets per Distribution Session",
             static_cast<unsigned>(m_mbsAsServer->port()), m_mbsAsServer->tlsEnabled() ? "HTTPS" : "HTTP", static_cast<long long>(repairRetention.count()), repairMaxOctetsPerSession);
}

void Context::addDistributionSession(const std::shared_ptr<DistributionSession> &session)
{
    std::string id(session->distributionSessionId());
    std::shared_ptr<DistributionSession> sess_ptr(session);
    distributionSessions.insert(std::make_pair(std::move(id), std::move(sess_ptr)));
    updateNFLoad();
}


void Context::abortAllIngest()
{
    for (auto &entry : distributionSessions) {
        if (!entry.second) continue;
        const std::shared_ptr<Controller> &controller = entry.second->controller();
        if (controller) controller->abortIngest();
    }
    PacketIngester::shutdownShared(); // the one receiver of the shared packet ingest port
    DistributionSessionSubscription::releaseFinalNotifications();
}

void Context::abortAllOutput()
{
    for (auto &entry : distributionSessions) {
        if (!entry.second) continue;
        const std::shared_ptr<Controller> &controller = entry.second->controller();
        if (controller) controller->abortOutput();
    }
}

void Context::deleteDistributionSession(const std::string &distributionSessionid)
{
    auto it = distributionSessions.find(distributionSessionid);
    if (it != distributionSessions.end()) {
        distributionSessions.erase(it);
        updateNFLoad();
    } else {
        throw std::out_of_range("MBST Distribution session not found");
    }
}

const std::shared_ptr<DistributionSession> &Context::findDistributionSession(const std::string &distributionSessionid)
{
    auto it = distributionSessions.find(distributionSessionid);
    if (it != distributionSessions.end()) {
        return it->second;
    }
    static const std::shared_ptr<DistributionSession> null_dist_sess(nullptr);
    return null_dist_sess;
}

void Context::parseCacheControl(Open5GSYamlIter &iter) {
    while (iter.next()) {
        std::string cc_key(iter.key());
        std::string cc_val(iter.value());
        try {
            if (cc_key == "distMaxAge") {
                cacheControl.distMaxAge = std::stol(cc_val);
            } else if (cc_key == "ObjectMaxAge") {
                cacheControl.defaultObjectMaxAge = std::stol(cc_val);
            }
        } catch (std::out_of_range &ex) {
            ogs_error("Cache control value for %s of \"%s\" is too big for integer storage.", cc_key.c_str(), cc_val.c_str());
        } catch (std::invalid_argument &ex) {
            ogs_error("Cache control value for %s of \"%s\" is not understood as an integer.", cc_key.c_str(), cc_val.c_str());
        }
    }
}

static RedirectControl::Target parseRedirectTarget(const std::string &where, Open5GSYamlIter &iter, std::optional<std::string> *dist_session_id)
{
    RedirectControl::Target target;
    bool has_api_root = false;
    bool has_nf_instance_id = false;
    std::optional<std::string> id;
    while (iter.next()) {
        const std::string key(iter.key());
        Open5GSYamlIter value_iter(iter);
        if (value_iter.type() != YAML_SCALAR_NODE) throw std::out_of_range(std::format("Bad configuration node at {}.{}", where, key));
        const std::string value(value_iter.value() ? value_iter.value() : "");
        if (key == "apiRoot") {
            if (!RedirectControl::apiRootValid(value)) {
                throw std::out_of_range(std::format("Bad configuration value at {}.apiRoot: \"{}\" is not the apiRoot of an HTTP or HTTPS server", where, value));
            }
            target.apiRoot = RedirectControl::normalisedApiRoot(value);
            has_api_root = true;
        } else if (key == "nfInstanceId") {
            static const std::regex uuid("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}");
            if (!std::regex_match(value, uuid)) throw std::out_of_range(std::format("Bad configuration value at {}.nfInstanceId: \"{}\" is not a UUID", where, value));
            target.nfInstanceId = value;
            has_nf_instance_id = true;
        } else if (key == "nfServiceInstanceId") {
            if (value.empty() || value.find_first_of(" \t;,\"") != std::string::npos) {
                throw std::out_of_range(std::format("Bad configuration value at {}.nfServiceInstanceId: \"{}\" is not a token", where, value));
            }
            target.nfServiceInstanceId = value;
        } else if (key == "permanent") {
            if (value != "true" && value != "false") throw std::out_of_range(std::format("Bad configuration value at {}.permanent: \"{}\" is not true or false", where, value));
            target.permanent = value == "true";
        } else if (key == "distSessionId" && dist_session_id) {
            if (value.empty() || value.find('/') != std::string::npos) throw std::out_of_range(std::format("Bad configuration value at {}.distSessionId: \"{}\"", where, value));
            id = value;
        } else {
            ogs_warn("Unknown key `%s.%s` in configuration", where.c_str(), key.c_str());
        }
    }
    if (!has_api_root) throw std::out_of_range(std::format("Missing configuration value at {}.apiRoot", where));
    /* Every redirect has to indicate the new MBSTF in the header, so a target that does not name its NF instance is refused.
       Basis: 3GPP TS 29.581 V19.3.0, clause 6.1.10. */
    if (!has_nf_instance_id) throw std::out_of_range(std::format("Missing configuration value at {}.nfInstanceId", where));
    if (dist_session_id) {
        if (!id) throw std::out_of_range(std::format("Missing configuration value at {}.distSessionId", where));
        *dist_session_id = id;
    }
    return target;
}

void Context::parseRedirect(Open5GSYamlIter &iter)
{
    while (iter.next()) {
        const std::string key(iter.key());
        Open5GSYamlIter child(iter);
        if (key == "create") {
            if (child.type() != YAML_MAPPING_NODE) throw std::out_of_range("Bad configuration node at mbstf.redirect.create");
            RedirectControl::createTarget(parseRedirectTarget("mbstf.redirect.create", child, nullptr));
        } else if (key == "sessions") {
            if (child.type() != YAML_SEQUENCE_NODE) throw std::out_of_range("Bad configuration node at mbstf.redirect.sessions");
            while (child.next()) {
                Open5GSYamlIter entry(child);
                if (entry.type() != YAML_MAPPING_NODE) throw std::out_of_range("Bad configuration node at mbstf.redirect.sessions");
                std::optional<std::string> id;
                const RedirectControl::Target target = parseRedirectTarget("mbstf.redirect.sessions", entry, &id);
                RedirectControl::sessionTarget(*id, target);
            }
        } else {
            ogs_warn("Unknown key `mbstf.redirect.%s` in configuration", key.c_str());
        }
    }
}

void Context::parseManifestHandlerGlobals(const std::string &pc_key, Open5GSYamlIter &iter)   {
    while (iter.next()) {
        std::string mhg_key(iter.key());
        if (mhg_key == "manifestRepetitionRate") {
            Open5GSYamlIter man_rep_iter(iter);
            if (man_rep_iter.type() == YAML_SCALAR_NODE) {
                try {
                    manifestGlobals.manifestRepetitionRate = parseDuration(man_rep_iter.value());
                } catch (std::out_of_range &ex) {
                    throw std::out_of_range(std::format("Bad configuration data type for mbstf.{}.{}: {}", pc_key, mhg_key, ex.what()));
                }
            } else {
                throw std::out_of_range(std::format("Bad configuration data type for mbstf.{}.{}: Value is not a duration", pc_key, mhg_key));
            }
        } else if (mhg_key == "distributionOffset" || mhg_key == "cleanUpTime") {
            Open5GSYamlIter duration_iter(iter);
            if (duration_iter.type() != YAML_SCALAR_NODE) {
                throw std::out_of_range(std::format("Bad configuration data type for mbstf.{}.{}: Value is not a duration", pc_key, mhg_key));
            }
            std::chrono::milliseconds duration;
            try {
                duration = parseDuration(duration_iter.value());
            } catch (std::out_of_range &ex) {
                throw std::out_of_range(std::format("Bad configuration data type for mbstf.{}.{}: {}", pc_key, mhg_key, ex.what()));
            }
            if (duration.count() < 0) {
                throw std::out_of_range(std::format("Bad configuration value for mbstf.{}.{}: The duration is negative", pc_key, mhg_key));
            }
            if (mhg_key == "distributionOffset") {
                manifestGlobals.distributionOffset = duration;
            } else {
                manifestGlobals.cleanUpTime = duration;
            }
        } else {
            ogs_warn("Unknown configuration key mbstf.%s.%s", pc_key.c_str(), mhg_key.c_str());
        }
    }
}

void Context::parseConfiguration(std::string &pc_key, Open5GSYamlIter &iter)   {
     ogs_list_t list, list6;
     ogs_socknode_t *node = NULL, *node6 = NULL;
     int rv;
     int i, family = AF_UNSPEC;
     int num = 0;
     const char *hostname[OGS_MAX_NUM_OF_HOSTNAME];
     int num_of_advertise = 0;
     const char *advertise[OGS_MAX_NUM_OF_HOSTNAME];
     uint16_t port = 0;
     const char *dev = NULL;
     ogs_sockaddr_t *addr = NULL;
     ogs_sockopt_t option;
     bool is_option = false;
     bool has_tls = false;
     std::string tls_key_file, tls_pem_file;
     std::optional<std::string> tls_key_password;

     while (iter.next()) {
         std::string sbi_key(iter.key());
         if(sbi_key == "family") {
             const char *v = iter.value();
             if (v) family = atoi(v);
             if (family != AF_UNSPEC && family != AF_INET && family != AF_INET6) {
                 ogs_warn("Ignore family(%d) : ""AF_UNSPEC(%d), " "AF_INET(%d), AF_INET6(%d) ", family, AF_UNSPEC, AF_INET, AF_INET6);
                 family = AF_UNSPEC;
             }
         } else if ((sbi_key == "addr") || (sbi_key == "name")) {
             Open5GSYamlIter hostname_iter(iter);
             ogs_assert(hostname_iter.type() != YAML_MAPPING_NODE);
             do {
                    if (hostname_iter.type() == YAML_SEQUENCE_NODE) {
                        if (!hostname_iter.next()) break;
                    }
                    ogs_assert(num < OGS_MAX_NUM_OF_HOSTNAME);
                    hostname[num++] = hostname_iter.value();
                } while (hostname_iter.type() == YAML_SEQUENCE_NODE);
         } else if (sbi_key == "advertise") {
             Open5GSYamlIter advertise_iter(iter);
             ogs_assert(advertise_iter.type() != YAML_MAPPING_NODE);
             do {
                    if (advertise_iter.type() == YAML_SEQUENCE_NODE) {
                        if (!advertise_iter.next()) break;
                    }
                   ogs_assert(num_of_advertise < OGS_MAX_NUM_OF_HOSTNAME);
                   advertise[num_of_advertise++] = advertise_iter.value();
                } while (advertise_iter.type() == YAML_SEQUENCE_NODE);
        } else if (sbi_key == "port") {
             const char *v = iter.value();
             if (v) port = atoi(v);
        } else if (sbi_key == "dev") {
             dev = iter.value();
        } else if (sbi_key == "option") {
             /*
             rv = ogs_app_config_parse_sockopt(&iter, &option);
             if (rv != OGS_OK) {
                 ogs_debug("ogs_app_config_parse_sockopt() failed");
                 return rv;
             }
             */
             is_option = true;
        } else if (sbi_key == "tls") {
            Open5GSYamlIter tls_iter(iter);
            has_tls = true;
            while (tls_iter.next()) {
              std::string tls_key(tls_iter.key());
              if (tls_key == "key") {
                   /* the PEM file of the private key */
                   if (tls_iter.value()) tls_key_file = tls_iter.value();
               } else if (tls_key == "pem") {
                   /* the PEM file of the certificate, followed by any intermediates */
                   if (tls_iter.value()) tls_pem_file = tls_iter.value();
               } else if (tls_key == "password") {
                   /* the password of the private key, if it is encrypted */
                   if (tls_iter.value()) tls_key_password = std::string(tls_iter.value());
               } else
                   ogs_warn("unknown key `%s`", tls_key.c_str());
            }
        } else
            ogs_warn("unknown key `%s`", sbi_key.c_str());

    }
    if (port == 0){
        ogs_warn("Specify the [%s] port, otherwise a random port will be used", pc_key.c_str());
    }

    addr = NULL;
    for (i = 0; i < num; i++) {
        rv = ogs_addaddrinfo(&addr, family, hostname[i], port, 0);
        ogs_assert(rv == OGS_OK);
    }

    if (has_tls && pc_key != "mbsAs" && pc_key != "httpPushIngest") {
        ogs_warn("mbstf.%s: a tls block is not used here (the SBI servers of Open5GS take their TLS settings from the sbi section of the "
                 "Open5GS configuration, and a packet socket has none)", pc_key.c_str());
    }

    if (pc_key == "packetIngest") {
        /* Not an SBI server either: the packet ingest socket is a UDP socket that PacketIngester binds to this
           address itself, and nothing else used the server made here. The address is only kept. */
        if (packetIngest.address.has_value()) {
            ogs_warn("mbstf.packetIngest lists more than one address; the packet ingest uses the first and ignores the rest");
        } else if (addr) {
            struct sockaddr_storage ss = {};
            if (addr->ogs_sa_family == AF_INET6) {
                memcpy(&ss, &addr->sin6, sizeof(addr->sin6));
            } else {
                memcpy(&ss, &addr->sin, sizeof(addr->sin));
            }
            packetIngest.address = ss;
            if (num_of_advertise > 0 && advertise[0]) packetIngest.advertise = std::string(advertise[0]);
        }
        if (dev) ogs_warn("mbstf.packetIngest does not take a device; set its address");
        if (addr) ogs_freeaddrinfo(addr);
        return;
    }

    if (pc_key == "mbsAs") {
        /* Not an SBI server either: the MBS AS is a libmicrohttpd daemon that MbsAsServer binds to this address itself. The address is only kept. */
        if (mbsAs.address.has_value()) {
            ogs_warn("mbstf.mbsAs lists more than one address; the MBS AS uses the first and ignores the rest");
        } else if (addr) {
            struct sockaddr_storage ss = {};
            if (addr->ogs_sa_family == AF_INET6) {
                memcpy(&ss, &addr->sin6, sizeof(addr->sin6));
            } else {
                memcpy(&ss, &addr->sin, sizeof(addr->sin));
            }
            mbsAs.address = ss;
            /* A tls block selects HTTPS. One that lacks a file is kept as it is, so that the MBS AS refuses to start and says which file
               it could not read, rather than serving cleartext HTTP where TLS was asked for. */
            if (has_tls) mbsAs.tls = MbsAsServer::TlsFiles{tls_pem_file, tls_key_file, tls_key_password};
        }
        if (num_of_advertise > 0) ogs_warn("mbstf.mbsAs does not take an advertise name; the address that clients repair from is the one the MBSF announces (mbsf.objectRepairParameters)");
        if (dev) ogs_warn("mbstf.mbsAs does not take a device; set its address");
        if (addr) ogs_freeaddrinfo(addr);
        return;
    }

    if (pc_key == "httpPushIngest") {
        /* Not an SBI server. The object push server is a libmicrohttpd daemon that PushObjectIngester
           binds to this address itself, and a listening SBI server made here as well would hold the
           address and port, so that bind could never succeed. The address is only kept. The tls block and
           the advertise name belong to the entry whether or not it has an address: an entry without one
           is served on the wildcard address, and a tls block never gives a cleartext server. The first
           entry is the one that is used. */
        if (pushIngest.entryRead) {
            ogs_warn("mbstf.httpPushIngest lists more than one entry; the object push server uses the first "
                     "and ignores the rest");
        } else {
            pushIngest.entryRead = true;
            if (addr) {
                struct sockaddr_storage ss = {};
                if (addr->ogs_sa_family == AF_INET6) {
                    memcpy(&ss, &addr->sin6, sizeof(addr->sin6));
                } else {
                    memcpy(&ss, &addr->sin, sizeof(addr->sin));
                }
                pushIngest.address = ss;
            }
            if (num_of_advertise > 0 && advertise[0]) pushIngest.advertise = std::string(advertise[0]);
            /* As for mbstf.mbsAs: a block that lacks a file is kept, so that the server refuses to start rather than serve cleartext. */
            if (has_tls) pushIngest.tls = TlsFiles{tls_pem_file, tls_key_file, tls_key_password};
        }
        if (dev) ogs_warn("mbstf.httpPushIngest does not take a device; set its address");
        if (addr) ogs_freeaddrinfo(addr);
        return;
    }

    ogs_list_init(&list);
    ogs_list_init(&list6);

    if (addr) {
        if (ogs_global_conf()->parameter.no_ipv4 == 0)
            ogs_socknode_add(&list, AF_INET, addr, NULL);
        if (ogs_global_conf()->parameter.no_ipv6 == 0)
            ogs_socknode_add(&list6, AF_INET6, addr, NULL);
        ogs_freeaddrinfo(addr);
    }

    if (dev) {
        rv = ogs_socknode_probe(
                        ogs_global_conf()->parameter.no_ipv4 ? NULL : &list,
                                    ogs_global_conf()->parameter.no_ipv6 ? NULL : &list6,
                                    dev, port, NULL);
        ogs_assert(rv == OGS_OK);
    }

    addr = NULL;
    for (i = 0; i < num_of_advertise; i++) {
        rv = ogs_addaddrinfo(&addr,
                                    family, advertise[i], port, 0);
        ogs_assert(rv == OGS_OK);
    }
    node = (ogs_socknode_t *)ogs_list_first(&list);
    if (node) {
        int matches = 0;
        //ogs_sbi_server_t *server;
        matches = checkForAddr(node);

        if(!matches) {
            std::shared_ptr<Open5GSSBIServer> newServer;
            newServer.reset(new Open5GSSBIServer(node, is_option ? &option : nullptr));
            newServer->ogsSBIServerAdvertise(addr);

            if (pc_key == "distSessionAPI") {
                servers[SERVER_DISTRIBUTION_SESSION].push_back(newServer);
            } else if (pc_key == "httpPushIngest") {
                 servers[SERVER_OBJECT_PUSH].push_back(newServer);
            } else if (pc_key == "packetIngest") {
                servers[SERVER_RTP].push_back(newServer);
            }

            /*
                if (key) server->tls.key = key;
                if (pem) server->tls.pem = pem;
            */
        }
    }
    node6 = (ogs_socknode_t *)ogs_list_first(&list6);
    if (node6) {
        int matches = 0;
        matches = checkForAddr(node6);

        if(!matches) {
            std::shared_ptr<Open5GSSBIServer> newServer;
            newServer.reset(new Open5GSSBIServer(node6, is_option ? &option : nullptr));
            newServer->ogsSBIServerAdvertise(addr);

            if (pc_key == "distSessionAPI") {
                servers[SERVER_DISTRIBUTION_SESSION].push_back(newServer);
            } else if (pc_key == "httpPushIngest") {
                 servers[SERVER_OBJECT_PUSH].push_back(newServer);
            } else if (pc_key == "packetIngest") {
                servers[SERVER_RTP].push_back(newServer);
            }
        }
    }

    if (addr) ogs_freeaddrinfo(addr);
    ogs_socknode_remove_all(&list);
    ogs_socknode_remove_all(&list6);
}

std::vector<std::shared_ptr<Open5GSSockAddr> > Context::DistributionSessionServerAddress()
{
    std::vector<std::shared_ptr<Open5GSSockAddr> > sockAddrs;
    std::vector<std::shared_ptr<Open5GSSBIServer>> srvs = servers[SERVER_DISTRIBUTION_SESSION];
    if(!srvs.empty()) {
        for (const auto &srv: srvs) {
            std::shared_ptr<Open5GSSockAddr> sockAddr;
            sockAddr.reset(new Open5GSSockAddr(srv->ogsSBIServer()->node.addr));
            sockAddrs.push_back(sockAddr);
        }
    }
    return sockAddrs;
}

int Context::checkForAddr(ogs_socknode_t *node)
{
    int i = 0;
    for (i=0; i<SERVER_MAX_NUM; i++) {
        std::vector<std::shared_ptr<Open5GSSBIServer>> srvs = servers[i];
        for (const auto &srv: srvs) {
            if( srv && ogs_sockaddr_is_equal(node->addr, srv->ogsSBIServer()->node.addr)) {
                return 1;
            }
        }
    }
    return 0;
}

void Context::updateNFLoad()
{
    ogs_sbi_nf_service_t *svc;
    ogs_sbi_nf_instance_t *this_nf = ogs_sbi_self()->nf_instance;

    double total_mbr = 0.0;
    for (const auto & [dist_sess_id, dist_sess] : distributionSessions) {
        if (dist_sess->getState() == DistSessionState::VAL_ACTIVE) {
            const std::optional<BitRate> &mbr = dist_sess->getMbr();
            if (mbr) {
                total_mbr += mbr.value().bitRate();
            }
        }
    }
    int new_load = static_cast<int>(total_mbr/1000000.0);

    this_nf->load += new_load;
    ogs_list_for_each(&this_nf->nf_service_list, svc) {
        if (svc->name == OpenAPI_service_name_nmbstf_distsession) {
            svc->load += new_load;
        }
    }
}

std::chrono::milliseconds Context::parseDuration(const std::string &duration_string)
{
    char *ext = NULL;
    unsigned long long val = strtoull(duration_string.c_str(), &ext, 10);
    if (ext == duration_string.c_str()) throw std::out_of_range("duration must be an integer with optional units");
    std::string units(ext);
    if (units == "ms") {
        return std::chrono::milliseconds(val);
    } else if (units.empty() || units == "s") {
        return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::seconds(val));
    } else if (units == "m") {
        return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::minutes(val));
    } else if (units == "h") {
        return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::hours(val));
    } else if (units == "d") {
        return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::days(val));
    } else if (units == "w") {
        return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::weeks(val));
    }

    throw std::out_of_range("duration units must be either omitted, \"ms\", \"s\", \"m\", \"h\", \"d\" or \"w\"");
}

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
