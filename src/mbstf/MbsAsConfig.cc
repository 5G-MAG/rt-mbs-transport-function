/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: configuration of the MBS AS server
 ******************************************************************************
 * Copyright: (C)2026 British Broadcasting Corporation
 * License: 5G-MAG Public License v1
 *
 * For full license terms please see the LICENSE file distributed with this
 * program. If this file is missing then the license can be retrieved from
 * https://drive.google.com/file/d/1cinCiA778IErENZ3JN52VFW-1ffHpx7Z/view
 */

#include <chrono>
#include <stdexcept>
#include <string>

#include "ogs-app.h"
#include "ogs-sbi.h"

#include "common.hh"
#include "RepairForwarder.hh"

#include "MbsAsConfig.hh"

MBSTF_NAMESPACE_START

MbsAsIngest::Settings parseMbsAsIngest(Open5GSYamlIter &iter, const std::string &where)
{
    MbsAsIngest::Settings settings;
    auto add = [&settings, &where](const std::string &text) {
        const auto prefix = MbsAsIngest::Prefix::parse(text);
        if (!prefix) throw std::out_of_range("Bad configuration value at " + where + ".allowFrom: \"" + text + "\" is not an IP address or an address with a prefix length");
        settings.allowFrom.push_back(*prefix);
    };
    while (iter.next()) {
        const std::string key(iter.key());
        Open5GSYamlIter child(iter);
        if (key == "allowFrom") {
            if (child.type() == YAML_SCALAR_NODE) {
                add(child.value());
            } else if (child.type() == YAML_SEQUENCE_NODE) {
                while (child.next()) {
                    Open5GSYamlIter entry(child);
                    if (entry.type() != YAML_SCALAR_NODE) throw std::out_of_range("Bad configuration node at " + where + ".allowFrom");
                    add(entry.value());
                }
            } else {
                throw std::out_of_range("Bad configuration node at " + where + ".allowFrom");
            }
        } else {
            ogs_warn("Unknown key `%s.%s` in configuration", where.c_str(), key.c_str());
        }
    }
    /* Whoever can publish can change what the repair clients are given, so the endpoint is not opened to every address by leaving the list out. */
    if (settings.allowFrom.empty()) throw std::out_of_range(where + " needs allowFrom: the addresses, or address prefixes, of the clients that may publish");
    settings.enabled = true;
    return settings;
}

/* An endpoint of the MBSTF that the MBS AS fetches from: an http or https URL with a host and no query or fragment, taken without a trailing slash. */

static std::string pullEndpoint(const std::string &where, const std::string &url)
{
    const std::string problem = RepairForwarder::baseUrlProblem(url);
    if (!problem.empty()) throw std::out_of_range("Bad configuration value at " + where + ": " + problem);
    std::string endpoint(url);
    while (!endpoint.empty() && endpoint.back() == '/') endpoint.pop_back();
    return endpoint;
}

MbsAsPull::Settings parseMbsAsPull(Open5GSYamlIter &iter, const std::string &where)
{
    MbsAsPull::Settings settings;
    while (iter.next()) {
        const std::string key(iter.key());
        Open5GSYamlIter child(iter);
        if (key == "origin") {
            if (child.type() != YAML_SCALAR_NODE) throw std::out_of_range("Bad configuration node at " + where + ".origin");
            settings.origin = pullEndpoint(where + ".origin", child.value());
        } else if (key == "timeoutSeconds") {
            if (child.type() != YAML_SCALAR_NODE) throw std::out_of_range("Bad configuration node at " + where + ".timeoutSeconds");
            const std::string text(child.value());
            size_t idx = 0;
            long value = 0;
            try {
                value = std::stol(text, &idx);
            } catch (const std::logic_error &) {
                throw std::out_of_range("Bad configuration value at " + where + ".timeoutSeconds");
            }
            if (idx != text.size() || value < 1 || value > 3600) throw std::out_of_range("Bad configuration value at " + where + ".timeoutSeconds (1 to 3600)");
            settings.timeout = std::chrono::seconds(value);
        } else if (key == "sessions") {
            if (child.type() != YAML_SEQUENCE_NODE) throw std::out_of_range("Bad configuration node at " + where + ".sessions");
            while (child.next()) {
                Open5GSYamlIter entry(child);
                if (entry.type() != YAML_MAPPING_NODE) throw std::out_of_range("Bad configuration node at " + where + ".sessions");
                std::string id, base_url;
                while (entry.next()) {
                    const std::string field(entry.key());
                    Open5GSYamlIter value(entry);
                    if (value.type() != YAML_SCALAR_NODE) throw std::out_of_range("Bad configuration node at " + where + ".sessions." + field);
                    if (field == "distSessionId") {
                        id = value.value();
                    } else if (field == "baseUrl") {
                        base_url = value.value();
                    } else {
                        ogs_warn("Unknown key `%s.sessions.%s` in configuration", where.c_str(), field.c_str());
                    }
                }
                if (id.empty()) throw std::out_of_range(where + ".sessions has an entry with no distSessionId");
                if (base_url.empty()) throw std::out_of_range(where + ".sessions has an entry with no baseUrl");
                settings.sessions[id] = pullEndpoint(where + ".sessions.baseUrl", base_url);
            }
        } else {
            ogs_warn("Unknown key `%s.%s` in configuration", where.c_str(), key.c_str());
        }
    }
    if (!settings.enabled()) throw std::out_of_range(where + " needs an origin, or sessions that have a baseUrl");
    return settings;
}


MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
