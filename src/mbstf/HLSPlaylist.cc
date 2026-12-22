/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: HLS Playlist class
 ******************************************************************************
 * License: 5G-MAG Public License v1
 *
 * For full license terms please see the LICENSE file distributed with this
 * program. If this file is missing then the license can be retrieved from
 * https://drive.google.com/file/d/1cinCiA778IErENZ3JN52VFW-1ffHpx7Z/view
 */
#include <algorithm>
#include <cstdlib>
#include <map>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include "common.hh"

#include "HLSPlaylist.hh"

MBSTF_NAMESPACE_START

namespace {

/* Add a URI once, keeping the order in which they first appear. */
void add_once(std::vector<std::string> &uris, const std::string &uri)
{
    if (uri.empty()) return;
    if (std::find(uris.begin(), uris.end(), uri) == uris.end()) uris.push_back(uri);
}

std::string trim(const std::string &text)
{
    const auto first = text.find_first_not_of(" \t");
    if (first == std::string::npos) return std::string();
    const auto last = text.find_last_not_of(" \t");
    return text.substr(first, last - first + 1);
}

bool starts_with(const std::string &text, const char *prefix)
{
    return text.rfind(prefix, 0) == 0;
}

/* The value after the colon of a tag such as "#EXTINF:4.0,", or none for a tag without one. */
std::string tag_value(const std::string &line)
{
    const auto colon = line.find(':');
    if (colon == std::string::npos) return std::string();
    return line.substr(colon + 1);
}

std::optional<double> to_seconds(const std::string &text)
{
    const std::string value = trim(text);
    if (value.empty()) return std::nullopt;
    char *end = nullptr;
    const double seconds = std::strtod(value.c_str(), &end);
    if (end == value.c_str() || seconds < 0.0) return std::nullopt;
    return seconds;
}

}

std::map<std::string, std::string> HLSPlaylist::parseAttributeList(const std::string &attribute_list)
{
    std::map<std::string, std::string> attributes;
    size_t pos = 0;
    while (pos < attribute_list.size()) {
        const auto equals = attribute_list.find('=', pos);
        if (equals == std::string::npos) break;
        const std::string name = trim(attribute_list.substr(pos, equals - pos));
        pos = equals + 1;
        std::string value;
        if (pos < attribute_list.size() && attribute_list[pos] == '"') {
            /* a quoted string runs to the next quote, and may hold commas */
            const auto close = attribute_list.find('"', pos + 1);
            if (close == std::string::npos) {
                value = attribute_list.substr(pos + 1);
                pos = attribute_list.size();
            } else {
                value = attribute_list.substr(pos + 1, close - pos - 1);
                pos = close + 1;
            }
            const auto comma = attribute_list.find(',', pos);
            pos = (comma == std::string::npos) ? attribute_list.size() : comma + 1;
        } else {
            const auto comma = attribute_list.find(',', pos);
            value = attribute_list.substr(pos, comma == std::string::npos ? std::string::npos : comma - pos);
            pos = (comma == std::string::npos) ? attribute_list.size() : comma + 1;
        }
        if (!name.empty()) attributes[name] = value;
    }
    return attributes;
}

HLSPlaylist HLSPlaylist::parse(const std::string &text)
{
    std::istringstream stream(text);
    std::string line;
    bool first_line = true;
    bool saw_master_tag = false;
    /* The URI line that follows an EXT-X-STREAM-INF or EXTINF tag belongs to it. */
    enum class Pending { NONE, VARIANT, SEGMENT } pending = Pending::NONE;
    double pending_duration = 0.0;

    HLSPlaylist playlist;

    while (std::getline(stream, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (first_line) {
            /* a byte order mark may precede the tag */
            if (starts_with(line, "\xEF\xBB\xBF")) line.erase(0, 3);
            if (trim(line) != "#EXTM3U") throw std::invalid_argument("Does not look like an HLS playlist as it does not start with #EXTM3U");
            first_line = false;
            continue;
        }
        line = trim(line);
        if (line.empty()) continue;

        if (line[0] != '#') {
            /* a URI line */
            if (pending == Pending::VARIANT) {
                add_once(playlist.m_mediaPlaylistUris, line);
            } else if (pending == Pending::SEGMENT) {
                playlist.m_segments.push_back(Segment{line, pending_duration});
            }
            pending = Pending::NONE;
            continue;
        }
        if (!starts_with(line, "#EXT")) continue; /* a comment */

        if (starts_with(line, "#EXT-X-STREAM-INF:")) {
            saw_master_tag = true;
            pending = Pending::VARIANT;
        } else if (starts_with(line, "#EXT-X-I-FRAME-STREAM-INF:")) {
            saw_master_tag = true;
            const auto attributes = parseAttributeList(tag_value(line));
            const auto uri = attributes.find("URI");
            if (uri != attributes.end()) add_once(playlist.m_mediaPlaylistUris, uri->second);
        } else if (starts_with(line, "#EXT-X-MEDIA:")) {
            saw_master_tag = true;
            const auto attributes = parseAttributeList(tag_value(line));
            const auto uri = attributes.find("URI");
            if (uri != attributes.end()) add_once(playlist.m_mediaPlaylistUris, uri->second);
        } else if (starts_with(line, "#EXT-X-SESSION-DATA:")) {
            saw_master_tag = true;
            const auto attributes = parseAttributeList(tag_value(line));
            const auto uri = attributes.find("URI");
            if (uri != attributes.end()) add_once(playlist.m_sessionDataUris, uri->second);
        } else if (starts_with(line, "#EXT-X-SESSION-KEY:")) {
            saw_master_tag = true; /* the key is not an object to distribute */
        } else if (starts_with(line, "#EXTINF:")) {
            const std::string value = tag_value(line);
            pending_duration = to_seconds(value.substr(0, value.find(','))).value_or(0.0);
            pending = Pending::SEGMENT;
        } else if (starts_with(line, "#EXT-X-MAP:")) {
            const auto attributes = parseAttributeList(tag_value(line));
            const auto uri = attributes.find("URI");
            if (uri != attributes.end()) add_once(playlist.m_initSegmentUris, uri->second);
        } else if (starts_with(line, "#EXT-X-TARGETDURATION:")) {
            playlist.m_targetDuration = to_seconds(tag_value(line));
        } else if (starts_with(line, "#EXT-X-ENDLIST")) {
            playlist.m_ended = true;
        } else if (starts_with(line, "#EXT-X-PLAYLIST-TYPE:")) {
            if (trim(tag_value(line)) == "VOD") playlist.m_ended = true;
        }
    }

    if (first_line) throw std::invalid_argument("Does not look like an HLS playlist as it is empty");

    /* A playlist with a master playlist tag is a master playlist (RFC 8216 clause 4.3.4). */
    playlist.m_type = saw_master_tag ? Type::MASTER : Type::MEDIA;
    return playlist;
}

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
