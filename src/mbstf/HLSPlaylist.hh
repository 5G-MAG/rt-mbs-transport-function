#ifndef _MBS_TF_HLS_PLAYLIST_HH_
#define _MBS_TF_HLS_PLAYLIST_HH_
/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: HLS Playlist class
 ******************************************************************************
 * License: 5G-MAG Public License v1
 *
 * For full license terms please see the LICENSE file distributed with this
 * program. If this file is missing then the license can be retrieved from
 * https://drive.google.com/file/d/1cinCiA778IErENZ3JN52VFW-1ffHpx7Z/view
 */
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "common.hh"

MBSTF_NAMESPACE_START

/** The objects that an HLS playlist (RFC 8216) refers to.
 *
 * This reads the playlist as far as the MBSTF needs it to find the objects to ingest and when they are due; it does not validate it as a
 * client would. The URIs are returned as they are written in the playlist, relative ones are not resolved.
 *
 * What is left out on purpose: the URIs of encryption keys (EXT-X-KEY, EXT-X-SESSION-KEY) are not objects to distribute, as a key server
 * is not an ancillary object of the presentation; the partial segments, preload hints and rendition reports of Low-Latency HLS are not
 * read, so a segment of such a playlist is distributed whole once it is listed; variable substitution (EXT-X-DEFINE) is not applied.
 */
class HLSPlaylist {
public:
    enum class Type { MASTER, MEDIA };

    struct Segment {
        std::string uri;
        double duration; ///< seconds, as EXTINF gives it
    };

    /** Read a playlist.
     *
     * @param text The playlist.
     * @throw std::invalid_argument When the text does not start with the EXTM3U tag, so that it is not a playlist.
     */
    static HLSPlaylist parse(const std::string &text);

    /** The attributes of the attribute list that follows a tag, for example `URI="a.m3u8",BANDWIDTH=1000`.
     *
     * Quoted values are given without their quotes.
     */
    static std::map<std::string, std::string> parseAttributeList(const std::string &attribute_list);

    Type type() const { return m_type; };
    bool isMaster() const { return m_type == Type::MASTER; };

    /** The media playlists that a master playlist refers to (variant streams, renditions and I-frame streams), once each. */
    const std::vector<std::string> &mediaPlaylistUris() const { return m_mediaPlaylistUris; };
    /** The data objects of the session data tags of a master playlist (EXT-X-SESSION-DATA with a URI), once each. */
    const std::vector<std::string> &sessionDataUris() const { return m_sessionDataUris; };
    /** The media initialisation sections that a media playlist refers to (EXT-X-MAP), once each. */
    const std::vector<std::string> &initSegmentUris() const { return m_initSegmentUris; };
    /** The media segments of a media playlist in the order of the playlist. */
    const std::vector<Segment> &segments() const { return m_segments; };

    /** EXT-X-TARGETDURATION, in seconds. */
    const std::optional<double> &targetDuration() const { return m_targetDuration; };
    /** The playlist can no longer change: it has EXT-X-ENDLIST or the playlist type VOD. */
    bool ended() const { return m_ended; };

private:
    HLSPlaylist() : m_type(Type::MEDIA), m_ended(false) {};

    Type m_type;
    std::vector<std::string> m_mediaPlaylistUris;
    std::vector<std::string> m_sessionDataUris;
    std::vector<std::string> m_initSegmentUris;
    std::vector<Segment> m_segments;
    std::optional<double> m_targetDuration;
    bool m_ended;
};

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
#endif /* _MBS_TF_HLS_PLAYLIST_HH_ */
