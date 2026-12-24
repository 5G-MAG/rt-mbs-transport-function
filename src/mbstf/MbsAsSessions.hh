#ifndef _MBS_TF_MBS_AS_SESSIONS_HH_
#define _MBS_TF_MBS_AS_SESSIONS_HH_
/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: the Distribution Sessions that an MBS AS serves
 ******************************************************************************
 * Copyright: (C)2026 British Broadcasting Corporation
 * License: 5G-MAG Public License v1
 *
 * For full license terms please see the LICENSE file distributed with this
 * program. If this file is missing then the license can be retrieved from
 * https://drive.google.com/file/d/1cinCiA778IErENZ3JN52VFW-1ffHpx7Z/view
 */

#include <set>
#include <string>

#include "common.hh"

MBSTF_NAMESPACE_START

/** Which Distribution Sessions an MBS AS server takes publications for and fetches objects for (pull-based ingest). The MBS AS that is co-located with the
 *  MBSTF serves every session, since the MBSTF is the one that makes them; an MBS AS that is a standalone entity serves the sessions that it is told of
 *  (which the MBS AS is configured for one session at a time, TS 26.502 V19.6.0 clause 4.3.4), and, when createOnPush is set, also a session that a client
 *  that may publish names in a publication.
 *  What an MBS AS already holds is served whatever this says: it was put there by a publication or a fetch that this allowed. */
struct MbsAsSessions {
    bool restricted = false;     //!< only the listed sessions (and the pushed ones when createOnPush is set)
    std::set<std::string> listed;
    bool createOnPush = false;

    bool takesPublicationFor(const std::string &session_id) const { return !restricted || createOnPush || listed.count(session_id) != 0; }
    bool fetchesFor(const std::string &session_id) const { return !restricted || listed.count(session_id) != 0; }
};

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
#endif /* _MBS_TF_MBS_AS_SESSIONS_HH_ */
