#ifndef _MBS_TF_MBS_AS_CONFIG_HH_
#define _MBS_TF_MBS_AS_CONFIG_HH_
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

#include <string>

#include "common.hh"
#include "MbsAsIngest.hh"
#include "MbsAsPull.hh"
#include "Open5GSYamlIter.hh"

MBSTF_NAMESPACE_START

/** The settings of the push-based ingest of the MBS AS server (see MbsAsIngest.hh) from the mapping at the iterator. \p where names the mapping, as the
 *  configuration file has it (mbstf.mbsAsIngest, or mbsasd.ingest), for the messages. Throws std::out_of_range for a mapping that cannot be used. */
MbsAsIngest::Settings parseMbsAsIngest(Open5GSYamlIter &iter, const std::string &where);

/** The settings of the pull-based ingest of the MBS AS server (see MbsAsPull.hh), in the same way. */
MbsAsPull::Settings parseMbsAsPull(Open5GSYamlIter &iter, const std::string &where);

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
#endif /* _MBS_TF_MBS_AS_CONFIG_HH_ */
