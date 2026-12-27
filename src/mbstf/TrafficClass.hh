#ifndef _MBS_TF_TRAFFIC_CLASS_HH_
#define _MBS_TF_TRAFFIC_CLASS_HH_
/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: the traffic marking of a Distribution Session
 ******************************************************************************
 * Copyright: (C)2026 British Broadcasting Corporation
 * License: 5G-MAG Public License v1
 ******************************************************************************/
#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>

#include "common.hh"

MBSTF_NAMESPACE_START

/** The IPv4 Type-of-Service / IPv6 Traffic Class octet that a dscpMarking of a Distribution Session asks the MBSTF to put on its outgoing
 * traffic: the value octet, of which only the bits that the mask octet covers are kept.
 *
 * The mask octet is 0xFC, so the two Explicit Congestion Notification bits are left alone, which is zero on traffic that the MBSTF
 * originates. A value that is not two octets of hexadecimal digits gives no marking: DistributionSession refuses it when the session is
 * created or updated, so none reaches here.
 * Basis: 3GPP TS 29.581 V19.3.0, clause 6.1.6.2.4.
 */
inline std::optional<uint8_t> traffic_class_of_dscp_marking(const std::optional<std::string> &dscp_marking)
{
    if (!dscp_marking || dscp_marking->size() != 4) return std::nullopt;
    unsigned int octets[2];
    for (size_t i = 0; i < 2; i++) {
        const std::string octet(dscp_marking->substr(i * 2, 2));
        size_t used = 0;
        try {
            octets[i] = static_cast<unsigned int>(std::stoul(octet, &used, 16));
        } catch (const std::exception &) {
            return std::nullopt;
        }
        if (used != 2) return std::nullopt;
    }
    return static_cast<uint8_t>(octets[0] & octets[1]);
}

MBSTF_NAMESPACE_STOP

#endif /* _MBS_TF_TRAFFIC_CLASS_HH_ */
