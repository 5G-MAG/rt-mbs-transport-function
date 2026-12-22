#ifndef _MBS_TF_MANIFEST_REPETITION_HH_
#define _MBS_TF_MANIFEST_REPETITION_HH_
/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: how often a manifest is sent again
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/
#include <chrono>
#include <optional>

#include "common.hh"

MBSTF_NAMESPACE_START

/** The interval at which the MBSTF sends the manifest of a streaming Distribution Session again when the configuration gives none. It is the
 * interval of rt-libflute's own repeat of the FDT Instance, the table that tells a receiver that joins the session what is being sent, so a
 * client that joins is offered the manifest as soon as it is offered the description of the objects. */
inline constexpr std::chrono::milliseconds kDefaultManifestRepetitionRate{5000};

/** The interval at which the manifest of a streaming Distribution Session, with the ancillary resources that depend on it, is sent again: the
 * one that the configuration of the manifest handler gives, else the one of the streaming options, else kDefaultManifestRepetitionRate. A
 * configured interval of zero is kept: it is how an operator switches the repetition off. */
inline std::chrono::milliseconds manifestRepetitionRate(const std::optional<std::chrono::milliseconds> &handler_rate,
                                                        const std::optional<std::chrono::milliseconds> &streaming_rate)
{
    if (handler_rate) return *handler_rate;
    if (streaming_rate) return *streaming_rate;
    // With nothing configured the manifest is still repeated, or an MBS Client that joins late has none to start from.
    // Basis: 3GPP TS 26.517 V19.3.0, clause 6.2.3.5.
    return kDefaultManifestRepetitionRate;
}

MBSTF_NAMESPACE_STOP

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
#endif /* _MBS_TF_MANIFEST_REPETITION_HH_ */
