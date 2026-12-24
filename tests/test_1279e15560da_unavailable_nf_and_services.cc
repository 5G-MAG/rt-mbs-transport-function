/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: the NF and the NF service that are not available
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Case 1279e15560da (Distribution Session control in the MBSTF, the errors of TS 29.500 table 5.2.7.2-1 that a producer shall be able to generate), the two causes that tell a
 * consumer that the NF or its service is not available. The rules are those of AvailabilityRules.hh.
 *
 * TS 29.500 V19.7.1 clause 5.2.7.2: “A NF acting as an HTTP server shall be able to generate HTTP status codes specified in clause 5.2.7.1 per indicated HTTP method.”
 *
 * TS 29.500 V19.7.1 Table 5.2.7.2-1: “The request is rejected due to the unavailability of the NF, and the requester may trigger an immediate re-selection of an alternative NF based on this information.”
 *
 * TS 29.500 V19.7.1 Table 5.2.7.2-1: “The request is rejected due to the unavailability of the NF service, and the requester may trigger an immediate re-selection of an alternative NF service based on this information.”
 *
 * The specification does not say when an NF that still answers is not available. The MBSTF takes it from the operator (mbstf.unavailable), and answers as the table says when the
 * operator has named the NF or the service of the request, and not otherwise, so that an MBSTF without the setting answers as before. */

#include <cstdio>
#include <string>

#include "AvailabilityRules.hh"

namespace mbstf = com::fiveg_mag::ref_tools::mbstf;
namespace av = mbstf::availability;

static int g_pass = 0;
static int g_fail = 0;

static void check(bool ok, const std::string &what)
{
    if (ok) { g_pass++; std::printf("INFO: %s passed.\n", what.c_str()); }
    else    { g_fail++; std::printf("ERROR: %s failed.\n", what.c_str()); }
}

static std::string causeOf(const av::Settings &s, const std::string &service)
{
    const char *cause = av::causeFor(s, service);
    return cause ? cause : "none";
}

int main()
{
    std::string problem;

    const av::Settings none;
    check(causeOf(none, "nmbstf-distsession") == "none" && causeOf(none, "notify") == "none", "without a setting no request is answered as to an unavailable NF or service");

    const auto nf = av::parse("nf", problem);
    check(nf && nf->nfUnavailable && nf->unavailableServices.empty(), "the value nf names the whole NF");
    check(nf && causeOf(*nf, "nmbstf-distsession") == "NF_FAILOVER" && causeOf(*nf, "notify") == "NF_FAILOVER", "an NF that is not available answers every request with the cause NF_FAILOVER");

    const auto one = av::parse("nmbstf-distsession", problem);
    check(one && !one->nfUnavailable && causeOf(*one, "nmbstf-distsession") == "NF_SERVICE_FAILOVER", "a service that is not available answers its requests with the cause NF_SERVICE_FAILOVER");
    check(one && causeOf(*one, "notify") == "none", "the notifications are answered as before");

    const auto mixed = av::parse("nmbstf-distsession,nf", problem);
    check(mixed && causeOf(*mixed, "nmbstf-distsession") == "NF_FAILOVER", "the NF that is not available comes before its service");

    const auto blank = av::parse("nf nmbstf-distsession", problem);
    check(blank && blank->nfUnavailable && blank->unavailableServices.count("nmbstf-distsession") == 1, "names can be separated by a blank");

    const auto empty = av::parse("", problem);
    check(empty && !empty->nfUnavailable && empty->unavailableServices.empty(), "an empty value names nothing");

    problem.clear();
    check(!av::parse("nmbstf-distsession,nmbstf-nothing", problem) && problem.find("nmbstf-nothing") != std::string::npos, "a name that is not a service of the MBSTF is refused, and named");

    check(av::serviceOf("/nmbstf-distsession/v1/dist-sessions/x") == "nmbstf-distsession", "the service is the first segment of the path");
    check(av::serviceOf("http://127.0.0.1:7777/nmbstf-distsession/v1/dist-sessions?a=b") == "nmbstf-distsession", "the service of a full URI is the first segment of its path");
    check(av::serviceOf("/notify/v1/a/b") == "notify" && av::serviceOf("/") == "" && av::serviceOf("") == "", "a notification path names no service, and an empty path none");

    check(std::string(av::CAUSE_NF_FAILOVER) == "NF_FAILOVER" && std::string(av::CAUSE_NF_SERVICE_FAILOVER) == "NF_SERVICE_FAILOVER", "the causes are those of the table");

    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail ? 1 : 0;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
