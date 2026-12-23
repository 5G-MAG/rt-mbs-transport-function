/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: a subscription that its receiver does not know is ended, unit test
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Case b0fd40ee24e8 (ProjectTrackers #451), the part of it that is clause 6.2 of TS 29.500.
 *
 * TS 29.581 V19.3.0 clause 6.1.5.1: “Notifications shall comply to clause 6.2 of 3GPP TS 29.500 [4] and clause 4.6.2.3 of 3GPP TS 29.501 [5].”
 *
 * TS 29.500 V19.7.1 clause 6.2.3: “An NF Service Producer that sends a notification request should consider that the subscription is no longer valid and terminate the subscription, if it receives any of the following response codes and application errors:”
 *
 * TS 29.500 V19.7.1 clause 6.2.3: “- "400 Bad Request" with the application error "RESOURCE_CONTEXT_NOT_FOUND"; or”
 *
 * TS 29.500 V19.7.1 clause 6.2.3: “- "404 Not Found" with the application error "SUBSCRIPTION_NOT_FOUND".”
 *
 * The MBSTF logged a 4xx answer to a notification and went on notifying the subscription at the next event. DistributionSessionSubscription::
 * answerEndsSubscription() decides from the status and the ProblemDetails of the answer whether the subscription is to be ended; the subscription
 * is then removed (terminate()) as an expired one is. The test is on the decision, which has no other input than the answer.
 *
 * With the option --old-behaviour the decision is the one before the change (an answer never ends the subscription), which the checks that expect
 * an end must refuse.
 */

#include <cstdio>
#include <string>

#include "ogs-core.h"
#include "ogs-sbi.h" // include before "common.hh" to ensure correct logging domain

#include "common.hh"
#include "DistributionSessionSubscription.hh"

MBSTF_NAMESPACE_USING;

static int g_pass = 0;
static int g_fail = 0;
static bool g_old_behaviour = false;

static void check(bool ok, const std::string &what)
{
    if (ok) {
        g_pass++;
        std::printf("INFO: %s passed.\n", what.c_str());
    } else {
        g_fail++;
        std::printf("ERROR: %s failed.\n", what.c_str());
    }
}

static bool ends(int status, const std::string &content)
{
    if (g_old_behaviour) return false;
    return DistributionSessionSubscription::answerEndsSubscription(status, content);
}

static std::string problem(int status, const std::string &cause)
{
    return std::string(R"({"title": "x", "status": )") + std::to_string(status) + R"(, "cause": ")" + cause + "\"}";
}

int main(int argc, char **argv)
{
    for (int i = 1; i < argc; i++) if (std::string(argv[i]) == "--old-behaviour") g_old_behaviour = true;

    check(ends(400, problem(400, "RESOURCE_CONTEXT_NOT_FOUND")), "400 with RESOURCE_CONTEXT_NOT_FOUND ends the subscription");
    check(ends(404, problem(404, "SUBSCRIPTION_NOT_FOUND")), "404 with SUBSCRIPTION_NOT_FOUND ends the subscription");

    check(!ends(404, ""), "404 without a body does not end it");
    check(!ends(404, problem(404, "RESOURCE_URI_STRUCTURE_NOT_FOUND")), "404 with another application error does not end it");
    check(!ends(400, problem(400, "INVALID_MSG_FORMAT")), "400 with another application error does not end it");
    check(!ends(400, problem(400, "SUBSCRIPTION_NOT_FOUND")), "400 with the application error of the 404 does not end it");
    check(!ends(404, problem(404, "RESOURCE_CONTEXT_NOT_FOUND")), "404 with the application error of the 400 does not end it");
    check(!ends(204, problem(204, "SUBSCRIPTION_NOT_FOUND")), "an answer that is a success does not end it");
    check(!ends(503, problem(503, "SUBSCRIPTION_NOT_FOUND")), "a server error does not end it");
    check(!ends(404, "not JSON"), "404 with a body that is not JSON does not end it");
    check(!ends(404, "[1, 2]"), "404 with a JSON body that is not an object does not end it");
    check(!ends(404, R"({"cause": 7})"), "404 with a cause that is not a string does not end it");

    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
