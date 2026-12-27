/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: the 3gpp-Sbi-Callback header of a status notification, unit test
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Covers the POST request with which the MBSTF notifies the status of a Distribution Session to the notification URI of a subscription
 * (DistributionSessionSubscription::newStatusNotifyRequest(), which builds every notification: the first one, the one that follows a
 * redirection and the final one of a deleted session). The same rules are on the cards of the 5G-MAG project boards as case
 * b0fd40ee24e8 (notifications, ProjectTrackers #451) and case 96c98403eb43 (the HTTP custom header fields of TS 29.500, ProjectTrackers #451).
 *
 * TS 29.500 V19.7.1 clause 5.2.3.2.1: "The 3GPP NF Services shall support the HTTP custom headers specified in Table 5.2.3.2.1-1 below."
 *
 * TS 29.500 V19.7.1 Table 5.2.3.2.1-1: "This header should also be included in the HTTP POST message of any event notification request for direct communications."
 *
 * The value of the header is the one of Annex B of TS 29.500 for a notification that its Table B-1 does not list:
 *
 * TS 29.500 V19.7.1 clause B: "For notification and callback service operations (used across PLMNs or within a PLMN) that are not part of TableB.1, the value of the header shall be constructed as follows:"
 *
 * That is the API name of the heading of the annex that holds the Nmbstf API (Nmbstf_DistSession API), an underscore, and the name of the
 * callback of its OpenAPI file (statusNotification). The notification carries no apiversion parameter: the major version of the API is 1,
 * and clause 5.2.3.2.3 of that specification asks for the parameter only above 1. What goes on the wire is the request that the Open5GS
 * client is given: this test does not send it.
 */

#include <cstdio>
#include <memory>
#include <string>

#include "ogs-core.h"
#include "ogs-sbi.h" // include before "common.hh" to ensure correct logging domain

#include "common.hh"
#include "DistributionSessionSubscription.hh"
#include "Open5GSSBIRequest.hh"

MBSTF_NAMESPACE_USING;

static int g_pass = 0;
static int g_fail = 0;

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

static void case_b0fd40ee24e8_96c98403eb43_a_status_notification_carries_the_3gpp_Sbi_Callback_header()
{
    const std::string body = R"({"reportList": []})";
    const std::string uri = "http://127.0.0.1:7777/notify";
    const auto request = DistributionSessionSubscription::newStatusNotifyRequest(uri, body);
    check(!!request && !!*request, "the notification request is built");
    if (!request || !*request) return;

    const std::string callback = request->headerValue("3gpp-Sbi-Callback", "(none)");
    check(callback == "Nmbstf_DistSession_statusNotification",
          "the 3gpp-Sbi-Callback header names the API and the callback operation of the Nmbstf API (got " + callback + ")");
    const bool present = callback != "(none)";
    check(present && request->headerValue("3GPP-SBI-CALLBACK", "(none)") == callback, "the header is found whatever the case of its name");
    check(present && callback.find("apiversion") == std::string::npos, "the header has no apiversion parameter, the major version of the API being 1");
    check(present && callback.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_") == std::string::npos,
          "the value has only the characters of cbtype (letters, digits, hyphen and underscore)");

    /* what the notification was before the header: the same request, whose other parts must not change */
    check(std::string(request->ogsSBIRequest()->h.method) == "POST", "the notification is a POST");
    check(std::string(request->uri()) == uri, "the notification goes to the URI it was given");
    check(request->contentLength() == body.size() && std::string(request->content()) == body, "the body is the one it was given");
    check(request->headerValue("Content-Type", "(none)") == "application/json", "the content type is JSON");
}

int main()
{
    ogs_core_initialize();
    initialise_logging();
    /* what ogs_sbi_request_new() needs of the library: the log domain of its errors and the pool of the requests */
    ogs_log_install_domain(&__ogs_sbi_domain, "sbi", ogs_core()->log.level);
    ogs_sbi_message_init(8, 8);

    case_b0fd40ee24e8_96c98403eb43_a_status_notification_carries_the_3gpp_Sbi_Callback_header();

    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
