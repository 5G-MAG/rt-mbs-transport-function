/******************************************************************************
 * 5G-MAG Reference Tools: MBS Transport Function: the JSON Patch of a status subscription, unit test
 ******************************************************************************
 * License: 5G-MAG Public License v1
 ******************************************************************************/

/* Case 36bca0a20456 (ProjectTrackers #324, PATCH of the individual subscription resource of the Nmbstf_DistSession API).
 *
 * TS 29.581 V19.3.0 clause 6.1.3.5.3.2: “It shall contain the list of changes to be made to the Status Subscription (i.e. DistSessionSubscription data type), according to the JSON PATCH format specified in IETF RFC 6902 [16].”
 *
 * TS 29.581 V19.3.0 clause 6.1.3.5.3.2: “Upon success, a response body shall be returned containing the updated Status Subscription.”
 *
 * TS 29.500 V19.7.1 clause 5.2.7.2: “A NF as HTTP Server should map status codes to the most similar 3xx/4xx/5xx HTTP status code specified in table 5.2.7.1-1.”
 *
 * TS 29.500 V19.7.1 clause 5.2.7.2: “b) otherwise, implement the modification(s) for known attribute(s) and discard those modification instruction(s) for unknown attribute(s).”
 *
 * A JSON Patch document (IETF RFC 6902) has six operations, add, remove, replace, move, copy and test, and applies as a whole: when an
 * operation fails the patch has not been applied (clause 5 of RFC 6902, and clause 2 of RFC 5789 for the PATCH method). The generated model of
 * the subscription knew add, replace and remove only, and applied the operations of a patch one by one to the subscription itself, so a
 * patch with a copy, a move or a test was answered 500 and a patch whose third operation failed left the first two applied. The MBSTF now
 * applies the patch to a copy of the subscription, with JsonPatch, and replaces the subscription by the copy when every operation applied and
 * the copy is a valid subscription. A patch that is refused is answered 400 with the cause INVALID_MSG_FORMAT (the table of the application
 * errors of the specification has none for a patch that cannot be applied, and the clause above sends a client error to 400).
 *
 * The first part is on JsonPatch itself, with the examples of Appendix A of RFC 6902; the second is on a subscription that belongs to no
 * Distribution Session, which has no timer to run.
 */

#include <chrono>
#include <cstdio>
#include <memory>
#include <optional>
#include <string>

#include "ogs-core.h"
#include "ogs-sbi.h" // include before "common.hh" to ensure correct logging domain

#include "common.hh"
#include "DistributionSessionEvents.hh"
#include "DistributionSessionSubscription.hh"
#include "JsonPatch.hh"
#include "openapi/model/CJson.hh"
#include "openapi/model/ModelException.hh"
#include "openapi/model/ProblemCause.hh"

MBSTF_NAMESPACE_USING;
using fiveg_mag_reftools::CJson;
using fiveg_mag_reftools::ModelException;
using fiveg_mag_reftools::ProblemCause;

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

/* ---- JsonPatch: the examples of Appendix A of RFC 6902 ---- */

static void patches(const std::string &name, const std::string &document, const std::string &patch, const std::string &expected)
{
    try {
        CJson result = JsonPatch::apply(CJson::parse(document), CJson::parse(patch));
        check(result == CJson::parse(expected), name + " gives the document of the RFC (got " + result.serialise() + ")");
    } catch (const ModelException &ex) {
        check(false, name + " is applied (refused with " + ex.what() + ")");
    }
}

static void refused(const std::string &name, const std::string &document, const std::string &patch)
{
    try {
        CJson result = JsonPatch::apply(CJson::parse(document), CJson::parse(patch));
        check(false, name + " is refused (it gave " + result.serialise() + ")");
    } catch (const ModelException &ex) {
        check(ex.cause && ex.cause->statusCode() == 400 && ex.cause->cause() == "INVALID_MSG_FORMAT",
              name + " is refused with 400 and the cause INVALID_MSG_FORMAT");
    }
}

static void case_36bca0a20456_JsonPatch_applies_the_operations_of_RFC_6902()
{
    patches("A.1, adding an object member", R"({"foo":"bar"})", R"([{"op":"add","path":"/baz","value":"qux"}])", R"({"baz":"qux","foo":"bar"})");
    patches("A.2, adding an array element", R"({"foo":["bar","baz"]})", R"([{"op":"add","path":"/foo/1","value":"qux"}])", R"({"foo":["bar","qux","baz"]})");
    patches("A.3, removing an object member", R"({"baz":"qux","foo":"bar"})", R"([{"op":"remove","path":"/baz"}])", R"({"foo":"bar"})");
    patches("A.4, removing an array element", R"({"foo":["bar","qux","baz"]})", R"([{"op":"remove","path":"/foo/1"}])", R"({"foo":["bar","baz"]})");
    patches("A.5, replacing a value", R"({"baz":"qux","foo":"bar"})", R"([{"op":"replace","path":"/baz","value":"boo"}])", R"({"baz":"boo","foo":"bar"})");
    patches("A.6, moving a value", R"({"foo":{"bar":"baz","waldo":"fred"},"qux":{"corge":"grault"}})",
            R"([{"op":"move","from":"/foo/waldo","path":"/qux/thud"}])", R"({"foo":{"bar":"baz"},"qux":{"corge":"grault","thud":"fred"}})");
    patches("A.7, moving an array element", R"({"foo":["all","grass","cows","eat"]})", R"([{"op":"move","from":"/foo/1","path":"/foo/3"}])",
            R"({"foo":["all","cows","eat","grass"]})");
    patches("A.8, testing a value, success", R"({"baz":"qux","foo":["a",2,"c"]})",
            R"([{"op":"test","path":"/baz","value":"qux"},{"op":"test","path":"/foo/1","value":2}])", R"({"baz":"qux","foo":["a",2,"c"]})");
    refused("A.9, testing a value, error", R"({"baz":"qux"})", R"([{"op":"test","path":"/baz","value":"bar"}])");
    patches("A.10, adding a nested member object", R"({"foo":"bar"})", R"([{"op":"add","path":"/child","value":{"grandchild":{}}}])",
            R"({"foo":"bar","child":{"grandchild":{}}})");
    patches("A.11, ignoring unrecognized elements", R"({"foo":"bar"})", R"([{"op":"add","path":"/baz","value":"qux","xyz":123}])",
            R"({"foo":"bar","baz":"qux"})");
    refused("A.12, adding to a nonexistent target", R"({"foo":"bar"})", R"([{"op":"add","path":"/baz/bat","value":"qux"}])");
    patches("A.14, the order of the ~ escapes", R"({"/":9,"~1":10})", R"([{"op":"test","path":"/~01","value":10}])", R"({"/":9,"~1":10})");
    refused("A.15, comparing strings and numbers", R"({"/":9,"~1":10})", R"([{"op":"test","path":"/~01","value":"10"}])");
    patches("A.16, adding an array value", R"({"foo":["bar"]})", R"([{"op":"add","path":"/foo/-","value":["abc","def"]}])",
            R"({"foo":["bar",["abc","def"]]})");

    patches("copying a value", R"({"foo":{"bar":"baz"}})", R"([{"op":"copy","from":"/foo/bar","path":"/copied"}])", R"({"foo":{"bar":"baz"},"copied":"baz"})");
    patches("copying an object, which is then changed apart from its source", R"({"a":{"b":1}})",
            R"([{"op":"copy","from":"/a","path":"/c"},{"op":"replace","path":"/c/b","value":2}])", R"({"a":{"b":1},"c":{"b":2}})");
    patches("an add of a member that is there replaces it", R"({"foo":"bar"})", R"([{"op":"add","path":"/foo","value":"baz"}])", R"({"foo":"baz"})");
    patches("an add of a null", R"({"foo":"bar"})", R"([{"op":"add","path":"/n","value":null}])", R"({"foo":"bar","n":null})");
    patches("a replace of the whole document", R"({"foo":"bar"})", R"([{"op":"replace","path":"","value":{"x":1}}])", R"({"x":1})");
    patches("a move of a value to the place it is at", R"({"foo":"bar"})", R"([{"op":"move","from":"/foo","path":"/foo"}])", R"({"foo":"bar"})");
    patches("a single operation that is not in an array", R"({"foo":"bar"})", R"({"op":"remove","path":"/foo"})", R"({})");
    patches("the operations in turn: each sees what the one before did", R"({"a":1})",
            R"([{"op":"add","path":"/b","value":2},{"op":"move","from":"/a","path":"/c"},{"op":"test","path":"/c","value":1},{"op":"remove","path":"/b"}])",
            R"({"c":1})");

    refused("a remove of a member that is not there", R"({"foo":"bar"})", R"([{"op":"remove","path":"/nothing"}])");
    refused("a replace of a member that is not there", R"({"foo":"bar"})", R"([{"op":"replace","path":"/nothing","value":1}])");
    refused("a move from a place that is not there", R"({"foo":"bar"})", R"([{"op":"move","from":"/nothing","path":"/x"}])");
    refused("a copy from a place that is not there", R"({"foo":"bar"})", R"([{"op":"copy","from":"/nothing","path":"/x"}])");
    refused("a move of a value into a part of itself", R"({"a":{"b":1}})", R"([{"op":"move","from":"/a","path":"/a/c"}])");
    refused("an index past the end of an array", R"({"foo":["bar"]})", R"([{"op":"add","path":"/foo/2","value":"x"}])");
    refused("an index with a leading zero", R"({"foo":["bar","baz"]})", R"([{"op":"remove","path":"/foo/01"}])");
    refused("an index that is not a number", R"({"foo":["bar"]})", R"([{"op":"remove","path":"/foo/one"}])");
    refused("a remove of the whole document", R"({"foo":"bar"})", R"([{"op":"remove","path":""}])");
    refused("a path that is not a JSON Pointer", R"({"foo":"bar"})", R"([{"op":"remove","path":"foo"}])");
    refused("a path with a ~ that is not an escape", R"({"foo":"bar"})", R"([{"op":"remove","path":"/a~2"}])");
    refused("an operation that is not one of the six", R"({"foo":"bar"})", R"([{"op":"frobnicate","path":"/foo"}])");
    refused("an operation without op", R"({"foo":"bar"})", R"([{"path":"/foo"}])");
    refused("an operation without path", R"({"foo":"bar"})", R"([{"op":"remove"}])");
    refused("an add without value", R"({"foo":"bar"})", R"([{"op":"add","path":"/x"}])");
    refused("a move without from", R"({"foo":"bar"})", R"([{"op":"move","path":"/x"}])");
    refused("an operation that is not an object", R"({"foo":"bar"})", R"(["remove"])");
    refused("a patch that is not an array or an object", R"({"foo":"bar"})", R"("remove")");

    /* the document that is patched is not changed, and a patch that fails changes nothing of it */
    CJson document = CJson::parse(R"({"a":1,"b":2})");
    try {
        JsonPatch::apply(document, CJson::parse(R"([{"op":"remove","path":"/a"},{"op":"remove","path":"/nothing"}])"));
    } catch (const ModelException &) {
    }
    check(document == CJson::parse(R"({"a":1,"b":2})"), "the document is as it was after a patch that failed at its second operation");
    JsonPatch::apply(document, CJson::parse(R"([{"op":"remove","path":"/a"}])"));
    check(document == CJson::parse(R"({"a":1,"b":2})"), "the document is as it was after a patch that was applied");
}

/* ---- the subscription ---- */

static const char *const NOTIFY_URI = "http://127.0.0.1:1/notify";
static const char *const CORRELATION_ID = "c0a8d04a-7a45-4c34-8f39-14b8f3a0a1d4";

static DistributionSessionSubscription newSubscription()
{
    CJson json = CJson::parse(std::string(R"({"eventList":["SESSION_ACTIVATED"],"notifyUri":")") + NOTIFY_URI + "\"}");
    return DistributionSessionSubscription(std::weak_ptr<DistributionSession>(), json, true);
}

/* Whether the patch is refused with 400 and INVALID_MSG_FORMAT (or with a client error when no cause is named), and the subscription is as it was. */
static void subscriptionRefuses(const std::string &name, const std::string &patch,
                                const std::optional<std::string> &cause = std::string("INVALID_MSG_FORMAT"))
{
    auto subscription = newSubscription();
    const std::string before = subscription.distSessionSubscription().toJSON(true).serialise();
    const int events_before = subscription.eventTypes();
    bool refused_with_cause = false;
    try {
        CJson json = CJson::parse(patch);
        subscription.update(json, true);
    } catch (const ModelException &ex) {
        /* without a cause named, whatever cause the model gives is a client error */
        refused_with_cause = cause ? (ex.cause && ex.cause->statusCode() == 400 && ex.cause->cause() == cause.value())
                                   : (!ex.cause || (ex.cause->statusCode() >= 400 && ex.cause->statusCode() < 500));
    }
    check(refused_with_cause, name + " is refused with 400");
    check(subscription.distSessionSubscription().toJSON(true).serialise() == before && subscription.eventTypes() == events_before,
          "the subscription is as it was after " + name);
}

/* Whether the patch given is applied to the subscription: a refusal is reported and the test goes on. */
static bool patched(DistributionSessionSubscription &subscription, const std::string &patch)
{
    try {
        CJson json = CJson::parse(patch);
        subscription.update(json, true);
        return true;
    } catch (const ModelException &ex) {
        std::printf("INFO: the patch %s was refused: %s\n", patch.c_str(), ex.what());
        return false;
    }
}

static void case_36bca0a20456_a_subscription_is_patched_with_the_six_operations()
{
    {
        auto subscription = newSubscription();
        check(patched(subscription, R"([{"op":"copy","from":"/notifyUri","path":"/notifyCorrelationId"}])"), "a copy of the notifyUri to the notifyCorrelationId is accepted");
        check(subscription.correlationId() == std::optional<std::string>(NOTIFY_URI), "a copy of the notifyUri to the notifyCorrelationId is applied");
        check(subscription.notifyUri() == NOTIFY_URI, "the notifyUri is as it was after the copy");
    }
    {
        auto subscription = newSubscription();
        check(patched(subscription, std::string(R"([{"op":"add","path":"/notifyCorrelationId","value":")") + CORRELATION_ID +
                                    R"("},{"op":"move","from":"/notifyCorrelationId","path":"/nfcInstanceId"}])"),
              "a move of the notifyCorrelationId to the nfcInstanceId is accepted");
        check(subscription.nfcInstanceId() == std::optional<std::string>(CORRELATION_ID), "a move of the notifyCorrelationId to the nfcInstanceId is applied");
        check(!subscription.correlationId(), "the notifyCorrelationId is gone after it was moved");
    }
    {
        auto subscription = newSubscription();
        check(patched(subscription, std::string(R"([{"op":"test","path":"/notifyUri","value":")") + NOTIFY_URI +
                                    R"("},{"op":"replace","path":"/notifyUri","value":"http://127.0.0.1:2/other"}])"),
              "a test that holds, and a replace after it, are accepted");
        check(subscription.notifyUri() == "http://127.0.0.1:2/other", "a test that holds lets the operations after it be applied");
    }
    {
        auto subscription = newSubscription();
        check(patched(subscription, R"([{"op":"add","path":"/eventList/-","value":"SESSION_DEACTIVATED"}])"), "an add to the end of the eventList is accepted");
        check(subscription.eventTypes() == (DistributionSessionEvents::SESSION_ACTIVATED | DistributionSessionEvents::SESSION_DEACTIVATED),
              "an add to the end of the eventList subscribes to the event");
        check(patched(subscription, R"([{"op":"remove","path":"/eventList/0"}])"), "a remove of the first item of the eventList is accepted");
        check(subscription.eventTypes() == DistributionSessionEvents::SESSION_DEACTIVATED, "a remove of the first item of the eventList ends that subscription");
        check(patched(subscription, R"([{"op":"replace","path":"/eventList/0","value":"DATA_INGEST_FAILURE"}])"), "a replace of an item of the eventList is accepted");
        check(subscription.eventTypes() == DistributionSessionEvents::DATA_INGEST_FAILURE, "a replace of an item of the eventList changes the events");
    }
    {
        auto subscription = newSubscription();
        check(!patched(subscription, R"({"op":"remove","path":"/notifyUri"})"),
              "a single operation that is not in an array is applied as one, and a remove of the mandatory notifyUri is refused");
        check(subscription.notifyUri() == NOTIFY_URI, "the notifyUri is kept when the remove of it was refused");
    }
    {
        /* the modification of an attribute that the resource does not have is discarded, and the others are implemented (the last citation of the head of this file) */
        auto subscription = newSubscription();
        const std::string before = subscription.distSessionSubscription().toJSON(true).serialise();
        check(patched(subscription, R"([{"op":"add","path":"/unknownAttribute","value":1},{"op":"add","path":"/notifyCorrelationId","value":"abc"}])"),
              "a patch with an add of an attribute that the subscription does not have is accepted");
        check(subscription.correlationId() == std::optional<std::string>("abc"), "the modification of the known attribute is implemented");
        check(subscription.distSessionSubscription().toJSON(true).serialise().find("unknownAttribute") == std::string::npos,
              "the add of the attribute that the subscription does not have is discarded (before: " + before + ")");
    }
    {
        auto subscription = newSubscription();
        check(patched(subscription, R"([{"op":"add","path":"/expiryTime","value":"2031-01-01T00:00:00Z"}])"), "an add of an expiryTime is accepted");
        check(subscription.expiryTime() && subscription.expiryTime().value() > std::chrono::system_clock::now(), "an add of an expiryTime to a subscription that has none sets it");
    }
}

static void case_36bca0a20456_a_patch_that_fails_changes_nothing()
{
    subscriptionRefuses("a patch whose test does not hold", std::string(R"([{"op":"replace","path":"/notifyUri","value":"http://127.0.0.1:2/other"},)") +
                        R"({"op":"test","path":"/notifyUri","value":"http://127.0.0.1:3/nothing"}])");
    subscriptionRefuses("a patch whose third operation fails", R"([{"op":"replace","path":"/notifyUri","value":"http://127.0.0.1:2/other"},)"
                        R"({"op":"add","path":"/expiryTime","value":"2031-01-01T00:00:00Z"},{"op":"remove","path":"/nothing"}])");
    subscriptionRefuses("a patch that takes the mandatory eventList away", R"([{"op":"add","path":"/expiryTime","value":"2031-01-01T00:00:00Z"},)"
                        R"({"op":"remove","path":"/eventList"}])", std::nullopt);
    subscriptionRefuses("a patch that gives the notifyUri a number", R"([{"op":"replace","path":"/notifyUri","value":5}])", std::nullopt);
    subscriptionRefuses("a patch with an operation that is not one of the six", R"([{"op":"replace","path":"/notifyUri","value":"http://127.0.0.1:2/other"},)"
                        R"({"op":"frobnicate","path":"/notifyUri"}])");
    subscriptionRefuses("a patch that is a string", R"("replace")", std::nullopt);
    subscriptionRefuses("a patch with an expiryTime that cannot be read", R"([{"op":"replace","path":"/notifyUri","value":"http://127.0.0.1:2/other"},)"
                        R"({"op":"add","path":"/expiryTime","value":"2031-13-01T00:00:00Z"}])", std::nullopt);
}

int main()
{
    ogs_core_initialize();
    initialise_logging();

    case_36bca0a20456_JsonPatch_applies_the_operations_of_RFC_6902();
    case_36bca0a20456_a_subscription_is_patched_with_the_six_operations();
    case_36bca0a20456_a_patch_that_fails_changes_nothing();

    std::printf("%d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}

/* vim:ts=8:sts=4:sw=4:expandtab:
 */
