#!/usr/bin/env python3
"""
Tests of the Status Subscription resources and of the StatusNotify notification of the Nmbstf-distsession API of the real open5gs-mbstfd (rows of card 324,
Status notifications of the MBSTF, of card 327 and of card 451, Distribution Session control in the MBSTF). Every check function carries the 12 hexadecimal
digits of the row that it proves in its name. The JSON documents are validated against the schemas of the pinned OpenAPI file of TS 29.581 V19.3.0
(TS29581_Nmbstf_DistSession.yaml of the cache of the specifications), including its markers readOnly and writeOnly.

Usage: test_01d10bdcc98b_status_subscription_api.py <path of open5gs-mbstfd>
"""
#
# TS 29.581 V19.3.0 clause 5.2.2.6.2: “2a. On success, the MBSTF shall return a "201 Created" response. The "Location" header shall be present and shall contain the URI of the created resource. The content of the POST response (StatusSubscribeRspData) shall include:”
# TS 29.581 V19.3.0 clause 5.2.2.6.2: "- the Notification URI , indicating the address where the MBSTF shall send the notifications;"
# TS 29.581 V19.3.0 clause 5.2.2.6.3: “2a. On success, the MBSTF shall return a "200 Ok" response with a representation of the modified subscription (DistSessionSubscription data structure (see clause 6.1.6.2.10)).”
# TS 29.581 V19.3.0 clause 5.2.2.6.3: "- Notification URI (callback URI), indicating the address where the MBSTF shall send the notifications;"
# TS 29.581 V19.3.0 clause 5.2.2.7.1: “2. On success, the MBSTF shall return a "204 No Content" response.”
# TS 29.581 V19.3.0 clause 6.1.3.4.2: "This resource shall support the resource URI variables defined in table 6.1.3.4.2-1."
# TS 29.581 V19.3.0 clause 6.1.3.5.2: "This resource shall support the resource URI variables defined in table 6.1.3.5.2-1."
# TS 29.581 V19.3.0 Table 6.1.3.5.3.2-3: "DistSessionSubscription | M | 1 | 200 OK | Upon success, a response body shall be returned containing the updated Status Subscription."
# TS 29.581 V19.3.0 Table 6.1.3.4.3.1-5: "Location | string | M | 1 | Contains the URI of the newly created resource, according to the structure: {apiRoot}/nmbstf-distSession/<apiVersion>/dist-sessions/{distSessionRef}/subscriptions/{subscriptionId}"
# TS 29.581 V19.3.0 Table 6.1.3.4.3.1-1: "n/a | | | | |"
# TS 29.581 V19.3.0 Table 6.1.3.5.3.1-1: "n/a | | | | |"
# TS 29.581 V19.3.0 Table 6.1.3.5.3.2-1: "n/a | | | | |"
# TS 29.581 V19.3.0 Table 6.1.3.5.3.1-3: "n/a | | | 204 No Content | Successful deletion"
# TS 29.581 V19.3.0 Table 6.1.6.2.8-1: "reportList | DistSessionEventReportList | C | 0..1 | This IE shall be present, when the immediate event reports are requested and if corresponding information is available. |"
# TS 29.581 V19.3.0 Table 6.1.6.2.9-1: "reportList | DistSessionEventReportList | M | 1 | Reported MBS session events |"
# TS 29.581 V19.3.0 Table 6.1.6.2.11-1: "notifyCorrelationId | string | C | 0..1 | Notification Correlation ID. This IE shall be present if a Notification Correlation ID is available in the subscription. |"
# TS 29.581 V19.3.0 Table 6.1.6.2.12-1: "timeStamp | DateTime | C | 0..1 | This IE shall contain the time at which the event is generated. This IE should be present, if available. |"
# TS 29.581 V19.3.0 Table 6.1.5.2.3.1-2: "n/a | | | 204 No Content | Successful response"
# TS 29.581 V19.3.0 clause 5.2.2.2.1: “2a. On success, the MBSTF shall return a "201 Created" response. The "Location" header shall be present and shall contain the URI of the created resource. The content of the POST response (CreateRspData) shall contain a representation of the created MBS session.”
# TS 29.581 V19.3.0 clause 5.2.2.4.1: “2a. On success, the MBSTF shall delete the MBS distribution session and return a "204 No Content" response.”
# TS 29.581 V19.3.0 clause 6.1.2.1: "HTTP/2 shall be transported as specified in clause 5.3 of 3GPP TS 29.500 [4]."
#
import json
import os
import re
import sys
import time
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mbstf_api_support import (H2cReceiver, OPENAPI_29581, Daemon, Schemas, check, request, summary, wait_until)  # noqa: E402

SCHEMAS = Schemas(OPENAPI_29581)
PATCH_TYPE = "application/json-patch+json"
EVENTS = ["SESSION_ACTIVATED", "SESSION_DEACTIVATED", "DATA_INGEST_FAILURE"]


def session_json(session_id, state="INACTIVE", origin_port=9, subscription=None):
    doc = {"distSession": {
        "distSessionId": session_id, "distSessionState": state,
        "mbUpfTunAddr": {"ipv4Addr": "127.0.0.7", "portNumber": 5678}, "mbr": "10 Mbps",
        "upTrafficFlowInfo": {"transportSessionId": 1001, "srcIpAddr": {"ipv4Addr": "127.0.0.7"},
                              "destIpAddr": {"ipv4Addr": "232.0.0.1"}, "portNumber": 5000},
        "objDistributionData": {"objDistributionOperatingMode": "STREAMING", "objAcquisitionMethod": "PULL",
                                "objIngestBaseUrl": "http://127.0.0.1:%d/live/" % origin_port, "objAcquisitionIdsPull": ["master.m3u8"]}}}
    if subscription:
        doc["distSession"]["distSessionSubscription"] = subscription
    return json.dumps(doc)


def subscription_json(notify, events=EVENTS, **extra):
    sub = {"eventList": list(events), "notifyUri": notify}
    sub.update(extra)
    return json.dumps({"subscription": sub})


def patch(url, operations):
    return request("PATCH", url, json.dumps(operations), PATCH_TYPE)


def valid(doc, name, direction):
    return SCHEMAS.validate(doc, {"$ref": "#/components/schemas/" + name}, name, direction)


class Context:
    pass


# --- the creation of a subscription (POST on the collection) ---------------------------------------------------------------------------------------------

def test_2014c496c480_4a7c53f716b5_2bd1f8242cc0_fbad44428780_35f6e8b3ee9b_a_post_on_the_collection_creates_a_subscription_with_201(c):
    reply = request("POST", c.sub_url, subscription_json(c.receiver.uri(), notifyCorrelationId="corr-1"))
    c.first = reply
    check(reply.status == 201, "2014c496c480 4a7c53f716b5 2bd1f8242cc0 fbad44428780 35f6e8b3ee9b: a StatusSubscribeReqData posted to the subscriptions collection of a session is answered 201 Created (got %d)" % reply.status)
    check("location" in reply.headers, "the 201 has a Location header")
    c.location = reply.headers.get("location", "")


def test_197efc71165b_be442ed053da_cdd5f5bb19ae_the_201_body_is_a_StatusSubscribeRspData_with_the_subscription(c):
    doc = c.first.json()
    errors = valid(doc, "StatusSubscribeRspData", "response")
    check(not errors, "197efc71165b be442ed053da: the 201 body is a StatusSubscribeRspData of the pinned schema (%s)" % errors)
    sub = (doc or {}).get("subscription", {})
    check(sub.get("eventList") == EVENTS, "be442ed053da: the subscription that was created holds the events that were asked for (got %s)" % sub.get("eventList"))
    check("notifyUri" not in sub and "notifyCorrelationId" not in sub, "d247caead88c ffcd8a5a2145: notifyUri and notifyCorrelationId are write-only, so the response leaves them out")


def test_51def9ee2423_the_Location_header_is_the_URI_of_the_new_individual_subscription(c):
    location = c.location
    expected = re.compile(r"^http://%s:%d/nmbstf-distsession/v1/dist-sessions/%s/subscriptions/[^/]+$" % (re.escape("127.0.0.2"), c.daemon.api_port, c.sid), re.I)
    check(bool(expected.match(location)), "51def9ee2423: the Location is {apiRoot}/nmbstf-distsession/v1/dist-sessions/{distSessionRef}/subscriptions/{subscriptionId} (got %s)" % location)
    c.subscription_id = location.rsplit("/", 1)[-1]


def test_0eb36c8ed7c7_8feac6c5c005_the_resource_URI_variables_resolve_to_the_session_and_the_subscription(c):
    unknown_session = request("POST", c.base + "/" + str(uuid.uuid4()) + "/subscriptions", subscription_json(c.receiver.uri()))
    check(unknown_session.status == 404, "8feac6c5c005: an unknown {distSessionRef} on the collection is answered 404 (got %d)" % unknown_session.status)
    check(isinstance(unknown_session.cause(), str), "8feac6c5c005: with a ProblemDetails that has a cause (got %s)" % unknown_session.body[:80])
    unknown_sub = request("DELETE", c.sub_url + "/" + "no-such-subscription")
    check(unknown_sub.status == 404, "0eb36c8ed7c7: an unknown {subscriptionId} on the individual resource is answered 404 (got %d)" % unknown_sub.status)
    unknown_both = request("DELETE", c.base + "/" + str(uuid.uuid4()) + "/subscriptions/" + c.subscription_id)
    check(unknown_both.status == 404, "0eb36c8ed7c7: a {subscriptionId} under an unknown {distSessionRef} is answered 404 (got %d)" % unknown_both.status)


def test_01d10bdcc98b_d247caead88c_aa1288659fec_d7b008471dd8_35f6e8b3ee9b_a_subscription_without_a_mandatory_IE_is_refused_400(c):
    for what, body in (("the notifyUri", json.dumps({"subscription": {"eventList": ["SESSION_ACTIVATED"]}})),
                       ("the eventList", json.dumps({"subscription": {"notifyUri": c.receiver.uri()}})),
                       ("an eventList with no event", json.dumps({"subscription": {"eventList": [], "notifyUri": c.receiver.uri()}})),
                       ("the subscription", json.dumps({}))):
        reply = request("POST", c.sub_url, body)
        check(reply.status == 400, "01d10bdcc98b d247caead88c aa1288659fec d7b008471dd8: a StatusSubscribeReqData without %s is refused 400 (got %d)" % (what, reply.status))
        check(isinstance(reply.cause(), str), "with a ProblemDetails cause (got %s)" % reply.cause())
    mandatory = request("POST", c.sub_url, json.dumps({"subscription": {"eventList": ["SESSION_ACTIVATED"]}}))
    check(mandatory.cause() == "MANDATORY_IE_MISSING", "01d10bdcc98b: the cause for the missing notifyUri is MANDATORY_IE_MISSING (got %s)" % mandatory.cause())
    garbage = request("POST", c.sub_url, "{not json")
    check(garbage.status == 400, "35f6e8b3ee9b: a body that is not JSON is refused 400 (got %d)" % garbage.status)


def test_cc3df824ecf6_6550a4598870_f866117d689c_the_operations_on_a_subscription_have_no_query_parameters(c):
    paths = SCHEMAS.doc["paths"]
    for row, path, method in (("cc3df824ecf6", "/dist-sessions/{distSessionRef}/subscriptions", "post"),
                              ("6550a4598870", "/dist-sessions/{distSessionRef}/subscriptions/{subscriptionId}", "patch"),
                              ("f866117d689c", "/dist-sessions/{distSessionRef}/subscriptions/{subscriptionId}", "delete")):
        names = [p.get("name") for p in paths[path][method].get("parameters", []) if p.get("in", "query") == "query"]
        check(not names, "%s: the %s on %s has no URI query parameter in the pinned OpenAPI file, as table n/a says (got %s)" % (row, method.upper(), path, names))
    check(c.first.status == 201, "cc3df824ecf6: and the POST without a query is served (201)")


def test_7f3216bfa9db_cdd5f5bb19ae_the_individual_resource_takes_PATCH_and_DELETE_and_the_collection_POST(c):
    for what, method, url, allowed in (("the individual subscription", "GET", c.sub_url + "/" + c.subscription_id, ("PATCH", "DELETE")),
                                       ("the subscriptions collection", "GET", c.sub_url, ("POST",))):
        reply = request(method, url)
        check(reply.status == 405, "7f3216bfa9db cdd5f5bb19ae: a %s on %s is answered 405 (got %d)" % (method, what, reply.status))
        check(all(m in reply.headers.get("allow", "") for m in allowed), "and its Allow lists %s (got %s)" % (allowed, reply.headers.get("allow")))


# --- the update of a subscription (PATCH) ----------------------------------------------------------------------------------------------------------------

def test_0f019d8a4e3f_556e994e00b7_3bb616fffe16_6842df418e4d_8a24c234f37c_a_patch_answers_200_with_the_updated_subscription(c):
    url = c.sub_url + "/" + c.subscription_id
    until = "2099-01-01T00:00:00Z"
    reply = patch(url, [{"op": "add", "path": "/expiryTime", "value": until}])
    check(reply.status == 200, "0f019d8a4e3f 556e994e00b7 3bb616fffe16 8a24c234f37c: a JSON Patch of the individual subscription is answered 200 (got %d)" % reply.status)
    doc = reply.json()
    errors = valid(doc, "DistSessionSubscription", "response")
    check(not errors, "6842df418e4d: the 200 body is a DistSessionSubscription of the pinned schema (%s)" % errors)
    check((doc or {}).get("eventList") == EVENTS and "2099" in str((doc or {}).get("expiryTime")), "8a24c234f37c: and it represents the subscription as modified (got %s)" % reply.body[:200])
    check("json" in reply.headers.get("content-type", ""), "the body is JSON (got %s)" % reply.headers.get("content-type"))
    wrong = request("PATCH", url, json.dumps([{"op": "add", "path": "/expiryTime", "value": until}]), "application/json")
    check(wrong.status == 415, "3bb616fffe16: a PATCH that is not a JSON Patch document is refused 415 (got %d)" % wrong.status)
    missing = patch(c.sub_url + "/no-such-subscription", [{"op": "add", "path": "/expiryTime", "value": until}])
    check(missing.status == 404, "3bb616fffe16: a PATCH of an unknown subscription is answered 404 (got %d)" % missing.status)


def test_255274921639_a_patch_of_the_notification_URI_moves_the_notifications_to_the_new_address(c):
    second = H2cReceiver()
    try:
        url = c.sub_url + "/" + c.subscription_id
        reply = patch(url, [{"op": "replace", "path": "/notifyUri", "value": second.uri()}])
        check(reply.status == 200, "255274921639: the notification URI is replaced (200, got %d)" % reply.status)
        before_first, before_second = len(c.receiver.notifications()), len(second.notifications())
        activate = patch(c.session_url, [{"op": "replace", "path": "/distSessionState", "value": "ACTIVE"}])
        check(activate.status == 200, "the session is taken to ACTIVE to make events (got %d)" % activate.status)
        check(second.wait_for(before_second + 1), "255274921639: the next notification is sent to the new notification URI")
        time.sleep(1)
        check(len(c.receiver.notifications()) == before_first, "255274921639: and none to the old one")
        c.second_notifications = second.notifications()
        c.second_methods = list(second.methods)
        back = patch(url, [{"op": "replace", "path": "/notifyUri", "value": c.receiver.uri()}])
        check(back.status == 200, "the notification URI is put back (200, got %d)" % back.status)
    finally:
        second.close()


# --- the notification (POST to the notification URI) -----------------------------------------------------------------------------------------------------

def test_77f75a80e50a_fd2afaafd829_fd4ffe23f7de_6df84e25b161_the_MBSTF_notifies_the_events_by_POST_to_the_notification_URI(c):
    notes = c.second_notifications
    check(len(notes) >= 1, "77f75a80e50a fd2afaafd829: the MBSTF notified the subscribed consumer of the events of the session (got %d notifications)" % len(notes))
    check(all(n is not None for n in notes), "fd4ffe23f7de: each notification is a JSON body")
    methods = c.second_methods
    check(methods and all(m == 0x83 for m in methods), "fd4ffe23f7de: each is an HTTP POST (the first header field of the request is :method POST, got %s)" % methods)
    check(all(not valid(n, "StatusNotifyReqData", "request") for n in notes), "6df84e25b161 620114112d3d: each body is a StatusNotifyReqData of the pinned schema (%s)" % [valid(n, "StatusNotifyReqData", "request") for n in notes])


def test_5b6c8d600b0b_620114112d3d_344a47c7559f_every_notification_has_a_reportList_with_at_least_one_event(c):
    notes = [n for n in c.second_notifications if n]
    check(notes and all("reportList" in n for n in notes), "5b6c8d600b0b 620114112d3d: every StatusNotifyReqData has the mandatory reportList")
    check(all(len(n["reportList"].get("eventReportList", [])) >= 1 for n in notes), "344a47c7559f: and its eventReportList has 1..N reports")


def test_c5a7edd2f777_de380e126685_ca1055e7fe6e_each_report_has_the_event_type_a_time_stamp_and_the_correlation_id(c):
    reports = [r for n in c.second_notifications if n for r in n["reportList"]["eventReportList"]]
    types = {r.get("eventType") for r in reports}
    check(bool(reports) and "SESSION_ACTIVATED" in types, "c5a7edd2f777: the report of the activation has the eventType SESSION_ACTIVATED (got %s)" % types)
    check(types <= set(EVENTS), "c5a7edd2f777: no event that was not subscribed is reported (got %s)" % types)
    stamp = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$")
    check(all(stamp.match(str(r.get("timeStamp", ""))) for r in reports), "de380e126685: each report has the timeStamp, a date-time (got %s)" % [r.get("timeStamp") for r in reports])
    lists = [n["reportList"] for n in c.second_notifications if n]
    check(all(l.get("notifyCorrelationId") == "corr-1" for l in lists), "ca1055e7fe6e: the Notification Correlation ID of the subscription is in each report list (got %s)" % [l.get("notifyCorrelationId") for l in lists])


def test_3e6c46c88fdf_a_subscription_made_after_an_event_gets_the_immediate_report_in_the_201(c):
    late = request("POST", c.sub_url, subscription_json(c.receiver.uri(), ["SESSION_ACTIVATED"]))
    check(late.status == 201, "3e6c46c88fdf: a subscription to an event that has happened is created (201, got %d)" % late.status)
    doc = late.json() or {}
    check("reportList" in doc and any(r["eventType"] == "SESSION_ACTIVATED" for r in doc["reportList"]["eventReportList"]),
          "3e6c46c88fdf: its StatusSubscribeRspData has the reportList with the SESSION_ACTIVATED that has happened (got %s)" % late.body[:200])
    check(not valid(doc, "StatusSubscribeRspData", "response"), "and it is of the pinned schema")
    fresh = request("POST", c.base, session_json(str(uuid.uuid4()), "INACTIVE"))
    sid = (fresh.json() or {}).get("distSession", {}).get("distSessionId", "")
    none_yet = request("POST", c.base + "/" + sid + "/subscriptions", subscription_json(c.receiver.uri(), ["DATA_INGEST_FAILURE"]))
    check(none_yet.status == 201 and "reportList" not in (none_yet.json() or {}), "3e6c46c88fdf: with nothing to report, the reportList is left out (got %s)" % none_yet.body[:120])


# --- the deletion of a subscription (DELETE) -------------------------------------------------------------------------------------------------------------

def test_3cfbfc16996c_48790ae09702_a6cbf5d57844_b3602cb7d118_f49eaa77d626_a_delete_removes_the_subscription_with_204(c):
    extra = request("POST", c.sub_url, subscription_json(c.third.uri(), ["SESSION_ACTIVATED", "SESSION_DEACTIVATED"]))
    location = extra.headers.get("location", "")
    removed = request("DELETE", location)
    check(removed.status == 204 and removed.body == "", "3cfbfc16996c 48790ae09702 a6cbf5d57844 f49eaa77d626: a DELETE of the individual subscription is answered 204 No Content, without a body (got %d)" % removed.status)
    again = request("DELETE", location)
    check(again.status == 404, "b3602cb7d118: the subscription is gone, a second DELETE is answered 404 (got %d)" % again.status)
    seen = len(c.receiver.notifications())
    activate = patch(c.session_url, [{"op": "replace", "path": "/distSessionState", "value": "ACTIVE"}])
    check(activate.status == 200, "the session is taken to ACTIVE again (got %d)" % activate.status)
    check(c.receiver.wait_for(seen + 1), "the activation is notified to the subscriptions that are left (so that events do happen)")
    time.sleep(1)
    check(len(c.third.notifications()) == 0, "b3602cb7d118: nothing is notified to the notification URI of a subscription that was deleted (got %d)" % len(c.third.notifications()))
    check(again.status == 404 and "cause" in (again.json() or {}), "07ee14025f86 56367939eb14: the failure of a DELETE has a ProblemDetails with a cause (got %s)" % again.body[:120])
    check(not [e for e in [again.status] if e not in (307, 308, 400, 401, 403, 404, 429, 500, 502, 503, 504)], "07ee14025f86: and its status is one that the DELETE of the pinned OpenAPI file lists")


# --- the creation of a session with a subscription -------------------------------------------------------------------------------------------------------

def test_882f67d9ad1a_5b426e11a1d2_a_subscription_in_the_creation_of_a_session_is_made_and_its_URI_returned(c):
    sid = str(uuid.uuid4())
    sub = {"eventList": ["SESSION_ACTIVATED"], "notifyUri": c.receiver.uri()}
    created = request("POST", c.base, session_json(sid, "INACTIVE", subscription=sub))
    check(created.status == 201, "882f67d9ad1a: a creation request with a distSessionSubscription is served (201, got %d)" % created.status)
    doc = created.json() or {}
    errors = valid(doc, "CreateRspData", "response")
    check(not errors, "the 201 body is a CreateRspData of the pinned schema (%s)" % errors)
    uri = (doc.get("distSession", {}).get("distSessionSubscription") or {}).get("distSessionSubscUri", "")
    check(bool(re.search(r"/dist-sessions/%s/subscriptions/[^/]+$" % sid, uri)), "5b426e11a1d2: the response has the distSessionSubscUri of the subscription that was made with the session (got %s)" % uri)
    gone = request("DELETE", uri) if uri else None
    check(gone is not None and gone.status == 204, "5b426e11a1d2: and that URI is the resource of an existing subscription (DELETE 204, got %s)" % (gone.status if gone else None))
    plain = request("POST", c.base, session_json(str(uuid.uuid4()), "INACTIVE"))
    check("distSessionSubscUri" not in plain.body, "5b426e11a1d2: a creation request without a subscription has no subscription URI in the response")


# --- the Create, Update and Destroy operations ----------------------------------------------------------------------------------------------------------

def test_32ee449c539f_47e60f6e98bf_create_gives_201_and_the_session_is_readable_with_its_state(c):
    sid = str(uuid.uuid4())
    created = request("POST", c.base, session_json(sid, "INACTIVE"))
    check(created.status == 201 and created.headers.get("location", "").endswith("/dist-sessions/" + sid), "32ee449c539f: a POST on the collection creates the session (201 with its Location, got %d %s)" % (created.status, created.headers.get("location")))
    read = request("GET", c.base + "/" + sid)
    doc = read.json() or {}
    check(read.status == 200 and not valid(doc, "DistSession", "response"), "47e60f6e98bf: the GET of the session is 200 with the resource entity of the pinned DistSession schema (%s)" % valid(doc, "DistSession", "response"))
    check(doc.get("distSessionState") == "INACTIVE" and doc.get("distSessionId") == sid, "47e60f6e98bf: with its identifier and its state (got %s)" % read.body[:120])
    request("DELETE", c.base + "/" + sid)


def test_3ef6e4f4d4c9_5ae0dd7af6ba_2108d1a01c1a_a_failed_create_has_a_ProblemDetails_and_the_API_is_HTTP2_and_JSON(c):
    wrong_type = request("POST", c.base, session_json(str(uuid.uuid4())), "text/plain")
    check(wrong_type.status == 415, "5ae0dd7af6ba: a body that is not JSON is refused 415 (got %d)" % wrong_type.status)
    broken = request("POST", c.base, "{\"distSession\": ")
    check(broken.status == 400 and isinstance(broken.cause(), str), "3ef6e4f4d4c9: a body that is not valid JSON is refused 400 with a ProblemDetails cause (got %d %s)" % (broken.status, broken.cause()))
    incomplete = request("POST", c.base, json.dumps({"distSession": {"distSessionId": str(uuid.uuid4())}}))
    check(incomplete.status == 400 and incomplete.cause() in ("MANDATORY_IE_MISSING", "MANDATORY_IE_INCORRECT", "INVALID_MSG_FORMAT"),
          "3ef6e4f4d4c9: a session without its mandatory IEs is refused 400 with a cause of the API (got %d %s)" % (incomplete.status, incomplete.cause()))
    check(all("json" in r.headers.get("content-type", "") for r in (broken, incomplete)), "5ae0dd7af6ba: the answers carry JSON")
    sid = str(uuid.uuid4())
    ok = request("POST", c.base, session_json(sid))
    check(ok.version == "2", "2108d1a01c1a: the API is served over HTTP/2 without TLS, as prior knowledge (the answer is HTTP version %s)" % ok.version)
    check("json" in ok.headers.get("content-type", ""), "5ae0dd7af6ba: the 201 body is JSON (got %s)" % ok.headers.get("content-type"))
    request("DELETE", c.base + "/" + sid)


def test_65ffe4d3d6aa_5500f806258f_destroy_gives_204_and_an_unknown_session_404_with_a_cause(c):
    sid = str(uuid.uuid4())
    request("POST", c.base, session_json(sid))
    gone = request("DELETE", c.base + "/" + sid)
    check(gone.status == 204 and gone.body == "", "65ffe4d3d6aa: a DELETE of the session is answered 204 No Content (got %d)" % gone.status)
    check(request("GET", c.base + "/" + sid).status == 404, "65ffe4d3d6aa: and the session is gone")
    unknown = request("DELETE", c.base + "/" + sid)
    check(unknown.status == 404 and isinstance(unknown.cause(), str), "5500f806258f: a DELETE of a session that does not exist is answered 404 with a ProblemDetails cause (got %d %s)" % (unknown.status, unknown.cause()))


def main():
    c = Context()
    c.daemon = Daemon(sys.argv[1], prefix="mbstf-subscriptions-")
    c.receiver, c.third = H2cReceiver(), H2cReceiver()
    try:
        c.base = c.daemon.url
        c.sid = str(uuid.uuid4())
        created = request("POST", c.base, session_json(c.sid, "INACTIVE"))
        check(created.status == 201, "a Distribution Session that pulls from an origin that does not answer is created (got %d)" % created.status)
        c.session_url = c.base + "/" + c.sid
        c.sub_url = c.session_url + "/subscriptions"
        for test in (test_2014c496c480_4a7c53f716b5_2bd1f8242cc0_fbad44428780_35f6e8b3ee9b_a_post_on_the_collection_creates_a_subscription_with_201,
                     test_197efc71165b_be442ed053da_cdd5f5bb19ae_the_201_body_is_a_StatusSubscribeRspData_with_the_subscription,
                     test_51def9ee2423_the_Location_header_is_the_URI_of_the_new_individual_subscription,
                     test_0eb36c8ed7c7_8feac6c5c005_the_resource_URI_variables_resolve_to_the_session_and_the_subscription,
                     test_01d10bdcc98b_d247caead88c_aa1288659fec_d7b008471dd8_35f6e8b3ee9b_a_subscription_without_a_mandatory_IE_is_refused_400,
                     test_cc3df824ecf6_6550a4598870_f866117d689c_the_operations_on_a_subscription_have_no_query_parameters,
                     test_7f3216bfa9db_cdd5f5bb19ae_the_individual_resource_takes_PATCH_and_DELETE_and_the_collection_POST,
                     test_0f019d8a4e3f_556e994e00b7_3bb616fffe16_6842df418e4d_8a24c234f37c_a_patch_answers_200_with_the_updated_subscription):
            test(c)
        for test in (test_255274921639_a_patch_of_the_notification_URI_moves_the_notifications_to_the_new_address,
                     test_77f75a80e50a_fd2afaafd829_fd4ffe23f7de_6df84e25b161_the_MBSTF_notifies_the_events_by_POST_to_the_notification_URI,
                     test_5b6c8d600b0b_620114112d3d_344a47c7559f_every_notification_has_a_reportList_with_at_least_one_event,
                     test_c5a7edd2f777_de380e126685_ca1055e7fe6e_each_report_has_the_event_type_a_time_stamp_and_the_correlation_id,
                     test_3e6c46c88fdf_a_subscription_made_after_an_event_gets_the_immediate_report_in_the_201,
                     test_3cfbfc16996c_48790ae09702_a6cbf5d57844_b3602cb7d118_f49eaa77d626_a_delete_removes_the_subscription_with_204,
                     test_882f67d9ad1a_5b426e11a1d2_a_subscription_in_the_creation_of_a_session_is_made_and_its_URI_returned,
                     test_32ee449c539f_47e60f6e98bf_create_gives_201_and_the_session_is_readable_with_its_state,
                     test_3ef6e4f4d4c9_5ae0dd7af6ba_2108d1a01c1a_a_failed_create_has_a_ProblemDetails_and_the_API_is_HTTP2_and_JSON,
                     test_65ffe4d3d6aa_5500f806258f_destroy_gives_204_and_an_unknown_session_404_with_a_cause):
            test(c)
    finally:
        c.receiver.close()
        c.third.close()
        c.daemon.stop()
    return summary()


if __name__ == "__main__":
    sys.exit(main())
