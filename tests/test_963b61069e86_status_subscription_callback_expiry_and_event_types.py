#!/usr/bin/env python3
"""
Tests of the Status Subscription and the notification of the Nmbstf-distsession API of the real open5gs-mbstfd that the rows of card 528, Status notifications of the MBSTF, are about
and that test_01d10bdcc98b_status_subscription_api.py does not prove: the callback URI that the notification goes to, a report that holds several observed events, the expiry time
that the consumer suggests, the failures of the operations of a subscription, the Location of the subscription that was created and the event types. The test creates Distribution
Sessions whose lifecycle makes events, with a receiver of notifications of its own that decodes the header fields of each request, and checks the bodies against the schemas of the pinned
OpenAPI file of TS 29.581 V19.3.0 (TS29581_Nmbstf_DistSession.yaml of the cache of the specifications). Every check function carries the 12 hexadecimal digits of the rows that it proves
in its name.

Usage: test_963b61069e86_status_subscription_callback_expiry_and_event_types.py <path of open5gs-mbstfd>
"""
#
# TS 26.502 V19.6.0 clause 4.6.2: "During the lifecycle of a MBS User Service Session, a number of notification messages may be sent by different Network Functions. The MBSF may modify event information when passing on notifications from other Network Functions to the MBS Application Provider (AF/AS) at reference point Nmb10 or (via the NEF) at reference point Nmb5."
# TS 29.581 V19.3.0 clause 5.2.2.6.2: "- an expiry time suggested by the NF Service Consumer, representing the time span during which the subscription is desired to be kept active; and"
# TS 29.581 V19.3.0 clause 5.2.2.6.2: “2a. On success, the MBSTF shall return a "201 Created" response. The "Location" header shall be present and shall contain the URI of the created resource. The content of the POST response (StatusSubscribeRspData) shall include:”
# TS 29.581 V19.3.0 clause 5.2.2.6.2: “2b. On failure, one of the HTTP status code listed in the data structures supported by the POST Response Body (see Table 6.1.3.4.3.1-3) shall be returned. The message body shall contain a ProblemDetails structure with the "cause" attribute set to one of the application error listed in the same Table 6.1.3.4.3.1-3).”
# TS 29.581 V19.3.0 clause 5.2.2.6.3: “2b. On failure, one of the HTTP status code listed in Table 6.1.3.5.3.2-3 shall be returned. The message body shall contain a ProblemDetails structure with the "cause" attribute set to one of the application errors listed in Table 6.1.3.5.3.2-3.”
# TS 29.581 V19.3.0 Table 6.1.6.2.10-1: "NOTE: When an MBS distribution session status subscription is created separately (i.e. after) an MBS distribution session creation, the Location header returned in the MBS distribution session status subscription creation response contains the URI of the created subscription."
# TS 29.581 V19.3.0 clause 6.1.5.2.1: "The Event Notification is used by the NF service producer to report one or several observed Events to a NF service consumer that has subscribed to such Notifications."
# TS 29.581 V19.3.0 clause 6.1.5.2.2: “The Callback URI "{notifUri}" shall be used with the callback URI variables defined in table 6.1.5.2.2-1.”
# TS 29.581 V19.3.0 clause 6.1.6.3.7: "The enumeration DistSessionEventType defines the status of the MBS distribution session that NF consumer wants to subscribe to. It shall comply with the values defined in table 6.1.6.3.7-1."
# TS 29.581 V19.3.0 Table 6.1.6.3.7-1: “"DATA_INGEST_FAILURE" | MBSTF failed to ingest data from AF/AS |”
# TS 29.581 V19.3.0 Table 6.1.6.3.7-1: “"SESSION_DEACTIVATED" | Session released in MBSTF |”
# TS 29.581 V19.3.0 Table 6.1.6.3.7-1: “"SESSION_ACTIVATED" | Delivery started towards MB-UPF |”
# TS 29.581 V19.3.0 Table 6.1.6.3.7-1: “"SERVICE_MANAGEMENT_FAILURE" | MBS distribution session failed to start |”
# TS 29.581 V19.3.0 Table 6.1.6.3.7-1: “"DATA_INGEST_SESSION_ESTABLISHED" | MBSTF successfully established the User Data Ingest Session corresponding to the distribution session. |”
# TS 29.581 V19.3.0 Table 6.1.6.3.7-1: “"DATA_INGEST_SESSION_TERMINATED" | MBSTF stopped the User Data Ingest Session corresponding to the distribution session at the end of the current active period. |”
#
import json
import os
import sys
import time
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mbstf_api_support import (COMMON_DATA_29571, OPENAPI_29581, Daemon, H2cReceiver, Schemas, check, request, summary, wait_until)  # noqa: E402
from test_01d10bdcc98b_status_subscription_api import PATCH_TYPE, patch, session_json, subscription_json  # noqa: E402
from test_14cb575e3c90_object_acquisition_and_operating_modes import Origin, distribution_data, session  # noqa: E402

SCHEMAS = Schemas(OPENAPI_29581, COMMON_DATA_29571)
EVENT_TYPES = ["DATA_INGEST_FAILURE", "SESSION_DEACTIVATED", "SESSION_ACTIVATED", "SERVICE_MANAGEMENT_FAILURE", "DATA_INGEST_SESSION_ESTABLISHED", "DATA_INGEST_SESSION_TERMINATED"]
ACTIVE = [{"op": "replace", "path": "/distSessionState", "value": "ACTIVE"}]
INACTIVE = [{"op": "replace", "path": "/distSessionState", "value": "INACTIVE"}]


class Context:
    pass


def types_of(notification):
    return [r["eventType"] for r in notification["reportList"]["eventReportList"]]


def new_session(c, state="INACTIVE"):
    sid = str(uuid.uuid4())
    created = request("POST", c.base, session_json(sid, state))
    check(created.status == 201, "a session is created for the case (got %d)" % created.status)
    return sid, c.base + "/" + sid


# --- the notification: where it goes, what it reports, when ------------------------------------------------------------------------------------------

def test_963b61069e86_364422f92249_9c8da7c5ff29_the_notifications_of_the_lifecycle_go_to_the_callback_uri_as_it_was_given(c):
    sid, url = new_session(c)
    receiver = H2cReceiver()
    try:
        callback = "/callbacks/mbstf/events?token=abc%20d"
        sub = request("POST", url + "/subscriptions", subscription_json(receiver.uri(callback), ["SESSION_ACTIVATED", "SESSION_DEACTIVATED"]))
        check(sub.status == 201, "the subscription is created (got %d)" % sub.status)
        check(patch(url, ACTIVE).status == 200, "the session is taken to ACTIVE")
        check(receiver.wait_for(1), "9c8da7c5ff29: the MBSTF sends a notification when the session is activated")
        check(patch(url, INACTIVE).status == 200, "the session is taken to INACTIVE")
        check(receiver.wait_for(2), "9c8da7c5ff29: and another when it is released, at another point of the lifecycle of the session")
        notes = [n for n in receiver.notifications() if n]
        check("SESSION_ACTIVATED" in types_of(notes[0]) and any("SESSION_DEACTIVATED" in types_of(n) for n in notes[1:]), "9c8da7c5ff29: the first reports the activation and a later one the release (got %s)" % [types_of(n) for n in notes])
        check(receiver.requests and all(dict(r).get(":path") == callback and dict(r).get(":method") == "POST" for r in receiver.requests),
              "963b61069e86: every notification is a POST to the callback URI, path and query, as the consumer gave it in the {notifUri} (got %s)" % [dict(r).get(":path") for r in receiver.requests])
        check(all(dict(r).get(":authority") == "127.0.0.1:%d" % receiver.port for r in receiver.requests), "963b61069e86: at its authority")
        check(all(len(types_of(n)) >= 1 for n in notes), "364422f92249: each notification reports one or several of the events that were observed")
    finally:
        receiver.close()
        request("DELETE", url)


def test_364422f92249_a_report_can_hold_several_observed_events(c):
    origin = Origin()
    origin.routes["/o/a.bin"] = ("application/octet-stream", b"x" * 100, '"e1"')
    sid = str(uuid.uuid4())
    created = request("POST", c.base, session(sid, distribution_data("SINGLE", "PULL", "http://127.0.0.1:%d/o/" % origin.port, pull=["a.bin"])))
    check(created.status == 201, "a session that pulls from an origin that answers is created (got %d)" % created.status)
    url = c.base + "/" + sid
    receiver = H2cReceiver()
    try:
        first = request("POST", url + "/subscriptions", subscription_json(receiver.uri(), EVENT_TYPES))
        check(first.status == 201, "a subscription to the events is created (got %d)" % first.status)
        check(patch(url, ACTIVE).status == 200, "the session is taken to ACTIVE")
        check(wait_until(lambda: any("DATA_INGEST_SESSION_ESTABLISHED" in types_of(n) for n in receiver.notifications() if n), 20), "the ingest session is established")
        late = request("POST", url + "/subscriptions", subscription_json(receiver.uri(), EVENT_TYPES))
        reports = ((late.json() or {}).get("reportList") or {}).get("eventReportList", [])
        check(late.status == 201 and {"SESSION_ACTIVATED", "DATA_INGEST_SESSION_ESTABLISHED"} <= {r["eventType"] for r in reports},
              "364422f92249: a notification report holds several of the events that were observed, the activation and the establishment of the ingest session (got %s)" % [r["eventType"] for r in reports])
        check(not SCHEMAS.validate(late.json(), {"$ref": "#/components/schemas/StatusSubscribeRspData"}, "StatusSubscribeRspData", "response"), "364422f92249: and it is of the pinned schema")
    finally:
        receiver.close()
        request("DELETE", url)
        origin.shutdown()


# --- the expiry time ---------------------------------------------------------------------------------------------------------------------------------

def test_3bb311e16612_a_subscription_is_kept_for_the_expiry_time_that_the_consumer_suggested(c):
    sid, url = new_session(c)
    receiver, kept = H2cReceiver(), H2cReceiver()
    try:
        until = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 4))
        short = request("POST", url + "/subscriptions", subscription_json(receiver.uri(), ["SESSION_ACTIVATED"], expiryTime=until))
        long_lived = request("POST", url + "/subscriptions", subscription_json(kept.uri(), ["SESSION_ACTIVATED"]))
        check(short.status == 201 and long_lived.status == 201, "3bb311e16612: a subscription that has an expiry time suggested by the consumer is created (got %d %d)" % (short.status, long_lived.status))
        suggested = ((short.json() or {}).get("subscription") or {}).get("expiryTime", "")
        check(suggested.startswith(until[:16]), "3bb311e16612: and its expiry time is the one that the consumer suggested (got %s, asked for %s)" % (suggested, until))
        short_url, long_url = short.headers["location"], long_lived.headers["location"]
        before = patch(short_url, [{"op": "add", "path": "/expiryTime", "value": until}])
        check(before.status == 200, "3bb311e16612: until then the subscription is there (got %d)" % before.status)
        time.sleep(6)
        gone = patch(short_url, [{"op": "add", "path": "/expiryTime", "value": until}])
        check(gone.status == 404, "3bb311e16612: once the time has passed the subscription has been removed (got %d)" % gone.status)
        check(patch(url, ACTIVE).status == 200, "the session is taken to ACTIVE")
        check(kept.wait_for(1), "3bb311e16612: the subscription that had no expiry time is notified")
        time.sleep(1)
        check(len(receiver.notifications()) == 0, "3bb311e16612: the one that expired is not (got %d)" % len(receiver.notifications()))
        check(request("DELETE", long_url).status == 204, "3bb311e16612: and the other is still there to be deleted")
    finally:
        receiver.close()
        kept.close()
        request("DELETE", url)


# --- the failures ------------------------------------------------------------------------------------------------------------------------------------

def test_c67f32da17ec_158b52d4da32_165ff38d284e_a_failure_of_a_subscription_operation_is_a_listed_status_with_a_ProblemDetails_and_a_cause(c):
    sid, url = new_session(c)
    receiver = H2cReceiver()
    try:
        paths = SCHEMAS.doc["paths"]
        post_codes = set(paths["/dist-sessions/{distSessionRef}/subscriptions"]["post"]["responses"])
        patch_codes = set(paths["/dist-sessions/{distSessionRef}/subscriptions/{subscriptionId}"]["patch"]["responses"])
        good = subscription_json(receiver.uri(), ["SESSION_ACTIVATED"])
        sub = request("POST", url + "/subscriptions", good)
        sub_url = sub.headers["location"]
        failures = (("c67f32da17ec", post_codes, request("POST", url + "/subscriptions", json.dumps({"subscription": {"eventList": ["SESSION_ACTIVATED"]}})), 400),
                    ("c67f32da17ec", post_codes, request("POST", c.base + "/" + str(uuid.uuid4()) + "/subscriptions", good), 404),
                    ("158b52d4da32", post_codes, request("POST", url + "/subscriptions", good, "text/plain"), 415),
                    ("165ff38d284e", patch_codes, patch(url + "/subscriptions/no-such-subscription", [{"op": "add", "path": "/expiryTime", "value": "2099-01-01T00:00:00Z"}]), 404),
                    ("165ff38d284e", patch_codes, request("PATCH", sub_url, "{bad", PATCH_TYPE), 400),
                    ("165ff38d284e", patch_codes, request("PATCH", sub_url, json.dumps([{"op": "add", "path": "/expiryTime", "value": "2099-01-01T00:00:00Z"}]), "application/json"), 415))
        for row, codes, reply, status in failures:
            doc = reply.json() or {}
            check(reply.status == status and str(reply.status) in codes, "%s: a failure with the status %d is one of the codes that the table of the operation lists (got %d)" % (row, status, reply.status))
            # Table 5.2.7.2-1 of TS 29.500 has application errors for the statuses 400, 403 and 404, and none for the 415, which has the ProblemDetails without a cause
            check("application/problem+json" in reply.headers.get("content-type", "") and (isinstance(doc.get("cause"), str) or status == 415) and doc.get("status") == reply.status,
                  "%s 158b52d4da32: and its body is a ProblemDetails, with the cause where an application error is defined for the status (got %s %s)" % (row, reply.headers.get("content-type"), reply.body[:100]))
        check(failures[0][2].cause() == "MANDATORY_IE_MISSING", "c67f32da17ec: the cause of a subscription without its notification URI is MANDATORY_IE_MISSING (got %s)" % failures[0][2].cause())
    finally:
        receiver.close()
        request("DELETE", url)


def test_def79aab3b24_026a84cc4f29_the_201_to_the_creation_of_a_subscription_has_the_location_of_the_resource_that_was_created(c):
    sid, url = new_session(c)
    receiver = H2cReceiver()
    try:
        sub = request("POST", url + "/subscriptions", subscription_json(receiver.uri(), ["SESSION_ACTIVATED"]))
        location = sub.headers.get("location", "")
        check(sub.status == 201 and location.startswith(url + "/subscriptions/") and "/" not in location[len(url + "/subscriptions/"):],
              "def79aab3b24 026a84cc4f29: the Location header of the 201 to a subscription created after the session is the URI of the subscription that was created, under the session (got %s)" % location)
        check(patch(location, [{"op": "add", "path": "/expiryTime", "value": "2099-01-01T00:00:00Z"}]).status == 200, "def79aab3b24 026a84cc4f29: and it is a resource that is there")
        check(request("DELETE", location).status == 204, "def79aab3b24: and that the DELETE takes away")
    finally:
        receiver.close()
        request("DELETE", url)


# --- the event types ---------------------------------------------------------------------------------------------------------------------------------

def test_0eee247fc5cc_185ea88c4942_the_event_types_are_those_of_the_table_and_the_events_that_are_observed_are_among_them(c):
    check(SCHEMAS.doc["components"]["schemas"]["DistSessionEventType"]["anyOf"][0]["enum"] == EVENT_TYPES, "the pinned OpenAPI file has the six values of table 6.1.6.3.7-1 for the DistSessionEventType, 0eee247fc5cc 185ea88c4942")
    sid, url = new_session(c)
    receiver = H2cReceiver()
    try:
        sub = request("POST", url + "/subscriptions", subscription_json(receiver.uri(), EVENT_TYPES))
        check(sub.status == 201 and ((sub.json() or {}).get("subscription") or {}).get("eventList") == EVENT_TYPES,
              "185ea88c4942: a subscription to each of the six types is created and holds them (got %d %s)" % (sub.status, sub.body[:100]))
        check(patch(url, ACTIVE).status == 200, "the session, whose origin does not answer, is taken to ACTIVE")
        check(wait_until(lambda: any("SESSION_DEACTIVATED" in types_of(n) for n in receiver.notifications() if n), 30), "the session fails to ingest and is released")
        observed = {t for n in receiver.notifications() if n for t in types_of(n)}
        check(observed <= set(EVENT_TYPES), "185ea88c4942: the events that the MBSTF reports are of the types of the table (got %s)" % sorted(observed))
        check({"SESSION_ACTIVATED", "SESSION_DEACTIVATED", "DATA_INGEST_FAILURE", "DATA_INGEST_SESSION_TERMINATED"} <= observed,
              "0eee247fc5cc: and they include the activation, the failure to ingest, the release and the end of the ingest session of that session (got %s)" % sorted(observed))
        other = H2cReceiver()
        try:
            narrow = request("POST", url + "/subscriptions", subscription_json(other.uri(), ["SESSION_ACTIVATED"]))
            reported = [r["eventType"] for r in (((narrow.json() or {}).get("reportList") or {}).get("eventReportList", []))]
            check(reported == ["SESSION_ACTIVATED"], "0eee247fc5cc: a subscription to one type is reported that type only (got %s)" % reported)
        finally:
            other.close()
    finally:
        receiver.close()
        request("DELETE", url)


def main():
    c = Context()
    c.daemon = Daemon(sys.argv[1], prefix="mbstf-events-")
    try:
        c.base = c.daemon.url
        for test in (test_963b61069e86_364422f92249_9c8da7c5ff29_the_notifications_of_the_lifecycle_go_to_the_callback_uri_as_it_was_given,
                     test_364422f92249_a_report_can_hold_several_observed_events,
                     test_3bb311e16612_a_subscription_is_kept_for_the_expiry_time_that_the_consumer_suggested,
                     test_c67f32da17ec_158b52d4da32_165ff38d284e_a_failure_of_a_subscription_operation_is_a_listed_status_with_a_ProblemDetails_and_a_cause,
                     test_def79aab3b24_026a84cc4f29_the_201_to_the_creation_of_a_subscription_has_the_location_of_the_resource_that_was_created,
                     test_0eee247fc5cc_185ea88c4942_the_event_types_are_those_of_the_table_and_the_events_that_are_observed_are_among_them):
            test(c)
    finally:
        c.daemon.stop()
    return summary()


if __name__ == "__main__":
    sys.exit(main())
