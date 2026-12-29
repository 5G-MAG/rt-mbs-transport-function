#!/usr/bin/env python3
"""
Tests of the resources, the methods and the service operations of the Nmbstf-distsession API of the real open5gs-mbstfd (rows of card 634, Distribution Session control in the
MBSTF, and of card 451, its general requirements). The test sends the requests of the Create, Update, Retrieve and Destroy operations to the collection of the Distribution Sessions
and to an individual session, and sees the methods, the status codes, the Location header, the media types and the ProblemDetails that the clauses give, and validates the bodies
against the schemas of the pinned OpenAPI file of TS 29.581 V19.3.0 (TS29581_Nmbstf_DistSession.yaml of the cache of the specifications). Every check function carries the 12
hexadecimal digits of the rows that it proves in its name.

Usage: test_c8b79e72f662_distsession_resources_and_operations.py <path of open5gs-mbstfd>
"""
#
# TS 29.581 V19.3.0 clause 6.1.3.1: "Figure 6.1.3.1-1 describes the resource URI structure of the Nmbstf_MBSDistributionSession API."
# TS 29.581 V19.3.0 Table 6.1.3.1-1: "MBS Distribution sessions collection | /dist-sessions | POST | Create"
# TS 29.581 V19.3.0 Table 6.1.3.1-1: "Individual MBS Distribution session | /dist-sessions/{distSessionRef} | PATCH | Update"
# TS 29.581 V19.3.0 Table 6.1.3.1-1: "Individual MBS Distribution session | /dist-sessions/{distSessionRef} | GET | Retrieve"
# TS 29.581 V19.3.0 Table 6.1.3.1-1: "Individual MBS Distribution session | /dist-sessions/{distSessionRef} | DELETE | Destroy"
# TS 29.581 V19.3.0 clause 6.1.3.2.1: "This resource represents the collection of the MBS Distribution sessions created in the MBSTF."
# TS 29.581 V19.3.0 clause 6.1.3.2.1: "This resource is modelled with the Collection resource archetype (see clause C.2 of 3GPP TS 29.501 [5])."
# TS 29.581 V19.3.0 clause 6.1.3.2.2: "This resource shall support the resource URI variables defined in table 6.1.3.2.2-1."
# TS 29.581 V19.3.0 clause 6.1.3.3.1: "This resource represents an individual MBS distribution session created in the MBSTF."
# TS 29.581 V19.3.0 clause 6.1.3.3.1: "This resource is modelled with the Document resource archetype (see clause C.1 of 3GPP TS 29.501 [5])."
# TS 29.581 V19.3.0 clause 6.1.3.3.2: "This resource shall support the resource URI variables defined in table 6.1.3.3.2-1."
# TS 29.581 V19.3.0 clause 6.1.3.2.3.1: "This method creates an individual MBS distribution session resource in the MBSTF."
# TS 29.581 V19.3.0 clause 6.1.3.2.3.1: "This method shall support the request data structures specified in table 6.1.3.2.3.1-2 and the response data structures and response codes specified in table 6.1.3.2.3.1-3."
# TS 29.581 V19.3.0 Table 6.1.3.2.3.1-2: "CreateReqData | M | 1 | Representation of the MBS distribution session to be created in the MBSTF"
# TS 29.581 V19.3.0 Table 6.1.3.2.3.1-3: "CreateRspData | M | 1 | 201 Created | Successful creation of an MBS session"
# TS 29.581 V19.3.0 clause 5.2.2.2.1: “2a. On success, the MBSTF shall return a "201 Created" response. The "Location" header shall be present and shall contain the URI of the created resource. The content of the POST response (CreateRspData) shall contain a representation of the created MBS session.”
# TS 26.502 V19.6.0 clause 7.3.2.1: "Description: Create a new MBS Distribution Session within the MBSTF."
# TS 29.581 V19.3.0 clause 6.1.3.3.3.1: "This method updates an individual MBS distribution session resource in the MBSTF."
# TS 29.581 V19.3.0 clause 6.1.3.3.3.1: "This method shall support the request data structures specified in table 6.1.3.3.3.1-2 and the response data structures and response codes specified in table 6.1.3.3.3.1-3."
# TS 29.581 V19.3.0 Table 6.1.3.3.3.1-2: "array(PatchItem) | M | 1..N | List of changes to be made to the MBS session resource, according to the JSON PATCH format specified in IETF RFC 6902 [16]."
# TS 29.581 V19.3.0 Table 6.1.3.3.3.1-3: "n/a | | | 204 No Content | Successful response"
# TS 29.581 V19.3.0 Table 6.1.3.3.3.1-3: "DistSession | M | 1 | 200 OK | Upon success, a response body containing the updated representation of Distribution Session shall be returned"
# TS 29.581 V19.3.0 clause 5.2.2.3.1: "The Update service operation shall be used to update an existing MBS Distribution Session within the MBSTF (see clauses 5.2, 4.5.2 of 3GPP TS 26.502 [17])."
# TS 29.581 V19.3.0 clause 5.2.2.3.1: “2b. On success, the MBSTF shall return "200 OK" containing new resource representation of MBS distribution session;”
# TS 29.581 V19.3.0 clause 5.2.2.3.1: “2c. On failure, one of the HTTP status code listed in Table 6.1.3.3.3.1-3 shall be returned. The message body shall contain a ProblemDetails structure with the "cause" attribute set to one of the application errors listed in Table 6.1.3.3.3.1-3.”
# TS 29.581 V19.3.0 clause 6.1.3.3.3.2: "This method deletes an individual MBS distribution session resource in the MBSTF."
# TS 29.581 V19.3.0 clause 6.1.3.3.3.2: "This method shall support the request data structures specified in table 6.1.3.3.3.2-2 and the response data structures and response codes specified in table 6.1.3.3.3.2-3."
# TS 29.581 V19.3.0 clause 5.2.2.4.1: “2a. On success, the MBSTF shall delete the MBS distribution session and return a "204 No Content" response.”
# TS 29.581 V19.3.0 clause 6.1.3.3.3.3: "This method retrieves an individual MBS distribution session resource in the MBSTF."
# TS 29.581 V19.3.0 clause 6.1.3.3.3.3: "This method shall support the request data structures specified in table 6.1.3.3.3.3-2 and the response data structures and response codes specified in table 6.1.3.3.3.3-3."
# TS 29.581 V19.3.0 Table 6.1.3.3.3.3-3: "DistSession | M | 1 | 200 OK | Successful response containing representation of the MBS Distribution Session"
# TS 29.581 V19.3.0 clause 5.2.2.5.1: "The Retrieve service operation shall be used to retrieve the parameters of an existing MBS Distribution Session within the MBSTF (see clauses 5.2, 4.5.2 of 3GPP TS 26.502 [17])."
# TS 29.581 V19.3.0 clause 5.2.2.5.1: “2a. On success, the MBSTF shall respond with "200 OK" with the message body containing parameters of the distribution session (distSession).”
# TS 29.581 V19.3.0 clause 5.2.2.5.1: “2b. On failure, one of the HTTP status code listed in Table 6.1.3.3.3.3-3 shall be returned. The message body shall contain a ProblemDetails structure with the "cause" attribute set to one of the application errors listed in Table 6.1.3.3.3.3-3.”
# TS 26.502 V19.6.0 clause 7.3.2.3: "Output parameters (Optional): MBS Distribution Session resource entity."
# TS 29.581 V19.3.0 clause 5.2.1: "Table 5.2.1-1 lists the service operations that are supported by the Nmbstf_MBSDistributionSession service."
# TS 29.581 V19.3.0 clause 6.1.2.1: "HTTP/2, IETF RFC 9113 [11], shall be used as specified in clause 5 of 3GPP TS 29.500 [4]."
# TS 29.581 V19.3.0 clause 6.1.2.1: "The OpenAPI [6] specification of HTTP messages and content bodies for the Nmbstf-distsession API is contained in Annex A."
# TS 29.581 V19.3.0 clause 6.1.2.2.2: “JSON, IETF RFC 8259 [12], shall be used as content type of the HTTP bodies specified in the present specification as specified in clause 5.4 of 3GPP TS 29.500 [4]. The use of the JSON format shall be signalled by the content type "application/json".”
# TS 29.581 V19.3.0 clause 6.1.7.1: "For the Nmbstf-distsession API, HTTP error responses shall be supported as specified in clause 4.8 of 3GPP TS 29.501 [5]. Protocol errors and application errors specified in table 5.2.7.2-1 of 3GPP TS 29.500 [4] shall be supported for an HTTP method if the corresponding HTTP status codes are specified as mandatory for that HTTP method in table 5.2.7.1-1 of 3GPP TS 29.500 [4]."
# TS 29.581 V19.3.0 clause A.1: "This Annex takes precedence when being discrepant to other parts of the specification with respect to the encoding of information elements and methods within the API(s)."
# TS 29.581 V19.3.0 clause 6.1.6.1: "This clause specifies the application data model supported by the API."
# TS 29.581 V19.3.0 clause 6.1.2.2.2: “"Problem Details" JSON object shall be used to indicate additional details of the error in a HTTP response body and shall be signalled by the content type "application/problem+json", as defined in IETF RFC 9457 [13].”
# TS 29.500 V19.7.1 Table 5.2.7.1-1: "406 Not Acceptable | N/A | M | N/A | N/A | N/A | SS"
#
import json
import os
import re
import sys
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mbstf_api_support import (OPENAPI_29581, Daemon, Schemas, check, request, summary)  # noqa: E402
from test_01d10bdcc98b_status_subscription_api import PATCH_TYPE, patch, valid  # noqa: E402
from test_14cb575e3c90_object_acquisition_and_operating_modes import distribution_data, session  # noqa: E402

SCHEMAS = Schemas(OPENAPI_29581)
PATH = "/nmbstf-distsession/v1/dist-sessions"


class Context:
    pass


def allow_of(reply):
    return {m.strip() for m in reply.headers.get("allow", "").split(",") if m.strip()}


def session_json(sid, state="INACTIVE"):
    """A SINGLE session with push-based acquisition: it has no origin to fail, so it stays in the state that it is taken to"""
    return session(sid, distribution_data("SINGLE", "PUSH", None), state)


def new_session(c, state="INACTIVE"):
    sid = str(uuid.uuid4())
    created = request("POST", c.base, session_json(sid, state))
    check(created.status == 201, "a session is created for the case (got %d %s)" % (created.status, created.body[:100]))
    return sid, created


def problem_ok(reply, what, with_cause=True):
    doc = reply.json() or {}
    check("application/problem+json" in reply.headers.get("content-type", ""), "%s: the answer is a Problem Details object, signalled by application/problem+json (got %s)" % (what, reply.headers.get("content-type")))
    check(doc.get("status") == reply.status and (isinstance(doc.get("cause"), str) or not with_cause), "%s: with the status and the cause (got %s)" % (what, reply.body[:120]))


# --- the resources and the methods of the API --------------------------------------------------------------------------------------------------------

def test_c8b79e72f662_85574419eddd_9a6b6919397a_2586e1cb7ba9_21680475bfac_the_resources_and_methods_are_those_of_the_overview_table(c):
    paths = SCHEMAS.doc["paths"]
    check(set(paths["/dist-sessions"]) == {"post"}, "85574419eddd: the pinned OpenAPI file gives the collection /dist-sessions the method POST only (got %s)" % sorted(paths["/dist-sessions"]))
    check(set(paths["/dist-sessions/{distSessionRef}"]) == {"patch", "get", "delete"}, "9a6b6919397a 2586e1cb7ba9 21680475bfac: and the individual session PATCH, GET and DELETE")
    sid, created = new_session(c)
    check(created.status == 201 and created.headers.get("location") == c.base + "/" + sid,
          "c8b79e72f662 85574419eddd: a POST on {apiRoot}/nmbstf-distsession/v1/dist-sessions creates the session at /dist-sessions/{distSessionRef} (got %s)" % created.headers.get("location"))
    url = c.base + "/" + sid
    update = patch(url, [{"op": "replace", "path": "/distSessionState", "value": "ACTIVE"}])
    check(update.status in (200, 204), "9a6b6919397a: a PATCH on /dist-sessions/{distSessionRef} is the Update (got %d)" % update.status)
    read = request("GET", url)
    check(read.status == 200 and (read.json() or {}).get("distSessionState") == "ACTIVE", "2586e1cb7ba9: a GET there is the Retrieve and shows what the Update made (got %d %s)" % (read.status, read.body[:80]))
    gone = request("DELETE", url)
    check(gone.status == 204 and request("GET", url).status == 404, "21680475bfac: a DELETE there is the Destroy (got %d)" % gone.status)


def test_3b5f57654627_c04903654b4c_645e2ab95776_the_collection_resource_is_a_collection_that_takes_POST(c):
    options = request("OPTIONS", c.base)
    check(options.status == 204 and allow_of(options) == {"POST", "OPTIONS"}, "c04903654b4c: the collection archetype has an OPTIONS that lists what it takes, POST (got %d %s)" % (options.status, options.headers.get("allow")))
    for method in ("GET", "PATCH", "DELETE"):
        reply = request(method, c.base)
        check(reply.status == 405 and allow_of(reply) == {"POST", "OPTIONS"}, "3b5f57654627 c04903654b4c: a %s on the collection is answered 405 with Allow (got %d %s)" % (method, reply.status, reply.headers.get("allow")))
        problem_ok(reply, "3b5f57654627: the 405 for " + method, with_cause=False)
    root = c.base[:-len(PATH)]
    check(root.startswith("http://127.0.0.2:%d" % c.daemon.api_port), "645e2ab95776: the {apiRoot} is the address that the API is configured at (got %s)" % root)
    served = request("POST", root + "/nmbstf-distsession/v1/dist-sessions", session_json(str(uuid.uuid4())))
    check(served.status == 201, "645e2ab95776: {apiRoot} with the apiVersion v1 serves the collection (got %d)" % served.status)
    other = request("POST", root + "/nmbstf-distsession/v2/dist-sessions", session_json(str(uuid.uuid4())))
    check(other.status == 400 and other.cause() == "INVALID_API", "645e2ab95776: an {apiVersion} that is not served is refused 400 INVALID_API (got %d %s)" % (other.status, other.cause()))


def test_c251e93ffaff_826ef33f11cc_7cf611454f38_the_individual_resource_is_a_document_named_by_the_session_reference(c):
    sid, created = new_session(c)
    url = c.base + "/" + sid
    options = request("OPTIONS", url)
    check(options.status == 204 and allow_of(options) == {"GET", "PATCH", "DELETE", "OPTIONS"}, "826ef33f11cc: the document archetype takes GET, PATCH and DELETE, and OPTIONS lists them (got %d %s)" % (options.status, options.headers.get("allow")))
    post = request("POST", url, session_json(str(uuid.uuid4())))
    check(post.status == 405 and allow_of(post) == {"GET", "PATCH", "DELETE", "OPTIONS"}, "826ef33f11cc: a POST on the document is answered 405 with Allow (got %d %s)" % (post.status, post.headers.get("allow")))
    reference = created.headers["location"].rsplit("/", 1)[-1]
    check(reference == sid and request("GET", c.base + "/" + reference).status == 200, "c251e93ffaff 7cf611454f38: {distSessionRef} is the last segment of the Location of the Create, and it names the session that was created")
    missing = request("GET", c.base + "/" + str(uuid.uuid4()))
    check(missing.status == 404, "7cf611454f38: a {distSessionRef} of no session is answered 404 (got %d)" % missing.status)
    request("DELETE", url)


# --- the Create operation ----------------------------------------------------------------------------------------------------------------------------

def test_380a21fdebd9_0de4e615e85b_8b62fcd65204_c1f7d3959526_7ac349f81e8c_5e1cfbfe7fbc_create_answers_201_with_the_session_and_its_location(c):
    sid = str(uuid.uuid4())
    created = request("POST", c.base, session_json(sid))
    check(created.status == 201, "380a21fdebd9 0de4e615e85b 8b62fcd65204: a POST with a CreateReqData creates a session and is answered 201 Created (got %d)" % created.status)
    check(re.fullmatch(r"http://127\.0\.0\.2:%d/nmbstf-distsession/v1/dist-sessions/%s" % (c.daemon.api_port, sid), created.headers.get("location", "")) is not None,
          "8b62fcd65204: the Location header is the URI of the created resource (got %s)" % created.headers.get("location"))
    doc = created.json() or {}
    errors = valid(doc, "CreateRspData", "response")
    check(not errors and "json" in created.headers.get("content-type", ""), "c1f7d3959526 8b62fcd65204: the body is a CreateRspData of the pinned schema (%s)" % errors)
    mine = doc.get("distSession", {})
    check(mine.get("distSessionId") == sid and mine.get("distSessionState") == "INACTIVE", "8b62fcd65204: and it represents the session that was created (got %s)" % created.body[:120])
    fetched = request("GET", c.base + "/" + sid).json()
    check(fetched == mine, "8b62fcd65204: the representation in the 201 is the one that the session has afterwards")
    request_schema = SCHEMAS.doc["paths"]["/dist-sessions"]["post"]["requestBody"]
    check(request_schema["required"] is True and request_schema["content"]["application/json"]["schema"]["$ref"].endswith("/CreateReqData"),
          "5e1cfbfe7fbc 7ac349f81e8c: the request body of the POST is a CreateReqData, which is mandatory")
    absent = request("POST", c.base, "")
    check(absent.status == 400, "5e1cfbfe7fbc: a POST without the CreateReqData is refused 400 (got %d)" % absent.status)
    problem_ok(absent, "7ac349f81e8c: the refusal")
    wrong = request("POST", c.base, json.dumps({"other": 1}))
    check(wrong.status == 400 and wrong.cause() in ("MANDATORY_IE_MISSING", "INVALID_MSG_FORMAT"), "5e1cfbfe7fbc: a body that is not a CreateReqData is refused 400 (got %d %s)" % (wrong.status, wrong.cause()))
    listed = set(SCHEMAS.doc["paths"]["/dist-sessions"]["post"]["responses"])
    check({"201", "400", "404", "415"} <= listed, "7ac349f81e8c: the response codes of the POST in the pinned OpenAPI file are those of its table")
    request("DELETE", c.base + "/" + sid)


# --- the Update operation ----------------------------------------------------------------------------------------------------------------------------

def test_9a6815678a49_4292a07d0c94_709ab79eb809_ae038ea51faf_b5154938aaee_update_answers_200_with_the_new_representation(c):
    sid, _ = new_session(c)
    url = c.base + "/" + sid
    reply = patch(url, [{"op": "replace", "path": "/mbr", "value": "20 Mbps"}, {"op": "replace", "path": "/distSessionState", "value": "ACTIVE"}])
    check(reply.status == 200, "9a6815678a49 4292a07d0c94 709ab79eb809: a PATCH with an array of PatchItem, two of them, updates the session (200, got %d %s)" % (reply.status, reply.body[:100]))
    doc = reply.json() or {}
    errors = valid(doc, "DistSession", "response")
    check(not errors and "json" in reply.headers.get("content-type", ""), "b5154938aaee: the 200 body is a DistSession of the pinned schema (%s)" % errors)
    check(doc.get("distSessionState") == "ACTIVE" and doc == request("GET", url).json(), "ae038ea51faf: it is the new representation of the session, the one that a GET gives afterwards (got %s)" % reply.body[:100])
    one = patch(url, [{"op": "replace", "path": "/distSessionState", "value": "INACTIVE"}])
    check(one.status == 200 and (one.json() or {}).get("distSessionState") == "INACTIVE", "709ab79eb809: and one PatchItem is as good (got %d)" % one.status)
    request("DELETE", url)


def test_d2f3bf6b30b7_709ab79eb809_update_answers_204_with_no_content_when_the_consumer_prefers_it(c):
    sid, _ = new_session(c)
    url = c.base + "/" + sid
    minimal = request("PATCH", url, json.dumps([{"op": "replace", "path": "/distSessionState", "value": "ACTIVE"}]), PATCH_TYPE, ["Prefer: return=minimal"])
    check(minimal.status == 204 and minimal.body == "", "d2f3bf6b30b7: an Update that asks for return=minimal succeeds with 204 No Content and no body (got %d %r)" % (minimal.status, minimal.body[:40]))
    check(minimal.headers.get("preference-applied") == "return=minimal", "d2f3bf6b30b7: and the answer says that the preference was applied (got %s)" % minimal.headers.get("preference-applied"))
    check((request("GET", url).json() or {}).get("distSessionState") == "ACTIVE", "d2f3bf6b30b7: the 204 is for an Update that was made")
    request("DELETE", url)


# --- the Retrieve and the Destroy operations ---------------------------------------------------------------------------------------------------------

def test_adf6627b59fa_9ce4dc35824e_04689b474aa0_17fb61d4b78e_fc114980d1ae_0fde835d36cd_retrieve_answers_200_with_the_session(c):
    sid, _ = new_session(c)
    url = c.base + "/" + sid
    reply = request("GET", url)
    check(reply.status == 200, "adf6627b59fa 04689b474aa0 fc114980d1ae: a GET with no body and no query parameter retrieves the session, 200 OK (got %d)" % reply.status)
    doc = reply.json() or {}
    errors = valid(doc, "DistSession", "response")
    check(not errors and "json" in reply.headers.get("content-type", ""), "0fde835d36cd 9ce4dc35824e: the body is the DistSession, the resource entity of the session, of the pinned schema (%s)" % errors)
    check(doc.get("distSessionId") == sid and "objDistributionData" in doc, "fc114980d1ae: it holds the parameters of the session (got %s)" % reply.body[:120])
    plain = request("GET", url, fields=["Accept: application/json"])
    check(plain.status == 200 and plain.json() == doc, "17fb61d4b78e: a GET has no request body and its answer does not depend on what the test adds (Accept application/json)")
    request("DELETE", url)


def test_95f5e41bbca2_3ac497b39011_a5e43f529972_destroy_answers_204_and_removes_the_session(c):
    sid, _ = new_session(c)
    url = c.base + "/" + sid
    gone = request("DELETE", url)
    check(gone.status == 204 and gone.body == "", "95f5e41bbca2 3ac497b39011 a5e43f529972: a DELETE with no body deletes the session and is answered 204 No Content, with no body (got %d)" % gone.status)
    check(request("GET", url).status == 404, "a5e43f529972: the session was deleted")
    check(request("DELETE", url).status == 404, "3ac497b39011: and the same DELETE again is answered 404")


# --- the failures, the media types, the protocol ----------------------------------------------------------------------------------------------------

def test_9144436fc906_79530f8e1c05_b54858d70665_9adbb00caee1_a_failure_is_a_listed_status_with_a_ProblemDetails_and_a_cause(c):
    sid, _ = new_session(c)
    url = c.base + "/" + sid
    responses = SCHEMAS.doc["paths"]["/dist-sessions/{distSessionRef}"]
    patch_codes = set(responses["patch"]["responses"])
    get_codes = set(responses["get"]["responses"]) | {"406"}  # the 406 that table 5.2.7.1-1 of TS 29.500 makes mandatory for a GET, as the note of the table says
    failures = (("patch", "9144436fc906", patch_codes, patch(url, [{"op": "replace", "path": "/distSessionId", "value": "other"}]), 403),
                ("patch", "9144436fc906", patch_codes, request("PATCH", url, "{bad", PATCH_TYPE), 400),
                ("patch", "9144436fc906", patch_codes, request("PATCH", url, json.dumps([{"op": "replace", "path": "/mbr", "value": "1 Mbps"}]), "application/json"), 415),
                ("patch", "9144436fc906", patch_codes, patch(c.base + "/" + str(uuid.uuid4()), [{"op": "replace", "path": "/mbr", "value": "1 Mbps"}]), 404),
                ("get", "79530f8e1c05", get_codes, request("GET", c.base + "/" + str(uuid.uuid4())), 404),
                ("get", "79530f8e1c05", get_codes, request("GET", url, fields=["Accept: text/plain"]), 406))
    for method, row, codes, reply, status in failures:
        check(reply.status == status and str(reply.status) in codes, "%s: the failure of a %s with status %d is one of the codes that its table lists (got %d)" % (row, method.upper(), status, reply.status))
        problem_ok(reply, row + " b54858d70665 9adbb00caee1", with_cause=(status != 406))  # no application error is defined for a 406
    wrong_type = failures[2][3]
    check(PATCH_TYPE in wrong_type.headers.get("accept-patch", ""), "b54858d70665: the 415 for a PATCH has Accept-Patch (got %s)" % wrong_type.headers.get("accept-patch"))
    check(failures[0][3].cause() == "MODIFICATION_NOT_ALLOWED", "9144436fc906: the cause of a refused modification is MODIFICATION_NOT_ALLOWED (got %s)" % failures[0][3].cause())
    request("DELETE", url)


def test_f1c755dc8f51_92e166071fee_d64face12d35_8d3f49f2211b_996a662f9316_c920137dc608_the_API_is_JSON_over_HTTP2_as_the_annex_gives_it(c):
    sid = str(uuid.uuid4())
    created = request("POST", c.base, session_json(sid))
    read = request("GET", c.base + "/" + sid)
    for reply in (created, read):
        check("application/json" == reply.headers.get("content-type", "").split(";")[0] and reply.json() is not None, "f1c755dc8f51: a body of the API is JSON, signalled by the content type application/json (got %s)" % reply.headers.get("content-type"))
        check(reply.version == "2", "92e166071fee: and it is served over HTTP/2 (HTTP version %s)" % reply.version)
    check(not valid(created.json(), "CreateRspData", "response") and not valid(read.json(), "DistSession", "response"),
          "d64face12d35 996a662f9316: the data of the answers is the application data model that the OpenAPI file of the annex gives")
    capital = request("GET", c.base.replace("nmbstf-distsession", "nmbstf-distSession") + "/" + sid)
    check(capital.status == 400, "8d3f49f2211b: the annex takes precedence over the clause text, which writes the API name as nmbstf-distSession: the name of the annex is the one served, the other is refused 400 (got %d)" % capital.status)
    operations = {"Create": request("POST", c.base, session_json(str(uuid.uuid4()))).status, "Retrieve": read.status,
                  "Update": patch(c.base + "/" + sid, [{"op": "replace", "path": "/mbr", "value": "2 Mbps"}]).status, "Destroy": request("DELETE", c.base + "/" + sid).status}
    check(operations == {"Create": 201, "Retrieve": 200, "Update": 200, "Destroy": 204}, "c920137dc608: the operations of Table 5.2.1-1 that the API takes at this resource, Create, Update, Retrieve and Destroy, are all served (got %s)" % operations)


def main():
    c = Context()
    c.daemon = Daemon(sys.argv[1], prefix="mbstf-resources-")
    try:
        c.base = c.daemon.url
        for test in (test_c8b79e72f662_85574419eddd_9a6b6919397a_2586e1cb7ba9_21680475bfac_the_resources_and_methods_are_those_of_the_overview_table,
                     test_3b5f57654627_c04903654b4c_645e2ab95776_the_collection_resource_is_a_collection_that_takes_POST,
                     test_c251e93ffaff_826ef33f11cc_7cf611454f38_the_individual_resource_is_a_document_named_by_the_session_reference,
                     test_380a21fdebd9_0de4e615e85b_8b62fcd65204_c1f7d3959526_7ac349f81e8c_5e1cfbfe7fbc_create_answers_201_with_the_session_and_its_location,
                     test_9a6815678a49_4292a07d0c94_709ab79eb809_ae038ea51faf_b5154938aaee_update_answers_200_with_the_new_representation,
                     test_d2f3bf6b30b7_709ab79eb809_update_answers_204_with_no_content_when_the_consumer_prefers_it,
                     test_adf6627b59fa_9ce4dc35824e_04689b474aa0_17fb61d4b78e_fc114980d1ae_0fde835d36cd_retrieve_answers_200_with_the_session,
                     test_95f5e41bbca2_3ac497b39011_a5e43f529972_destroy_answers_204_and_removes_the_session,
                     test_9144436fc906_79530f8e1c05_b54858d70665_9adbb00caee1_a_failure_is_a_listed_status_with_a_ProblemDetails_and_a_cause,
                     test_f1c755dc8f51_92e166071fee_d64face12d35_8d3f49f2211b_996a662f9316_c920137dc608_the_API_is_JSON_over_HTTP2_as_the_annex_gives_it):
            test(c)
    finally:
        c.daemon.stop()
    return summary()


if __name__ == "__main__":
    sys.exit(main())
