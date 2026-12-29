#!/usr/bin/env python3
"""
Test that an Update of a Distribution Session needs at least one PatchItem (row 31ca676d1d8f of card 634). The array(PatchItem) of the PATCH request has the cardinality 1..N in
table 6.1.3.3.3.1-2 and minItems 1 in the pinned OpenAPI file of TS 29.581 V19.3.0, and the body is an array: the test sends the real open5gs-mbstfd a PATCH with an empty array and a
PATCH with one PatchItem that is not in an array, and sees that both are refused 400 with a ProblemDetails, and that a PATCH with one PatchItem in an array is still served.

Usage: test_31ca676d1d8f_patch_with_no_patch_item.py <path of open5gs-mbstfd>
"""
#
# TS 29.581 V19.3.0 Table 6.1.3.3.3.1-2: "array(PatchItem) | M | 1..N | List of changes to be made to the MBS session resource, according to the JSON PATCH format specified in IETF RFC 6902 [16]."
# TS 29.581 V19.3.0 clause 6.1.3.3.3.1: "This method shall support the request data structures specified in table 6.1.3.3.3.1-2 and the response data structures and response codes specified in table 6.1.3.3.3.1-3."
# TS 29.581 V19.3.0 clause 5.2.2.3.1: “2c. On failure, one of the HTTP status code listed in Table 6.1.3.3.3.1-3 shall be returned. The message body shall contain a ProblemDetails structure with the "cause" attribute set to one of the application errors listed in Table 6.1.3.3.3.1-3.”
#
import os
import sys
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mbstf_api_support import (OPENAPI_29581, Daemon, Schemas, check, request, summary)  # noqa: E402
from test_01d10bdcc98b_status_subscription_api import patch  # noqa: E402
from test_14cb575e3c90_object_acquisition_and_operating_modes import distribution_data, session  # noqa: E402


def test_31ca676d1d8f_a_patch_with_no_PatchItem_in_an_array_is_refused(daemon):
    sid = str(uuid.uuid4())
    created = request("POST", daemon.url, session(sid, distribution_data("SINGLE", "PUSH", None)))
    check(created.status == 201, "a session is created for the case (got %d)" % created.status)
    url = daemon.url + "/" + sid
    minimum = Schemas(OPENAPI_29581).doc["paths"]["/dist-sessions/{distSessionRef}"]["patch"]["requestBody"]["content"]["application/json-patch+json"]["schema"].get("minItems")
    check(minimum == 1, "31ca676d1d8f: the pinned OpenAPI file gives the array of the PATCH request the minimum of one item (got %s)" % minimum)
    empty = patch(url, [])
    check(empty.status == 400, "31ca676d1d8f: a PATCH with an empty array, which has no PatchItem, is refused 400 (got %d)" % empty.status)
    check("application/problem+json" in empty.headers.get("content-type", "") and isinstance(empty.cause(), str), "31ca676d1d8f: with a ProblemDetails that has a cause (got %s %s)" % (empty.headers.get("content-type"), empty.cause()))
    single = patch(url, {"op": "replace", "path": "/mbr", "value": "1 Mbps"})
    check(single.status == 400, "31ca676d1d8f: a PatchItem that is not in an array is refused 400 (got %d)" % single.status)
    one = patch(url, [{"op": "replace", "path": "/mbr", "value": "1 Mbps"}])
    check(one.status == 200, "31ca676d1d8f: a PATCH with one PatchItem in an array is served (got %d)" % one.status)
    request("DELETE", url)


def main():
    daemon = Daemon(sys.argv[1], prefix="mbstf-patchitem-")
    try:
        test_31ca676d1d8f_a_patch_with_no_PatchItem_in_an_array_is_refused(daemon)
    finally:
        daemon.stop()
    return summary()


if __name__ == "__main__":
    sys.exit(main())
