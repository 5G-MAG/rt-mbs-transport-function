#!/usr/bin/env python3
"""
Test the MBS AS of the MBSTF as the HTTP server that serves the objects of a Distribution Session while the session is running (rows d31321703d73, 4a479061518e, fe3819e29505,
6cb3def1604d, 7c3e5f6d95d6, 92bc8004d85c, 0e14b8557648 and b55937098082 of the cards 481, 663 and 687). The test runs the real open5gs-mbstfd with the mbstf.mbsAs listener, takes a
session with push-based acquisition to ACTIVE, publishes one object to its ingest server, and asks the MBS AS for the object over HTTP/1.1 at /<session id>/<object name>, as the
MBSTF Client does when it repairs: the object is there while the session is still ACTIVE, a whole-object GET, a partial GET with one range and with several, the If-Match and If-Range
conditions, HEAD, an object that is not held and a method that is not served are answered as the clauses give, and each answer names the server in the Server header with the product
identifier token MBSAS, the host name and the release number.

Usage: test_d31321703d73_mbs_as_serves_the_objects_of_a_running_session.py <path of open5gs-mbstfd>
"""
#
# TS 26.517 V19.3.0 clause 6.2.4.1: "- An MBS AS instance assigned to each active MBS User Service Session shall host all objects transmitted on its MBS Distribution Session(s) at the network location location."
# TS 26.517 V19.3.0 clause 10.2.3: "An MBS AS shall be an HTTP server that complies with the general provisions in clause 8.2 and 8.3 of the present document and shall respond to all requests as specified in clause 10.2.2.4."
# TS 26.517 V19.3.0 clause 10.3.4: "An MBS AS shall be an HTTP server that complies with the general provisions in clause 8.2 and 8.3 of the present document and shall respond to all requests as specified in clause 10.3.3."
# TS 26.517 V19.3.0 clause 10.3.4: "When used for in-session repair, the MBS AS shall follow the requirements and recommendations of the object repair server defined in clause 6.2.4.3."
# TS 26.517 V19.3.0 clause 10.2.2.4: "1. If the requested range is the entire object, i.e. M = 1, Range[0].start = 0 and Range[0].end = F, with F the value of the content length, then the HTTP GET method shall be used."
# TS 26.517 V19.3.0 clause 10.2.2.4: "2. If the requested range is only a subset of the object, a HTTP partial GET request shall be used with the Range request header (as specified in clause 14.1.2 of RFC 9110 [19]) present."
# TS 26.517 V19.3.0 clause 10.2.2.4: "- If M >1, the MBSTF Client shall include multiple byte range requests within a single partial GET request. In particular, the MBSTF Client shall include as many byte ranges as possible in a single HTTP request message without exceeding 2048 bytes for all request headers. If this length is exceeded, the request shall be split into as few requests as possible without any of those exceeding the 2048-byte limit."
# TS 26.517 V19.3.0 clause 10.2.2.4: "3. If the entity tag is available to the MBSTF Client for the damaged object, it shall be used as the entity tag value in the If-Match or If-Range header of a conditional byte-range file request."
# TS 26.517 V19.3.0 clause 10.2.2.4: "NOTE 1: The nominal objective of the MBSTF Client using the If-Match header is to receive the requested range(s) of the HTTP resource representation associated with the entity tag, or no repair data if the request cannot be satisfied by the MBS AS."
# TS 26.517 V19.3.0 clause 10.2.2.4: "NOTE 2 The nominal objective of the MBSTF Client using the If-Range header is to receive the latest version of the entire HTTP resource representation in case the version associated with the entity tag that was transmitted in the MBS User Service Session and partially received by the MBSTF Client is no longer available on the MBS AS."
# TS 26.517 V19.3.0 clause 8.2.3.3.5: "The MBS AS shall identify itself to the MBSTF Client at reference point MBS-4-UC using a Server response header field that complies with the general provisions specified in clause 8.2.3.3.1. The product identifier token shall be set to the value MBSAS."
# TS 26.517 V19.3.0 clause 8.2.3.3.1: "When one of the MBS User Services functions defined in TS 26.502 [6] responds to an HTTP request, it shall identify itself to the requesting client using a Server response header (see clause 10.2.4 of RFC 9110 [19]) that includes a product identifier indicating the type and host name of the responding server in its token element. The server type and host name shall be separated by a single hyphen ('-') character."
#
import http.client
import os
import re
import socket
import sys
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mbstf_api_support import (Daemon, check, free_port, request, summary, wait_until)  # noqa: E402
from test_01d10bdcc98b_status_subscription_api import patch  # noqa: E402
from test_14cb575e3c90_object_acquisition_and_operating_modes import MANIFEST_TYPE, Origin, distribution_data, session  # noqa: E402

OBJECT = bytes(range(256)) * 4


def ask(port, method, path, headers=None):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        connection.request(method, path, headers=headers or {})
        reply = connection.getresponse()
        body = reply.read()
        return reply.status, {k.lower(): v for k, v in reply.getheaders()}, body
    finally:
        connection.close()


def test_d31321703d73_4a479061518e_fe3819e29505_6cb3def1604d_7c3e5f6d95d6_92bc8004d85c_0e14b8557648_b55937098082_the_mbs_as_serves_the_objects_of_a_running_session(daemon, as_port):
    answers = []

    def get(method, path, headers=None):
        status, header, body = ask(as_port, method, path, headers)
        answers.append((method, path, status, header))
        return status, header, body

    origin = Origin()
    origin.routes["/car/manifest.json"] = (MANIFEST_TYPE, '{"objects": [{"locator": "http://127.0.0.1:%d/car/repair.bin"}]}' % origin.port, '"m1"')
    origin.routes["/car/repair.bin"] = ("application/octet-stream", OBJECT, '"v1"')
    sid = str(uuid.uuid4())
    created = request("POST", daemon.url, session(sid, distribution_data("CAROUSEL", "PULL", "http://127.0.0.1:%d/car/" % origin.port, pull=["manifest.json"])))
    check(created.status == 201, "a CAROUSEL session with pull-based acquisition of one object is created (got %d)" % created.status)
    path = "/%s/car/repair.bin" % sid
    check(get("HEAD", path)[0] == 404, "4a479061518e: the MBS AS holds nothing of the session before an object has been ingested")
    check(patch(daemon.url + "/" + sid, [{"op": "replace", "path": "/distSessionState", "value": "ACTIVE"}]).status == 200, "the session is taken to ACTIVE")
    hosted = wait_until(lambda: get("HEAD", path)[0] == 200, 15)
    state = request("GET", daemon.url + "/" + sid).json()["distSessionState"]
    check(hosted and state == "ACTIVE", "4a479061518e d31321703d73 fe3819e29505: the MBS AS hosts the object at /<session id>/<location> while the session is still ACTIVE, which is the in-session repair (got %s, state %s)" % (hosted, state))

    status, header, body = get("GET", path)
    etag = header.get("etag")
    check(status == 200 and body == OBJECT, "6cb3def1604d 7c3e5f6d95d6 92bc8004d85c: a GET of the whole object is answered with the object (got %d, %d bytes)" % (status, len(body)))
    check(etag == '"v1"' and header.get("content-length") == "1024" and header.get("content-type") == "application/octet-stream", "and with its entity tag, its length and its media type (got %s)" % header)
    status, header, body = get("HEAD", path)
    check(status == 200 and body == b"" and header.get("content-length") == "1024" and header.get("etag") == etag, "7c3e5f6d95d6: a HEAD is answered with the header fields and no body")

    status, header, body = get("GET", path, {"Range": "bytes=100-199"})
    check(status == 206 and body == OBJECT[100:200] and header.get("content-range") == "bytes 100-199/1024", "6cb3def1604d: a partial GET with one range is answered 206 with that range (got %d %s)" % (status, header.get("content-range")))
    status, header, body = get("GET", path, {"Range": "bytes=0-9,500-519"})
    boundary = re.search(r"boundary=(\S+)", header.get("content-type", ""))
    parts = body.split(("--" + boundary.group(1)).encode())[1:-1] if boundary else []
    check(status == 206 and header.get("content-type", "").startswith("multipart/byteranges") and len(parts) == 2 and OBJECT[0:10] in parts[0] and OBJECT[500:520] in parts[1] and b"bytes 500-519/1024" in parts[1],
          "6cb3def1604d: a partial GET with several byte ranges is answered 206 with a multipart/byteranges body of the two ranges (got %d %s, %d parts)" % (status, header.get("content-type"), len(parts)))

    status, header, body = get("GET", path, {"If-Match": etag, "Range": "bytes=10-19"})
    check(status == 206 and body == OBJECT[10:20], "92bc8004d85c: a ranged GET with the entity tag in If-Match gets the range of the representation that has the tag (got %d)" % status)
    status, header, body = get("GET", path, {"If-Match": '"not-the-tag"', "Range": "bytes=10-19"})
    check(status == 412 and body == b"", "92bc8004d85c: with another entity tag it gets no repair data, which is 412 (got %d, %d bytes)" % (status, len(body)))
    status, header, body = get("GET", path, {"If-Range": etag, "Range": "bytes=10-19"})
    check(status == 206 and body == OBJECT[10:20], "6cb3def1604d: a ranged GET with the entity tag in If-Range gets the range (got %d)" % status)
    status, header, body = get("GET", path, {"If-Range": '"not-the-tag"', "Range": "bytes=10-19"})
    check(status == 200 and body == OBJECT, "6cb3def1604d: with another entity tag in If-Range it gets the whole representation, the latest version (got %d, %d bytes)" % (status, len(body)))

    check(get("GET", "/%s/absent.bin" % sid)[0] == 404, "7c3e5f6d95d6: an object that the MBS AS does not hold is 404")
    status, header, _ = get("POST", path)
    check(status == 405 and "GET" in header.get("allow", ""), "7c3e5f6d95d6: a method other than GET and HEAD is 405 with the Allow header field (got %d %s)" % (status, header.get("allow")))

    host = re.sub(r"[^A-Za-z0-9._-]", "-", socket.gethostname())
    servers = [(m, p, s, h.get("server")) for m, p, s, h in answers]
    check(len(servers) >= 12 and all(v and re.fullmatch(r"MBSAS-%s/19( .*)?" % re.escape(host), v) for _, _, _, v in servers),
          "0e14b8557648 b55937098082: every answer, whatever its status, has the Server header field with the product identifier MBSAS-<host name>/19: type, a single hyphen, the host name, the release number (got %s)" % sorted({v for _, _, _, v in servers if v}))
    check({s for _, _, s, _ in servers} >= {200, 206, 404, 405, 412}, "0e14b8557648: and that holds for the answers of each of these statuses (got %s)" % sorted({s for _, _, s, _ in servers}))
    request("DELETE", daemon.url + "/" + sid)
    origin.shutdown()


def main():
    as_port = free_port()
    daemon = Daemon(sys.argv[1], settings="  mbsAs:\n    - addr: 127.0.0.1\n      port: %d\n" % as_port, prefix="mbstf-mbsas-")
    try:
        test_d31321703d73_4a479061518e_fe3819e29505_6cb3def1604d_7c3e5f6d95d6_92bc8004d85c_0e14b8557648_b55937098082_the_mbs_as_serves_the_objects_of_a_running_session(daemon, as_port)
    finally:
        daemon.stop()
    return summary()


if __name__ == "__main__":
    sys.exit(main())
