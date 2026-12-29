#!/usr/bin/env python3
"""
Test of how the MBSTF identifies itself to HTTP peers (cards 343 and 451): the Server response header of its Nmbstf-distsession API and the User-Agent request
header of its pull ingest of objects. The test starts the real open5gs-mbstfd, reads the Server header of the answers of the API, and has it pull from an
origin that is a small HTTP server of the test, which records the request header fields that it gets.

Usage: test_27d9a494eadf_server_and_user_agent_identification.py <path of open5gs-mbstfd>
"""
#
# TS 26.517 V19.3.0 clause 8.2.3.2.3: "When ingesting content using the pull-based object acquisition method (see table 4.5.6-2 of TS 26.502 [6]), the MBSTF shall identify itself to the MBS Application Provider (AF/AS) at reference point Nmb8 and to the MBS AF at reference point MBS-11 using a User-Agent request header field that complies with the general provisions specified in clause 8.2.3.2.1. The product identifier token shall be set to the value MBSTF."
# TS 26.517 V19.3.0 clause 8.2.3.2.1: “The optional product-version suffix shall be present and should indicate the version number of the present document (without the leading "V") with which the client implementation complies and shall, at minimum, indicate the 3GPP release number with which the implementation complies.”
# TS 26.517 V19.3.0 clause 8.2.3.2.1: "EXAMPLE 1: MBSTF/17.4.0 (build2114) libhttp/1.23.2"
# TS 26.517 V19.3.0 clause 8.2.3.3.1: "The server type and host name shall be separated by a single hyphen ('-') character."
# TS 26.517 V19.3.0 clause 8.2.3.3.1: "EXAMPLE 1: MBSTF-vm10665.mno.net/17.4.0 (api=1.0.0) libsbi/2.1 libnf/1.2"
# TS 26.517 V19.3.0 clause 8.2.3.3.3: "When responding to Nmbstf service operations made by the MBSF at reference point Nmb2, the MBSTF's Server response header is set as specified in clause 6.1.2.2.1 of TS 29.581 [18]."
# TS 29.581 V19.3.0 clause 6.1.2.1: "HTTP/2 shall be transported as specified in clause 5.3 of 3GPP TS 29.500 [4]."
#
import http.server
import json
import os
import re
import socket
import sys
import threading
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mbstf_api_support import Daemon, check, request, summary, wait_until  # noqa: E402

RELEASE = "19"


class Origin(http.server.ThreadingHTTPServer):
    def __init__(self):
        self.requests = []
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                outer.requests.append({k.lower(): v for k, v in self.headers.items()} | {"_path": self.path})
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args):
                pass

        super().__init__(("127.0.0.1", 0), Handler)
        self.port = self.server_address[1]
        threading.Thread(target=self.serve_forever, daemon=True).start()


def session(session_id, state, origin_port):
    return json.dumps({"distSession": {
        "distSessionId": session_id, "distSessionState": state,
        "mbUpfTunAddr": {"ipv4Addr": "127.0.0.7", "portNumber": 5678}, "mbr": "10 Mbps",
        "upTrafficFlowInfo": {"transportSessionId": 1001, "srcIpAddr": {"ipv4Addr": "127.0.0.7"},
                              "destIpAddr": {"ipv4Addr": "232.0.0.1"}, "portNumber": 5000},
        "objDistributionData": {"objDistributionOperatingMode": "STREAMING", "objAcquisitionMethod": "PULL",
                                "objIngestBaseUrl": "http://127.0.0.1:%d/live/" % origin_port, "objAcquisitionIdsPull": ["master.m3u8"]}}})


def test_27d9a494eadf_6f55b5106f86_c5c3880e5184_77d3ac35b19b_e1d9c5b3149a_the_server_header_of_each_answer_of_the_API(daemon):
    sid = str(uuid.uuid4())
    answers = {
        "201 create": request("POST", daemon.url, session(sid, "INACTIVE", 9)),
        "200 read": request("GET", daemon.url + "/" + sid),
        "404 unknown session": request("GET", daemon.url + "/" + str(uuid.uuid4())),
        "400 not JSON": request("POST", daemon.url, "{"),
        "415 wrong type": request("POST", daemon.url, "x", "text/plain"),
        "204 destroy": request("DELETE", daemon.url + "/" + sid),
    }
    for what, reply in answers.items():
        server = reply.headers.get("server", "")
        check(bool(server), "e1d9c5b3149a: the %s answer has a Server response header (status %d)" % (what, reply.status))
        product = server.split(" ")[0]
        type_and_host, _, version = product.rpartition("/")
        kind, hyphen, name = type_and_host.partition("-")
        check(kind == "MBSTF", "27d9a494eadf: the product identifier token of the %s answer is of the type MBSTF (got %s)" % (what, product))
        check(hyphen == "-" and name != "" and not name.startswith("-"), "c5c3880e5184: the type and the host name are separated by a single hyphen (got %s)" % product)
        check(name == "localhost", "c5c3880e5184: and what follows the hyphen is the host name of the SBI server of the MBSTF, which the configuration gives as the address 127.0.0.1 (got %s)" % name)
        check(version.split(".")[0] == RELEASE, "6f55b5106f86: the product-version suffix of the %s answer is present and gives the 3GPP release number %s (got %s)" % (what, RELEASE, version))
    server = answers["201 create"].headers.get("server", "")
    check(re.match(r"^MBSTF-\S+/%s( .*)?$" % RELEASE, server) is not None, "77d3ac35b19b: the Server header has the shape of the example of the clause: MBSTF-host/release followed by comments and products (got %s)" % server)


def test_7927b28315d2_the_Nmbstf_operations_are_served_over_HTTP2(daemon):
    reply = request("GET", daemon.url + "/" + str(uuid.uuid4()))
    check(reply.version == "2", "7927b28315d2: an Nmbstf-distsession operation is answered over HTTP/2 (HTTP version %s)" % reply.version)


def test_7bc84afba684_881d67f1277b_eb5e1b0e9938_3508817d8baf_the_pull_ingest_identifies_itself_with_a_User_Agent(daemon, origin):
    sid = str(uuid.uuid4())
    created = request("POST", daemon.url, session(sid, "INACTIVE", origin.port))
    check(created.status == 201, "a segment stream that pulls from the origin is created (got %d)" % created.status)
    request("PATCH", daemon.url + "/" + sid, json.dumps([{"op": "replace", "path": "/distSessionState", "value": "ACTIVE"}]), "application/json-patch+json")
    check(wait_until(lambda: len(origin.requests) > 0, 20), "the MBSTF pulls the object from the origin")
    got = origin.requests[0] if origin.requests else {}
    agent = got.get("user-agent", "")
    check(bool(agent), "eb5e1b0e9938: the request to the origin has a User-Agent request header field")
    check(agent.split(" ")[0].split("/")[0] == "MBSTF", "7bc84afba684: the product identifier token of the User-Agent is MBSTF (got %s)" % agent)
    check(agent.split(" ")[0].partition("/")[2].split(".")[0] == RELEASE, "881d67f1277b: the product-version suffix is present and gives the 3GPP release number %s (got %s)" % (RELEASE, agent))
    check(re.match(r"^MBSTF/%s( \S+/\S+)+" % RELEASE, agent) is not None, "3508817d8baf: the User-Agent has the shape of the example of the clause: the product identifier with the release, then a vendor product identifier (got %s)" % agent)
    check("upgrade" in got and "h2c" in got.get("upgrade", ""), "7927b28315d2: the pull of an object asks for HTTP/2 (an upgrade to h2c is requested, got %s)" % got.get("upgrade"))
    request("DELETE", daemon.url + "/" + sid)


def main():
    origin = Origin()
    daemon = Daemon(sys.argv[1], prefix="mbstf-identity-")
    try:
        test_27d9a494eadf_6f55b5106f86_c5c3880e5184_77d3ac35b19b_e1d9c5b3149a_the_server_header_of_each_answer_of_the_API(daemon)
        test_7927b28315d2_the_Nmbstf_operations_are_served_over_HTTP2(daemon)
        test_7bc84afba684_881d67f1277b_eb5e1b0e9938_3508817d8baf_the_pull_ingest_identifies_itself_with_a_User_Agent(daemon, origin)
    finally:
        daemon.stop()
        origin.shutdown()
    return summary()


if __name__ == "__main__":
    sys.exit(main())
