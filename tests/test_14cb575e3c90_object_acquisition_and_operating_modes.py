#!/usr/bin/env python3
"""
Test of the operating modes of the Object Distribution Method and of the Object acquisition identifiers that each takes (cards 280 and 279). The test starts the real
open5gs-mbstfd, creates Distribution Sessions of the operating modes SINGLE, COLLECTION, CAROUSEL and STREAMING with the pull-based and the push-based object acquisition
method and sees which are accepted, and then has sessions pull from an origin that is a small HTTP server of the test, which records what the MBSTF asks of it.

Usage: test_14cb575e3c90_object_acquisition_and_operating_modes.py <path of open5gs-mbstfd>
"""
#
# TS 26.502 V19.6.0 clause 6.1: "- Single-shot object delivery."
# TS 26.502 V19.6.0 clause 6.1: "- Delivering a root object and its dependent objects as a collection, e.g. a web page and all the assets needed to render it."
# TS 26.502 V19.6.0 clause 6.1: "- Object carouselling for object delivery, including updates of objects."
# TS 26.502 V19.6.0 clause 6.1: "- Real-time object streaming, for example for regular-latency or low-latency streaming delivery. In the latter case, the objects distributed may be CMAF segments as defined by the 5G Media Streaming DASH Interoperability Point specified in clause 7.3.11 of TS 26.247 [10]."
# TS 26.502 V19.6.0 clause 4.5.10: "- When a pull-based object acquisition method is provisioned, the MBSTF shall poll for updates to the object manifest at this interval."
#
import http.server
import json
import os
import sys
import threading
import time
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mbstf_api_support import Daemon, check, request, summary, wait_until  # noqa: E402

PATCH_TYPE = "application/json-patch+json"
MANIFEST_TYPE = 'application/3gpp-mbs-object-manifest+json;version="Rel17"'


class Origin(http.server.ThreadingHTTPServer):
    """routes: path -> (content type, body, etag); requests: the paths and the request header fields that the MBSTF sent"""

    def __init__(self):
        self.routes = {}
        self.requests = []
        self.times = []
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                headers = {k.lower(): v for k, v in self.headers.items()}
                route = outer.routes.get(self.path)
                outer.requests.append((self.path, headers))
                outer.times.append(time.time())
                if route is None:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                content_type, body, etag = route[:3]
                cache_control = route[3] if len(route) > 3 else None
                if etag and headers.get("if-none-match") == etag:
                    self.send_response(304)
                    self.send_header("ETag", etag)
                    if cache_control:
                        self.send_header("Cache-Control", cache_control)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                data = body if isinstance(body, bytes) else body.encode()
                self.send_response(200)
                self.send_header("Content-Type", content_type)
                if etag:
                    self.send_header("ETag", etag)
                if cache_control:
                    self.send_header("Cache-Control", cache_control)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args):
                pass

        super().__init__(("127.0.0.1", 0), Handler)
        self.port = self.server_address[1]
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def count(self, path):
        return len([1 for p, _ in self.requests if p == path])


def distribution_data(mode, method, base, pull=None, push=None):
    data = {"objDistributionOperatingMode": mode, "objAcquisitionMethod": method}
    if base:
        data["objIngestBaseUrl"] = base
    if pull is not None:
        data["objAcquisitionIdsPull"] = pull
    if push is not None:
        data["objAcquisitionIdPush"] = push
    return data


def session(session_id, data, state="INACTIVE"):
    return json.dumps({"distSession": {
        "distSessionId": session_id, "distSessionState": state,
        "mbUpfTunAddr": {"ipv4Addr": "127.0.0.7", "portNumber": 5678}, "mbr": "10 Mbps",
        "upTrafficFlowInfo": {"transportSessionId": 1001, "srcIpAddr": {"ipv4Addr": "127.0.0.7"},
                              "destIpAddr": {"ipv4Addr": "232.0.0.1"}, "portNumber": 5000},
        "objDistributionData": data}})


def create(daemon, data):
    return request("POST", daemon.url, session(str(uuid.uuid4()), data))


def test_07b4007e779f_14cb575e3c90_a_single_shot_session_that_pulls_cites_one_or_more_urls(daemon):
    base = "http://origin.example/o/"
    one = create(daemon, distribution_data("SINGLE", "PULL", base, pull=["a.bin"]))
    check(one.status == 201, "07b4007e779f: a SINGLE session that pulls one object is created (got %d)" % one.status)
    several = create(daemon, distribution_data("SINGLE", "PULL", base, pull=["a.bin", "b.bin", "c.bin"]))
    check(several.status == 201, "14cb575e3c90: a SINGLE session that pulls a set of objects, cited as Object acquisition identifiers, is created (got %d)" % several.status)
    none = create(daemon, distribution_data("SINGLE", "PULL", base, pull=[]))
    check(none.status == 400, "14cb575e3c90: a SINGLE session that pulls and cites no URL is refused 400 (got %d)" % none.status)
    absent = create(daemon, distribution_data("SINGLE", "PULL", base))
    check(absent.status == 400 and absent.cause() in ("MANDATORY_IE_MISSING", "MANDATORY_IE_INCORRECT"), "14cb575e3c90: and so is one without the identifiers (got %d %s)" % (absent.status, absent.cause()))


def test_81190c772272_both_acquisition_methods_go_with_each_operating_mode(daemon):
    base = "http://origin.example/o/"
    check(create(daemon, distribution_data("SINGLE", "PUSH", None)).status == 201, "81190c772272: a SINGLE session with push-based acquisition is created")
    check(create(daemon, distribution_data("SINGLE", "PULL", base, pull=["a.bin"])).status == 201, "81190c772272: and one with pull-based acquisition")
    for mode in ("COLLECTION", "CAROUSEL", "STREAMING"):
        pulled = create(daemon, distribution_data(mode, "PULL", base, pull=["manifest.json"]))
        pushed = create(daemon, distribution_data(mode, "PUSH", None, push="manifest.json"))
        check(pulled.status == 201, "81190c772272: a %s session with pull-based acquisition is created (got %d)" % (mode, pulled.status))
        check(pushed.status == 201, "81190c772272: a %s session with push-based acquisition is created (got %d)" % (mode, pushed.status))


def test_3bcd4eec49ed_fb73878e5891_a_manifest_mode_cites_a_single_manifest(daemon):
    base = "http://origin.example/o/"
    for mode in ("COLLECTION", "CAROUSEL", "STREAMING"):
        two = create(daemon, distribution_data(mode, "PULL", base, pull=["m1.json", "m2.json"]))
        check(two.status == 400, "3bcd4eec49ed: a %s session that pulls cites a single manifest URL, two are refused 400 (got %d)" % (mode, two.status))
        none = create(daemon, distribution_data(mode, "PULL", base, pull=[]))
        check(none.status == 400, "3bcd4eec49ed: and none is refused 400 (got %d)" % none.status)
        no_id = create(daemon, distribution_data(mode, "PUSH", None))
        check(no_id.status == 400, "3bcd4eec49ed fb73878e5891: a %s session with push-based acquisition cites the identifier of the manifest that is pushed, without it it is refused 400 (got %d)" % (mode, no_id.status))
        with_list = create(daemon, distribution_data(mode, "PUSH", base, pull=["a.bin", "b.bin"], push="manifest.json"))
        check(with_list.status == 400, "fb73878e5891: with push-based acquisition only the manifest is pushed, so a list of objects to pull is refused 400 (got %d)" % with_list.status)


def test_8e1ca725695c_the_segment_stream_has_one_entry_point_so_the_entry_points_are_equivalent(daemon):
    base = "http://origin.example/o/"
    two = create(daemon, distribution_data("STREAMING", "PULL", base, pull=["master.m3u8", "manifest.mpd"]))
    check(two.status == 400, "8e1ca725695c: two Application Service Entry Points, which could be for presentations that are not equivalent, are refused 400, the MBSTF takes exactly one (got %d)" % two.status)
    one = create(daemon, distribution_data("STREAMING", "PULL", base, pull=["master.m3u8"]))
    check(one.status == 201, "8e1ca725695c: one entry point is taken (got %d)" % one.status)


def activate(daemon, data, origin):
    sid = str(uuid.uuid4())
    created = request("POST", daemon.url, session(sid, data))
    check(created.status == 201, "a session is created (got %d)" % created.status)
    reply = request("PATCH", daemon.url + "/" + sid, json.dumps([{"op": "replace", "path": "/distSessionState", "value": "ACTIVE"}]), PATCH_TYPE)
    check(reply.status == 200, "and taken to ACTIVE (got %d)" % reply.status)
    return sid


def test_07b4007e779f_a_single_shot_session_distributes_each_object_once(daemon, origin):
    origin.routes["/single/a.bin"] = ("application/octet-stream", b"a" * 2000, '"a1"')
    origin.routes["/single/b.bin"] = ("application/octet-stream", b"b" * 2000, '"b1"')
    sid = activate(daemon, distribution_data("SINGLE", "PULL", "http://127.0.0.1:%d/single/" % origin.port, pull=["a.bin", "b.bin"]), origin)
    check(wait_until(lambda: origin.count("/single/a.bin") >= 1 and origin.count("/single/b.bin") >= 1, 20), "07b4007e779f: the MBSTF pulls each of the objects that the session cites")
    time.sleep(4)
    check(origin.count("/single/a.bin") == 1 and origin.count("/single/b.bin") == 1, "07b4007e779f: and each only once, as an object that is distributed once is not fetched again (got %d and %d)" % (origin.count("/single/a.bin"), origin.count("/single/b.bin")))
    request("DELETE", daemon.url + "/" + sid)


def test_cdef1eaf24da_a_collection_pulls_the_manifest_and_every_object_it_lists_once(daemon, origin):
    manifest = json.dumps({"objects": [{"locator": "http://127.0.0.1:%d/coll/index.html" % origin.port}, {"locator": "http://127.0.0.1:%d/coll/style.css" % origin.port},
                                       {"locator": "http://127.0.0.1:%d/coll/logo.png" % origin.port}]})
    origin.routes["/coll/manifest.json"] = (MANIFEST_TYPE, manifest, '"m1"')
    for name in ("index.html", "style.css", "logo.png"):
        origin.routes["/coll/" + name] = ("application/octet-stream", name.encode() * 100, '"%s"' % name)
    sid = activate(daemon, distribution_data("COLLECTION", "PULL", "http://127.0.0.1:%d/coll/" % origin.port, pull=["manifest.json"]), origin)
    check(wait_until(lambda: all(origin.count("/coll/" + n) >= 1 for n in ("manifest.json", "index.html", "style.css", "logo.png")), 20),
          "cdef1eaf24da: the MBSTF pulls the object manifest and the root object and the dependent objects that it lists")
    time.sleep(4)
    check(all(origin.count("/coll/" + n) == 1 for n in ("index.html", "style.css", "logo.png")), "cdef1eaf24da: and each object of the collection once (got %s)" % {n: origin.count("/coll/" + n) for n in ("index.html", "style.css", "logo.png")})
    request("DELETE", daemon.url + "/" + sid)


def main():
    origin = Origin()
    daemon = Daemon(sys.argv[1], prefix="mbstf-acquisition-")
    try:
        test_07b4007e779f_14cb575e3c90_a_single_shot_session_that_pulls_cites_one_or_more_urls(daemon)
        test_81190c772272_both_acquisition_methods_go_with_each_operating_mode(daemon)
        test_3bcd4eec49ed_fb73878e5891_a_manifest_mode_cites_a_single_manifest(daemon)
        test_8e1ca725695c_the_segment_stream_has_one_entry_point_so_the_entry_points_are_equivalent(daemon)
        test_07b4007e779f_a_single_shot_session_distributes_each_object_once(daemon, origin)
        test_cdef1eaf24da_a_collection_pulls_the_manifest_and_every_object_it_lists_once(daemon, origin)
    finally:
        daemon.stop()
        origin.shutdown()
    return summary()


if __name__ == "__main__":
    sys.exit(main())
