#!/usr/bin/env python3
"""
Test what the MBSTF does for the service requirements of TS 22.261 that are met in the content ingest and distribution of a Distribution Session (rows 11e068ea95bb, 195fe9b4e044,
8169cf2fb901 and 9d2923aeb524 of the cards 503 and 519). The test runs the real open5gs-mbstfd with the mbstf.mbsAs listener and local origins, and sees from the requests that
reach the origins and from what the MBS AS holds for the session what the MBSTF has ingested and distributes: one session that carries objects of different media types, a DASH
presentation with two quality levels of one video of which both are pulled in the same session at the same time, and objects that a content caching application sends with the Age
and the Cache-Control that a cache gives, of which the one that is fresh is not asked for again and the one that is not is revalidated and delivered.

Usage: test_11e068ea95bb_diverse_content_quality_levels_and_cached_content.py <path of open5gs-mbstfd>
"""
#
# TS 22.261 V19.15.0 clause 6.41.2.10: "The operator of a hosting network shall support a mechanism allowing different service providers of localized services to disseminate their services and content over broadcast/multicast transport. This mechanism should also provide means to include diverse content in the same transmission, e.g., to include advertisements with other content, or to include multiple content in the same media delivered to the user."
# TS 22.261 V19.15.0 clause 6.13.2: "The 5G network shall allow the operator to configure and broadcast multiple quality levels (i.e. video resolutions) of broadcast/multicast content for the same user service in a stand-alone 3GPP based broadcast/multicast system."
# TS 22.261 V19.15.0 clause 6.13.2: "The 5G network shall support parallel transfer of multiple quality levels (i.e. video resolutions) of broadcast/multicast content for the same user service to the same UE taking into account e.g. UE capability, radio characteristics, application information."
# TS 22.261 V19.15.0 clause 6.6.2: "The 5G system shall support delivery of cached content from a content caching application via the broadcast/multicast service."
#
import datetime
import http.client
import http.server
import json
import os
import sys
import threading
import time
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mbstf_api_support import (Daemon, check, free_port, request, summary, wait_until)  # noqa: E402
from test_01d10bdcc98b_status_subscription_api import patch  # noqa: E402
from test_14cb575e3c90_object_acquisition_and_operating_modes import MANIFEST_TYPE, Origin, distribution_data, session  # noqa: E402

ACTIVE = [{"op": "replace", "path": "/distSessionState", "value": "ACTIVE"}]


def ask(port, method, path):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        connection.request(method, path)
        reply = connection.getresponse()
        body = reply.read()
        return reply.status, {k.lower(): v for k, v in reply.getheaders()}, body
    finally:
        connection.close()


class CacheOrigin(http.server.ThreadingHTTPServer):
    """A content caching application: its answers carry the Age and the Cache-Control that a cache gives. routes: path -> (media type, body, entity tag, header fields)"""

    def __init__(self):
        self.routes = {}
        self.requests = []
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                headers = {k.lower(): v for k, v in self.headers.items()}
                outer.requests.append((self.path, headers, time.time()))
                route = outer.routes.get(self.path)
                if route is None:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                content_type, body, etag, fields = route
                self.send_response(304 if headers.get("if-none-match") == etag else 200)
                self.send_header("ETag", etag)
                for name, value in fields.items():
                    self.send_header(name, value)
                if headers.get("if-none-match") == etag:
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        super().__init__(("127.0.0.1", 0), Handler)
        self.port = self.server_address[1]
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def count(self, path):
        return len([1 for p, _, _ in self.requests if p == path])


def activate(daemon, sid):
    check(patch(daemon.url + "/" + sid, ACTIVE).status == 200, "the session is taken to ACTIVE")


def test_11e068ea95bb_one_session_carries_content_of_different_media_types(daemon, as_port):
    origin = Origin()
    try:
        files = {"main.mp4": ("video/mp4", b"m" * 3000), "advert.jpg": ("image/jpeg", b"j" * 700), "offer.html": ("text/html", b"<html>offer</html>")}
        manifest = {"objects": [{"locator": "http://127.0.0.1:%d/car/%s" % (origin.port, name)} for name in files]}
        origin.routes["/car/manifest.json"] = (MANIFEST_TYPE, json.dumps(manifest), '"m1"')
        for name, (media_type, body) in files.items():
            origin.routes["/car/" + name] = (media_type, body, '"%s"' % name)
        sid = str(uuid.uuid4())
        created = request("POST", daemon.url, session(sid, distribution_data("CAROUSEL", "PULL", "http://127.0.0.1:%d/car/" % origin.port, pull=["manifest.json"])))
        check(created.status == 201, "a CAROUSEL session whose manifest lists a video, an advertisement image and a page is created (got %d)" % created.status)
        activate(daemon, sid)
        got = {}
        wait_until(lambda: all(ask(as_port, "HEAD", "/%s/car/%s" % (sid, name))[0] == 200 for name in files), 15)
        for name, (media_type, body) in files.items():
            status, header, data = ask(as_port, "GET", "/%s/car/%s" % (sid, name))
            got[name] = (status, header.get("content-type"), data == body)
        check(all(v == (200, files[n][0], True) for n, v in got.items()),
              "11e068ea95bb: the objects of different media types are all ingested into the one Distribution Session, each is held for it with its own media type and octets (got %s)" % got)
        check(all(origin.count("/car/" + name) == 1 for name in files), "11e068ea95bb: and each is acquired once from the origin")
        request("DELETE", daemon.url + "/" + sid)
    finally:
        origin.shutdown()


def dash_mpd(base):
    started = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=40)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return ('<?xml version="1.0" encoding="UTF-8"?>\n<MPD xmlns="urn:mpeg:dash:schema:mpd:2011" type="dynamic" availabilityStartTime="%s" publishTime="%s" timeShiftBufferDepth="PT30S" maxSegmentDuration="PT2S" '
            'minBufferTime="PT2S" profiles="urn:mpeg:dash:profile:isoff-live:2011">\n  <BaseURL>%s</BaseURL>\n  <Period id="1" start="PT0S">\n    <AdaptationSet contentType="video" mimeType="video/mp4" segmentAlignment="true">\n'
            '      <SegmentTemplate timescale="1000" duration="2000" startNumber="1" initialization="$RepresentationID$/init.mp4" media="$RepresentationID$/seg$Number$.m4s"/>\n'
            '      <Representation id="v1" bandwidth="5000000" width="1920" height="1080" codecs="avc1.640028"/>\n'
            '      <Representation id="v2" bandwidth="1200000" width="960" height="540" codecs="avc1.4d401f"/>\n    </AdaptationSet>\n  </Period>\n</MPD>\n') % (started, started, base)


def test_195fe9b4e044_8169cf2fb901_the_quality_levels_of_one_service_are_pulled_and_held_together(daemon, as_port):
    origin = Origin()
    try:
        base = "http://127.0.0.1:%d/live/" % origin.port
        origin.routes["/live/live.mpd"] = ("application/dash+xml", dash_mpd(base), '"mpd1"')
        for rep in ("v1", "v2"):
            origin.routes["/live/%s/init.mp4" % rep] = ("video/mp4", b"i" * 100, None)
            for number in range(1, 80):
                origin.routes["/live/%s/seg%d.m4s" % (rep, number)] = ("video/mp4", rep.encode() * 500, None)
        sid = str(uuid.uuid4())
        doc = {"distSession": {"distSessionId": sid, "distSessionState": "INACTIVE", "mbUpfTunAddr": {"ipv4Addr": "127.0.0.7", "portNumber": 5678}, "mbr": "10 Mbps",
                               "upTrafficFlowInfo": {"transportSessionId": 1001, "srcIpAddr": {"ipv4Addr": "127.0.0.7"}, "destIpAddr": {"ipv4Addr": "232.0.0.1"}, "portNumber": 5000},
                               "objDistributionData": {"objDistributionOperatingMode": "STREAMING", "objAcquisitionMethod": "PULL", "objIngestBaseUrl": base, "objAcquisitionIdsPull": ["live.mpd"]}}}
        created = request("POST", daemon.url, json.dumps(doc))
        check(created.status == 201, "a STREAMING session for a DASH presentation with a 1080p and a 540p Representation of one video is created (got %d)" % created.status)
        activate(daemon, sid)
        check(wait_until(lambda: any(p.startswith("/live/v1/seg") for p, _ in origin.requests) and any(p.startswith("/live/v2/seg") for p, _ in origin.requests), 15),
              "195fe9b4e044: the segments of both quality levels of the one user service are pulled for the session (got %s)" % sorted({p.rsplit("/", 1)[0] for p, _ in origin.requests}))
        wait_until(lambda: len([1 for p, _ in origin.requests if p.startswith("/live/v1/seg")]) >= 3, 15)
        numbers = {rep: {p.rsplit("seg", 1)[1] for p, _ in origin.requests if p.startswith("/live/%s/seg" % rep)} for rep in ("v1", "v2")}
        check(numbers["v1"] and numbers["v1"] == numbers["v2"], "8169cf2fb901: the same segments are taken of both, so that the two are transferred in parallel for the same time (got v1 %s, v2 %s)" % (sorted(numbers["v1"]), sorted(numbers["v2"])))
        first = {}
        for (path, _), moment in zip(origin.requests, origin.times):
            first.setdefault(path, moment)
        spread = [abs(first["/live/v1/seg%s" % n] - first["/live/v2/seg%s" % n]) for n in numbers["v1"] & numbers["v2"] if "/live/v1/seg%s" % n in first and "/live/v2/seg%s" % n in first]
        check(spread and max(spread) < 2.0, "8169cf2fb901: and the two quality levels of a segment are requested within two seconds of each other, not one level after the other (spread %s)" % [round(s, 2) for s in spread])
        number = sorted(numbers["v1"] & numbers["v2"])[0]
        held = {rep: ask(as_port, "GET", "/%s/live/%s/seg%s" % (sid, rep, number)) for rep in ("v1", "v2")}
        check(all(held[rep][0] == 200 and held[rep][2] == rep.encode() * 500 and held[rep][1].get("content-type") == "video/mp4" for rep in held),
              "195fe9b4e044: the session holds the segment of each quality level as a distinct object of its own (got %s)" % {rep: (held[rep][0], len(held[rep][2])) for rep in held})
        request("DELETE", daemon.url + "/" + sid)
    finally:
        origin.shutdown()


def test_9d2923aeb524_content_from_a_caching_application_is_delivered_and_its_freshness_is_kept(daemon, as_port):
    cache = CacheOrigin()
    try:
        names = {"fresh.bin": {"Cache-Control": "max-age=3600", "Age": "100", "Via": "1.1 cache.example"}, "stale.bin": {"Cache-Control": "max-age=3", "Age": "1", "Via": "1.1 cache.example"}}
        bodies = {"fresh.bin": b"f" * 800, "stale.bin": b"s" * 900}
        manifest = {"objects": [{"locator": "http://127.0.0.1:%d/car/%s" % (cache.port, name), "keepUpdatedInterval": 1} for name in names]}
        cache.routes["/car/manifest.json"] = (MANIFEST_TYPE, json.dumps(manifest).encode(), '"m1"', {})
        for name, fields in names.items():
            cache.routes["/car/" + name] = ("application/octet-stream", bodies[name], '"%s-1"' % name, fields)
        sid = str(uuid.uuid4())
        created = request("POST", daemon.url, session(sid, distribution_data("CAROUSEL", "PULL", "http://127.0.0.1:%d/car/" % cache.port, pull=["manifest.json"])))
        check(created.status == 201, "a CAROUSEL session whose objects are held by a content caching application is created (got %d)" % created.status)
        activate(daemon, sid)
        wait_until(lambda: all(ask(as_port, "HEAD", "/%s/car/%s" % (sid, name))[0] == 200 for name in names), 15)
        for name in names:
            status, header, data = ask(as_port, "GET", "/%s/car/%s" % (sid, name))
            check(status == 200 and data == bodies[name], "9d2923aeb524: the %s that the caching application delivered is the content that the session holds (got %d)" % (name, status))
        time.sleep(8)
        check(cache.count("/car/fresh.bin") == 1, "9d2923aeb524: the object that the cache gave as fresh for 3500 more seconds is not asked for again (got %d requests)" % cache.count("/car/fresh.bin"))
        again = [h for p, h, _ in cache.requests if p == "/car/stale.bin"][1:]
        check(len(again) >= 2, "9d2923aeb524: the object that the cache gave as fresh for two more seconds is asked for again when that has passed (got %d repeats in 8 seconds)" % len(again))
        check(again and all(h.get("if-none-match") == '"stale.bin-1"' for h in again), "9d2923aeb524: each time as a revalidation with the entity tag that the cache gave (got %s)" % [h.get("if-none-match") for h in again])
        request("DELETE", daemon.url + "/" + sid)
    finally:
        cache.shutdown()


def main():
    as_port = free_port()
    daemon = Daemon(sys.argv[1], settings="  mbsAs:\n    - addr: 127.0.0.1\n      port: %d\n" % as_port, prefix="mbstf-service-reqs-")
    try:
        test_11e068ea95bb_one_session_carries_content_of_different_media_types(daemon, as_port)
        test_195fe9b4e044_8169cf2fb901_the_quality_levels_of_one_service_are_pulled_and_held_together(daemon, as_port)
        test_9d2923aeb524_content_from_a_caching_application_is_delivered_and_its_freshness_is_kept(daemon, as_port)
    finally:
        daemon.stop()
    return summary()


if __name__ == "__main__":
    sys.exit(main())
