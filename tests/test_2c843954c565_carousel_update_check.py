#!/usr/bin/env python3
"""
Test that a carousel checks the objects it distributes for updates at their origin (card 347 and card 280). The test starts the real open5gs-mbstfd, has a CAROUSEL
session pull an object from an origin that is a small HTTP server of the test, which records what the MBSTF asks of it and when, and sees when the MBSTF asks the
origin again and with what, and whether it takes the new version of the object when the origin has one.

Usage: test_2c843954c565_carousel_update_check.py <path of open5gs-mbstfd>
"""
#
# TS 26.502 V19.6.0 clause 6.1: "- Object carouselling for object delivery, including updates of objects."
# TS 26.517 V19.3.0 Table 6.1.2-1: "keepUpdatedInterval | Optional | The time interval, expressed in seconds, according to which the MBSTF is expected to check for updates made to the object at its origin (as indicated by locator or a redirect from there to another location). In case of conflicting information, the MBSTF should give precedence in determining the update interval to the HTTP cache control metadata included in the HTTP response from the object origin."
# TS 26.517 V19.3.0 clause 8.2.3.4: "- a predicted time-to-live period for the resource, conveyed in a Cache-Control: max-age response header per clause 5.2 of RFC 9111 [20]."
#
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mbstf_api_support import Daemon, check, summary, request, wait_until  # noqa: E402
from test_14cb575e3c90_object_acquisition_and_operating_modes import MANIFEST_TYPE, Origin, activate, distribution_data  # noqa: E402
import json  # noqa: E402


def test_2c843954c565_b01f1728c192_a_carousel_checks_an_object_for_updates_after_its_time_to_live_and_takes_the_new_version(daemon, origin):
    base = "http://127.0.0.1:%d/car/" % origin.port
    manifest = json.dumps({"objects": [{"locator": base + "a.bin", "keepUpdatedInterval": 600, "repetitionInterval": 1000}]})
    origin.routes["/car/manifest.json"] = (MANIFEST_TYPE, manifest, '"m1"')
    origin.routes["/car/a.bin"] = ("application/octet-stream", b"version one " * 50, '"v1"', "max-age=4")
    sid = activate(daemon, distribution_data("CAROUSEL", "PULL", base, pull=["manifest.json"]), origin)
    check(wait_until(lambda: origin.count("/car/a.bin") >= 1, 20), "2c843954c565: the MBSTF pulls the object of the carousel")
    first = next(t for (p, _), t in zip(origin.requests, origin.times) if p == "/car/a.bin")
    check(wait_until(lambda: any(p == "/car/a.bin" and h.get("if-none-match") == '"v1"' for p, h in origin.requests), 30),
          "2c843954c565: the MBSTF checks the object for an update at its origin with the entity tag that it holds (a conditional request)")
    conditional = [t for (p, h), t in zip(origin.requests, origin.times) if p == "/car/a.bin" and h.get("if-none-match")]
    check(bool(conditional) and conditional[0] - first >= 3.5, "b01f1728c192: and it does not revalidate its cached copy before the time-to-live of 4 seconds that the origin indicated has elapsed (the first conditional request came %.1f seconds after the object was pulled)" % ((conditional[0] - first) if conditional else -1))
    origin.routes["/car/a.bin"] = ("application/octet-stream", b"version two " * 50, '"v2"', "max-age=4")
    check(wait_until(lambda: any(p == "/car/a.bin" and h.get("if-none-match") == '"v2"' for p, h in origin.requests), 40),
          "2c843954c565: once the object has changed the MBSTF takes the new version, and its next check is made against the entity tag of that version")
    request("DELETE", daemon.url + "/" + sid)


def main():
    origin = Origin()
    daemon = Daemon(sys.argv[1], prefix="mbstf-carousel-")
    try:
        test_2c843954c565_b01f1728c192_a_carousel_checks_an_object_for_updates_after_its_time_to_live_and_takes_the_new_version(daemon, origin)
    finally:
        daemon.stop()
        origin.shutdown()
    return summary()


if __name__ == "__main__":
    sys.exit(main())
