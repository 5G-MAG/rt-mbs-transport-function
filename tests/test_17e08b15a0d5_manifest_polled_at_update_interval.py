#!/usr/bin/env python3
"""
Test that a Distribution Session with pull-based object acquisition polls the object manifest at its updateInterval (row 17e08b15a0d5 of card 457). The test gives the real
open5gs-mbstfd a CAROUSEL session whose manifest has updateInterval 2 and an origin that sends an ETag but no cache lifetime for it, activates the session, and sees from the
requests that reach the origin that the manifest is requested again about every two seconds, that the repeat is conditional on the ETag of the copy held, and that an object added
to the manifest at the origin is then requested.

Usage: test_17e08b15a0d5_manifest_polled_at_update_interval.py <path of open5gs-mbstfd>
"""
#
# TS 26.502 V19.6.0 clause 5.3A: "As a consequence of this provisioning, the MBSTF now begins polling for updates to the object manifest (see step 2B in clause 5.4) if pull-based object acquisition was provisioned in step 3. If push-based object acquisition was specified, the MBSTF instead waits for an object manifest with the provisioned URL path to be published to it."
# TS 26.517 V19.3.0 Table 6.1.2-1: "updateInterval | Optional | The time interval, expressed in seconds, according to which the MBSTF attempts to re-acquire the object manifest when pull-based object acquisition is provisioned. Ignored by the MBSTF for push-based object acquisition."
#
import json
import os
import sys
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mbstf_api_support import (Daemon, check, request, summary, wait_until)  # noqa: E402
from test_01d10bdcc98b_status_subscription_api import patch  # noqa: E402
from test_14cb575e3c90_object_acquisition_and_operating_modes import (MANIFEST_TYPE, Origin, distribution_data, session)  # noqa: E402


def manifest_times(origin):
    return [t for (path, _), t in zip(origin.requests, origin.times) if path == "/car/manifest.json"]


def test_17e08b15a0d5_a_pull_manifest_is_polled_at_the_update_interval(daemon):
    origin = Origin()
    try:
        base = "http://127.0.0.1:%d/car/" % origin.port
        manifest = {"updateInterval": 2, "objects": [{"locator": base + "a.bin"}]}
        origin.routes["/car/manifest.json"] = (MANIFEST_TYPE, json.dumps(manifest), '"m1"')
        origin.routes["/car/a.bin"] = ("application/octet-stream", b"a" * 500, '"a1"')
        sid = str(uuid.uuid4())
        created = request("POST", daemon.url, session(sid, distribution_data("CAROUSEL", "PULL", base, pull=["manifest.json"])))
        check(created.status == 201, "a CAROUSEL session with a pull manifest of updateInterval 2 is created (got %d)" % created.status)
        url = daemon.url + "/" + sid
        check(len(manifest_times(origin)) == 0, "17e08b15a0d5: nothing is requested from the origin while the session is INACTIVE (got %d requests)" % len(origin.requests))
        activated = patch(url, [{"op": "replace", "path": "/distSessionState", "value": "ACTIVE"}])
        check(activated.status == 200, "the session is activated (got %d)" % activated.status)
        wait_until(lambda: len(manifest_times(origin)) >= 4, seconds=14)
        times = manifest_times(origin)
        check(len(times) >= 4, "17e08b15a0d5: the MBSTF acquires the manifest and then polls it again, at least three more times in 14 seconds (got %d requests)" % len(times))
        gaps = [round(b - a, 2) for a, b in zip(times, times[1:])]
        check(len(gaps) >= 3 and all(1.0 <= g <= 4.0 for g in gaps), "17e08b15a0d5: each poll comes about updateInterval (2 s) after the one before it, not in a burst and not late (gaps %s)" % gaps)
        repeats = [h for (p, h), t in zip(origin.requests, origin.times) if p == "/car/manifest.json"][1:]
        check(repeats and all(h.get("if-none-match") == '"m1"' for h in repeats), "17e08b15a0d5: a poll is conditional on the entity tag of the copy held (got %s)" % [h.get("if-none-match") for h in repeats])
        check(origin.count("/car/a.bin") == 1, "17e08b15a0d5: a poll that finds the manifest unchanged does not fetch its objects again (got %d requests for a.bin)" % origin.count("/car/a.bin"))
        manifest["objects"].append({"locator": base + "b.bin"})
        origin.routes["/car/b.bin"] = ("application/octet-stream", b"b" * 300, '"b1"')
        origin.routes["/car/manifest.json"] = (MANIFEST_TYPE, json.dumps(manifest), '"m2"')
        found = wait_until(lambda: origin.count("/car/b.bin") >= 1, seconds=8)
        check(found, "17e08b15a0d5: an object added to the manifest at the origin is requested after the next poll (got %d requests for b.bin)" % origin.count("/car/b.bin"))
        request("DELETE", url)
    finally:
        origin.shutdown()


def main():
    daemon = Daemon(sys.argv[1], prefix="mbstf-manifest-poll-")
    try:
        test_17e08b15a0d5_a_pull_manifest_is_polled_at_the_update_interval(daemon)
    finally:
        daemon.stop()
    return summary()


if __name__ == "__main__":
    sys.exit(main())
