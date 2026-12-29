#!/usr/bin/env python3
"""
Test that the real open5gs-mbstfd stays up and answers when a Distribution Session whose object has just been acquired is deleted (row a5e43f529972 of card 634, found while the rows
of the ingest were proved). The test makes a session with one object to pull (SINGLE operating mode, pull-based acquisition), activates it, waits until the object has been requested at
the local origin and deletes the session straight away, many times over, and sees that every DELETE is answered 204, that the daemon process is still running after each one and that it
still answers a request for a session that is not deleted. The object that was acquired is announced to the controller of the session by the object store on a thread of its own. The controller can still be alive for a moment after the deletion
of the session, which is then gone, and the announcement works on it.

Usage: test_a5e43f529972_delete_after_the_object_was_acquired_keeps_the_daemon_running.py <path of open5gs-mbstfd>
"""
#
# TS 29.581 V19.3.0 clause 5.2.2.4.1: “2a. On success, the MBSTF shall delete the MBS distribution session and return a "204 No Content" response.”
# TS 29.581 V19.3.0 clause 6.1.3.3.3.2: "This method deletes an individual MBS distribution session resource in the MBSTF."
#
import os
import sys
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mbstf_api_support import (Daemon, check, request, summary, wait_until)  # noqa: E402
from test_01d10bdcc98b_status_subscription_api import patch  # noqa: E402
from test_14cb575e3c90_object_acquisition_and_operating_modes import Origin, distribution_data, session  # noqa: E402

CYCLES = 40


def test_a5e43f529972_a_session_is_deleted_as_soon_as_its_object_was_acquired(daemon):
    origin = Origin()
    try:
        base = "http://127.0.0.1:%d/car/" % origin.port
        origin.routes["/car/a.bin"] = ("application/octet-stream", b"a" * 400, '"a1"')
        kept = str(uuid.uuid4())
        created = request("POST", daemon.url, session(kept, distribution_data("SINGLE", "PULL", base, pull=["a.bin"])))
        check(created.status == 201, "a session that stays is created (got %d)" % created.status)
        failed = None
        for cycle in range(CYCLES):
            sid = str(uuid.uuid4())
            created = request("POST", daemon.url, session(sid, distribution_data("SINGLE", "PULL", base, pull=["a.bin"])))
            activated = patch(daemon.url + "/" + sid, [{"op": "replace", "path": "/distSessionState", "value": "ACTIVE"}])
            pulled = wait_until(lambda: origin.count("/car/a.bin") > cycle, seconds=10)
            deleted = request("DELETE", daemon.url + "/" + sid)
            running = daemon.proc.poll() is None
            if not (created.status == 201 and activated.status == 200 and pulled and deleted.status == 204 and running):
                failed = (cycle, created.status, activated.status, pulled, deleted.status, daemon.proc.poll())
                break
        check(failed is None, "a5e43f529972: each of %d sessions, deleted as soon as its object had been requested at the origin, is answered 204 No Content and the daemon is still running "
              "(failed at cycle, POST, PATCH, pulled, DELETE, exit status: %s)" % (CYCLES, failed))
        still = request("GET", daemon.url + "/" + kept)
        check(still.status == 200, "a5e43f529972: the session that was not deleted is still answered 200 (got %d)" % still.status)
        check(daemon.proc.poll() is None, "a5e43f529972: the daemon process is still running after the deletions (exit status %s)" % daemon.proc.poll())
        check(request("DELETE", daemon.url + "/" + kept).status == 204, "a5e43f529972: and the session that was not deleted is deleted with 204 No Content in its turn")
    finally:
        origin.shutdown()


def main():
    daemon = Daemon(sys.argv[1], prefix="mbstf-delete-after-pull-")
    try:
        test_a5e43f529972_a_session_is_deleted_as_soon_as_its_object_was_acquired(daemon)
    finally:
        daemon.stop()
    return summary()


if __name__ == "__main__":
    sys.exit(main())
