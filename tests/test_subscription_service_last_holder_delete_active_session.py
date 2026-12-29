#!/usr/bin/env python3
"""
Regression test of a crash of the real open5gs-mbstfd that was found by the tests of the object acquisition methods: an ACTIVE Distribution Session of the SINGLE
operating mode is created, its objects are sent and the session is deleted, several times over. The thread of the asynchronous events of the controller of the session
(SubscriptionService::asyncEventsLoop()) can be the last holder of the controller when the controller is released, and the destructor of the controller then ran on that
thread, where SubscriptionService::stopAsyncLoop() did not join the thread (it cannot join itself) and so destroyed a joinable std::thread: std::terminate, "terminate called
without an active exception". The daemon must go on answering after each deletion.

Usage: test_subscription_service_last_holder_delete_active_session.py <path of open5gs-mbstfd>
"""
#
# TS 29.581 V19.3.0 clause 5.2.2.4.1: "1. The NF Service Consumer shall send a DELETE request (distSessionRef) to release the MBS distribution session."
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

ROUNDS = 25


class Origin(http.server.ThreadingHTTPServer):
    def __init__(self):
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                data = b"x" * 2000
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args):
                pass

        super().__init__(("127.0.0.1", 0), Handler)
        self.port = self.server_address[1]
        threading.Thread(target=self.serve_forever, daemon=True).start()


def session(session_id, port):
    return json.dumps({"distSession": {
        "distSessionId": session_id, "distSessionState": "ACTIVE",
        "mbUpfTunAddr": {"ipv4Addr": "127.0.0.7", "portNumber": 5678}, "mbr": "10 Mbps",
        "upTrafficFlowInfo": {"transportSessionId": 1001, "srcIpAddr": {"ipv4Addr": "127.0.0.7"},
                              "destIpAddr": {"ipv4Addr": "232.0.0.1"}, "portNumber": 5000},
        "objDistributionData": {"objDistributionOperatingMode": "SINGLE", "objAcquisitionMethod": "PULL",
                                "objIngestBaseUrl": "http://127.0.0.1:%d/o/" % port, "objAcquisitionIdsPull": ["a.bin"]}}})


def test_the_daemon_survives_the_deletion_of_an_active_single_session_again_and_again(daemon, origin):
    survived = 0
    for _ in range(ROUNDS):
        sid = str(uuid.uuid4())
        created = request("POST", daemon.url, session(sid, origin.port))
        if created.status != 201:
            break
        time.sleep(1.2)
        deleted = request("DELETE", daemon.url + "/" + sid)
        time.sleep(0.3)
        if deleted.status != 204 or daemon.proc.poll() is not None:
            break
        survived += 1
    check(survived == ROUNDS, "the daemon still answers after each of %d deletions of an ACTIVE session whose objects were sent (%d survived, exit status %s)" % (ROUNDS, survived, daemon.proc.poll()))
    check("terminate called" not in daemon.logtext(), "and the log has no std::terminate")


def main():
    origin = Origin()
    daemon = Daemon(sys.argv[1], prefix="mbstf-last-holder-")
    try:
        test_the_daemon_survives_the_deletion_of_an_active_single_session_again_and_again(daemon, origin)
    finally:
        daemon.stop()
        origin.shutdown()
    return summary()


if __name__ == "__main__":
    sys.exit(main())
