#!/usr/bin/env python3
"""
Test that the MBS Application Server function can be co-located with the MBSTF (row bc69dddb51fc, card 339). The test starts the real open5gs-mbstfd with the mbstf.mbsAs
setting, which is how the MBSTF is told to serve as the MBS AS as well, and sees that the HTTP server of the MBS AS answers at the address that was configured, and that the
socket it listens on belongs to the process of the MBSTF itself, the same process that takes the Nmbstf_DistSession requests, so that no entity of its own is needed.

Usage: test_bc69dddb51fc_mbs_as_co_located_with_the_mbstf.py <path of open5gs-mbstfd>
"""
#
# TS 26.502 V19.6.0 clause 4.3.4: "The MBS AS may be deployed as a standalone entity, or its functions may be co-located with other Network Functions such as the MBSTF (see clause 4.3.3) or the 5GMS AS defined in TS 26.501 [7]."
#
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mbstf_api_support import Daemon, check, free_port, request, summary, wait_until  # noqa: E402


def listening_sockets_of(pid):
    """The TCP ports on which the process listens, read as the inodes of its sockets in /proc/net/tcp and /proc/net/tcp6"""
    inodes = set()
    for name in os.listdir("/proc/%d/fd" % pid):
        try:
            target = os.readlink("/proc/%d/fd/%s" % (pid, name))
        except OSError:
            continue
        if target.startswith("socket:["):
            inodes.add(target[8:-1])
    ports = set()
    for table in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(table) as f:
                next(f)
                for line in f:
                    fields = line.split()
                    if fields[3] == "0A" and fields[9] in inodes:
                        ports.add(int(fields[1].rsplit(":", 1)[1], 16))
        except OSError:
            pass
    return ports


def get_over_http1(url):
    done = subprocess.run(["curl", "-sS", "-o", "/dev/null", "--http1.1", "--max-time", "10", "-w", "%{http_code}", url], capture_output=True)
    return int(done.stdout.decode() or 0)


def test_bc69dddb51fc_the_mbs_as_function_runs_in_the_mbstf(daemon_path):
    as_port = free_port()
    daemon = Daemon(daemon_path, settings="  mbsAs:\n    - addr: 127.0.0.1\n      port: %d\n" % as_port, prefix="mbstf-mbsas-")
    try:
        ready = wait_until(lambda: get_over_http1("http://127.0.0.1:%d/" % as_port) != 0, 20)
        check(ready, "bc69dddb51fc: the HTTP server of the MBS AS answers at the address that the MBSTF was configured with, with no entity of its own started")
        status = get_over_http1("http://127.0.0.1:%d/no-such-session/no-such-object" % as_port)
        check(status == 404, "bc69dddb51fc: it answers for an object that it does not hold as an MBS AS does, with 404 (got %d)" % status)
        ports = listening_sockets_of(daemon.proc.pid)
        check(as_port in ports and daemon.api_port in ports,
              "bc69dddb51fc: the socket of the MBS AS belongs to the process of the MBSTF, the one that also listens for the Nmbstf_DistSession requests (it listens on %s)" % sorted(ports))
        created = request("GET", daemon.url + "/00000000-0000-0000-0000-000000000000")
        check(created.status == 404, "bc69dddb51fc: and that process still serves the Nmbstf_DistSession API beside the MBS AS (got %d)" % created.status)
    finally:
        daemon.stop()


def main():
    test_bc69dddb51fc_the_mbs_as_function_runs_in_the_mbstf(sys.argv[1])
    return summary()


if __name__ == "__main__":
    sys.exit(main())
