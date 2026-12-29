#!/usr/bin/env python3
"""
Test that a session in the Packet Proxy mode with multicast ingest and no afSsm is refused 400 with MANDATORY_IE_MISSING (found while proving rows 71822aa93018 and 22a2422a425c of
card 637, the type ExtSsm). The MBSTF joins the Source Specific Multicast group that the afSsm names, so the session cannot be served without it, and it is the request that is wrong.
The test sends the real open5gs-mbstfd the Create of such a session and sees the status that it answers with; it also sees that the same session with an afSsm is created.

Usage: test_71822aa93018_multicast_ingest_without_afssm.py <path of open5gs-mbstfd>
"""
#
# TS 29.581 V19.3.0 Table 6.1.6.2.14-1: “afSsm | ExtSsm | C | 0..1 | AF side Source specific multicast address and port to which MBSTF issues an IGMP Join to ingest multicast UDP/IP datagrams. It is applicable only if operating mode of the packet distribution method is set to "PACKET_PROXY" and packet ingest method is set to "MULTICAST". This IE shall be present only in the Create request over the Nmb2, Nmb10 and Nmb5 interfaces. Write-Only: true |”
# TS 29.500 V19.7.1 Table 5.2.7.2-1: “MANDATORY_IE_MISSING | 400 Bad Request | A mandatory IE (within the JSON body or within the variable part of an "apiSpecificResourceUriPart" or within an HTTP header), or conditional IE but mandatory required, for an HTTP method is not included in the request. (NOTE 1)”
#
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mbstf_api_support import Daemon, check, request, summary  # noqa: E402
from test_e5e263a900c2_distsession_data_model import AF_SSM, pkt_doc  # noqa: E402
import json  # noqa: E402


def test_71822aa93018_a_multicast_session_without_the_afSsm_is_a_bad_request(daemon):
    missing = request("POST", daemon.url, json.dumps(pkt_doc("PACKET_PROXY", "MULTICAST", {})))
    check(missing.status == 400 and missing.cause() == "MANDATORY_IE_MISSING",
          "71822aa93018: a session in the Packet Proxy mode with multicast ingest and no afSsm is refused 400 MANDATORY_IE_MISSING, not answered as a failure of the MBSTF (got %d %s)" % (missing.status, missing.cause()))
    given = request("POST", daemon.url, json.dumps(pkt_doc("PACKET_PROXY", "MULTICAST", AF_SSM)))
    check(given.status == 201, "71822aa93018: and the same session with the afSsm is created (got %d)" % given.status)


def main():
    daemon = Daemon(sys.argv[1], prefix="mbstf-afssm-")
    try:
        test_71822aa93018_a_multicast_session_without_the_afSsm_is_a_bad_request(daemon)
    finally:
        daemon.stop()
    return summary()


if __name__ == "__main__":
    sys.exit(main())
