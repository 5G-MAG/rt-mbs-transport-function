#!/usr/bin/env python3
"""
Test the ingest provisioning and the failure handling of the Distribution Sessions of the MBSTF (rows 0da1890f9f69, b0c1c95f5964, e1bc409454e4, 17412d4b10f4, 82f6d66a551a and 214bb76eaea4 of the
cards 457, 534, 597, 602 and 634). The test runs the real open5gs-mbstfd. A CAROUSEL session with push-based acquisition takes nothing but the manifest at the provisioned path and then
pulls the objects that the manifest names from a local origin; the sessions with push-based acquisition each get an object ingest base URL of their own, which serves, while the
sessions with pull-based acquisition keep the one that the provider named; a session with multicast ingest joins the Source-Specific Multicast group that the kernel lists, while one
with unicast ingest holds a UDP port; and a session whose origin does not answer notifies each failure and ends INACTIVE.

Usage: test_0da1890f9f69_ingest_provisioning_and_failure_handling.py <path of open5gs-mbstfd>
"""
#
# TS 26.502 V19.6.0 clause 5.3A: "As a consequence of this provisioning, the MBSTF now begins polling for updates to the object manifest (see step 2B in clause 5.4) if pull-based object acquisition was provisioned in step 3. If push-based object acquisition was specified, the MBSTF instead waits for an object manifest with the provisioned URL path to be published to it."
# TS 26.502 V19.6.0 Table 6.1-1: "| OBJECT_CAROUSEL | A set of one or more objects described by a manifest (see NOTE 1) is ingested by the MBSTF and distributed according to a repetition pattern specified in the manifest. Any change to an object during the course of the MBS Distribution Session is reflected in the distribution at the next available opportunity. Either pull-based and push-based object acquisition methods may be provisioned in combination with this operating mode. When the push-based object acquisition method is provisioned, the object manifest (only) shall be pushed to the MBSTF; the objects referenced by the object manifest shall be pulled. The MBS Distribution Session parameters (see table 4.5.6-2) shall cite a single object manifest URL in Object acquisition identifiers."
# TS 26.502 V19.6.0 Table 4.5.6-2: "Object ingest base URL | 0..1 | MBS Application Provider or MBSF | In the case of push-based object acquisition, a URL indicating the host part and base path on the MBSTF to which objects are published. In this case, the value shall be nominated by the MBSF and shall be unique for all MBS Distribution Sessions within the MBS System. In the case of pull-based object acquisition, a URL indicating a host part and base path on the MBS Application Provider's origin server (or, in the case of the User Service Announcement Channel, on the MBS AF) relative to which objects lacking an absolute URL are acquired. In this case, the value shall be nominated by the MBS Application Provider (or, in the case of the User Service Announcement Channel, by the MBSF) and need not be unique. When present, this URL prefix is replaced by the MBSTF with the Object distribution base URL prior to distribution of ingested objects. If omitted, nothing is substituted in the content ingest URL when forming the object distribution URL"
# TS 26.502 V19.6.0 Table 4.5.6-3: "Packet ingest method | 1..1 | MBS Application Provider | Indicates whether packets are to be ingested using multicast ingest or unicast ingest. Multicast ingest is valid for Proxy mode only. In this case, the MBSTF shall join a Source-Specific Multicast (SSM) group indicated in MBSTF ingest endpoint addresses parameter. Unicast ingest is valid for Proxy mode and Forward-only mode. In this case, the MBSTF shall allocate a listening IP address and port number for packet ingest and shall return it to the MBSF in the MBSTF ingest endpoint addresses parameter below."
# TS 26.502 V19.6.0 clause 4.6.1: "4. If the MBSTF encounters any error conditions when the MBS Distribution Session is in the ACTIVE state it shall notify the MBSF by invoking the MBS Distribution Session notification procedure defined by the Nmbstf service at reference point Nmb2 per clause 5.4."
# TS 26.502 V19.6.0 clause 5.5.1: "9. On unsuccessful content ingest and MBS data distribution, the state of the MBS Distribution Session in the MBSTF may transition through DEACTIVATING to INACTIVE (see step 4 in clause 4.6.1) in case of a severe fault."
# TS 26.502 V19.6.0 clause 4.3.3.2: "Object ingest procedures at reference point Nmb2 and MBS-11 shall be a subset of those at reference point Nmb8."
#
import copy
import http.client
import ipaddress
import json
import os
import sys
import urllib.parse
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mbstf_api_support import (COMMON_DATA_29571, OPENAPI_29581, Daemon, H2cReceiver, Schemas, check, request, summary, wait_until)  # noqa: E402
from test_01d10bdcc98b_status_subscription_api import patch, session_json, subscription_json  # noqa: E402
from test_14cb575e3c90_object_acquisition_and_operating_modes import MANIFEST_TYPE, Origin, distribution_data, session  # noqa: E402
from test_e5e263a900c2_distsession_data_model import AF_SSM, pkt_doc, udp_ports_of  # noqa: E402

SCHEMAS = Schemas(OPENAPI_29581, COMMON_DATA_29571)
ACTIVE = [{"op": "replace", "path": "/distSessionState", "value": "ACTIVE"}]
INACTIVE = [{"op": "replace", "path": "/distSessionState", "value": "INACTIVE"}]


def push(url, body, content_type):
    """An object published to the ingest server of the MBSTF: HTTP/1.1, to the host that the base URL names (the Host header), by way of the loopback address"""
    parsed = urllib.parse.urlparse(url)
    connection = http.client.HTTPConnection("127.0.0.1", parsed.port, timeout=10)
    try:
        connection.request("PUT", parsed.path, body=body, headers={"Content-Type": content_type, "Host": parsed.netloc})
        reply = connection.getresponse()
        reply.read()
        return reply.status
    finally:
        connection.close()


def ingest_base(created):
    return ((created.json() or {}).get("distSession", {}).get("objDistributionData") or {}).get("objIngestBaseUrl")


def activate(daemon, sid):
    reply = patch(daemon.url + "/" + sid, ACTIVE)
    check(reply.status == 200, "the session is taken to ACTIVE (got %d)" % reply.status)


# --- push-based acquisition: the manifest only, at the provisioned path ---------------------------------------------------------------------------------

def test_0da1890f9f69_b0c1c95f5964_a_session_with_push_acquisition_waits_for_the_manifest_at_the_provisioned_path(daemon):
    origin = Origin()
    try:
        origin.routes["/car/a.bin"] = ("application/octet-stream", b"a" * 400, '"a1"')
        manifest = json.dumps({"objects": [{"locator": "http://127.0.0.1:%d/car/a.bin" % origin.port}]})
        sid = str(uuid.uuid4())
        created = request("POST", daemon.url, session(sid, distribution_data("CAROUSEL", "PUSH", None, push="manifest.json")))
        check(created.status == 201, "a CAROUSEL session with push-based acquisition and the manifest path manifest.json is created (got %d)" % created.status)
        base = ingest_base(created)
        check(isinstance(base, str) and base.startswith("http://"), "0da1890f9f69: the MBSTF gives the base URL to which the manifest is to be published (got %s)" % base)
        if not isinstance(base, str):
            request("DELETE", daemon.url + "/" + sid)
            return
        activate(daemon, sid)
        check(push(base + "other.json", manifest, MANIFEST_TYPE) == 400, "0da1890f9f69: a manifest at a path other than the provisioned one is not taken")
        check(push(base + "a.bin", b"a" * 400, "application/octet-stream") == 400, "0da1890f9f69: nor is an object, while the manifest has not come")
        check(len(origin.requests) == 0, "0da1890f9f69: nothing is pulled from the origin while the MBSTF waits (got %d requests)" % len(origin.requests))
        check(push(base + "manifest.json", manifest, MANIFEST_TYPE) == 200, "0da1890f9f69: the manifest at the provisioned path is taken")
        check(wait_until(lambda: origin.count("/car/a.bin") >= 1, 10), "0da1890f9f69: and the object that it names is then pulled from its locator (got %d requests)" % origin.count("/car/a.bin"))
        check(push(base + "a.bin", b"a" * 400, "application/octet-stream") == 400, "0da1890f9f69: an object is not taken by push after it, as the manifest alone is pushed and the objects it names are pulled")
        check(request("GET", daemon.url + "/" + sid).json()["distSessionState"] == "ACTIVE", "and the session stays ACTIVE")
        request("DELETE", daemon.url + "/" + sid)
        check(origin.count("/car/manifest.json") == 0, "b0c1c95f5964: at Nmb2 the manifest comes by push and the objects that it lists are fetched over MBS-11, which is not a request for the manifest (got %d)" % origin.count("/car/manifest.json"))
        single = str(uuid.uuid4())
        created = request("POST", daemon.url, session(single, distribution_data("SINGLE", "PUSH", None)))
        activate(daemon, single)
        single_base = ingest_base(created)
        check(isinstance(single_base, str) and push(single_base + "nmb8.bin", b"p" * 50, "application/octet-stream") == 200, "b0c1c95f5964: the push-based ingest of an object, which is a procedure that Nmb8 has, takes the same HTTP publication as the manifest of Nmb2")
        request("DELETE", daemon.url + "/" + single)
        pulled = str(uuid.uuid4())
        before = origin.count("/car/a.bin")
        request("POST", daemon.url, session(pulled, distribution_data("SINGLE", "PULL", "http://127.0.0.1:%d/car/" % origin.port, pull=["a.bin"])))
        activate(daemon, pulled)
        check(wait_until(lambda: origin.count("/car/a.bin") > before, 10), "b0c1c95f5964: and the pull-based ingest of an object, the other procedure that Nmb8 has, is the HTTP GET that the objects of the manifest were fetched with")
        request("DELETE", daemon.url + "/" + pulled)
    finally:
        origin.shutdown()


# --- the object ingest base URL ----------------------------------------------------------------------------------------------------------------------

def test_e1bc409454e4_the_object_ingest_base_url_is_nominated_for_push_and_by_the_provider_for_pull(daemon):
    pushes = []
    for _ in range(3):
        sid = str(uuid.uuid4())
        created = request("POST", daemon.url, session(sid, distribution_data("SINGLE", "PUSH", None)))
        check(created.status == 201, "a session with push-based acquisition and no object ingest base URL is created (got %d)" % created.status)
        pushes.append((sid, ingest_base(created)))
    bases = [b for _, b in pushes]
    check(all(isinstance(b, str) and b.startswith("http://") and b.endswith("/") for b in bases), "e1bc409454e4: each session with push-based acquisition is given an object ingest base URL, a host part and a base path on the MBSTF (got %s)" % bases)
    check(len(set(bases)) == 3, "e1bc409454e4: and the values are unique for the sessions (got %s)" % bases)
    if not all(isinstance(b, str) for b in bases):
        for sid, _ in pushes:
            request("DELETE", daemon.url + "/" + sid)
        return
    for sid, base in pushes:
        activate(daemon, sid)
        check(push(base + "object-" + sid[:8], b"x" * 100, "application/octet-stream") == 200, "e1bc409454e4: an object published to the base URL of its session is taken (%s)" % base)
    first, second = pushes[0][1], pushes[1][1]
    check(urllib.parse.urlparse(first).port != urllib.parse.urlparse(second).port, "e1bc409454e4: and the sessions are served at different ports")
    for sid, _ in pushes:
        request("DELETE", daemon.url + "/" + sid)
    origin = Origin()
    try:
        shared = "http://127.0.0.1:%d/shared/" % origin.port
        answers = []
        for _ in range(2):
            sid = str(uuid.uuid4())
            created = request("POST", daemon.url, session(sid, distribution_data("SINGLE", "PULL", shared, pull=["a.bin"])))
            answers.append((sid, created.status, ingest_base(created)))
        check([a[1] for a in answers] == [201, 201], "e1bc409454e4: two sessions with pull-based acquisition may name the same object ingest base URL, which need not be unique (got %s)" % [a[1] for a in answers])
        check([a[2] for a in answers] == [shared, shared], "e1bc409454e4: and each keeps the URL that the provider nominated (got %s)" % [a[2] for a in answers])
        for sid, _, _ in answers:
            request("DELETE", daemon.url + "/" + sid)
    finally:
        origin.shutdown()


# --- the packet ingest method -------------------------------------------------------------------------------------------------------------------------

def ssm_joins():
    """The Source-Specific Multicast joins of the host, as (group, source) pairs of dotted quads, from the source filters that the kernel lists"""
    out = set()
    with open("/proc/net/mcfilter") as table:
        for line in table.read().splitlines()[1:]:
            fields = line.split()
            if len(fields) >= 6 and fields[5] == "0":
                out.add((str(ipaddress.IPv4Address(int(fields[2], 16))), str(ipaddress.IPv4Address(int(fields[3], 16)))))
    return out


def test_17412d4b10f4_the_packet_ingest_method_decides_whether_the_mbstf_joins_a_group_or_holds_a_port(daemon):
    group = "232.201.17.9"
    ssm = copy.deepcopy(AF_SSM)
    ssm["afSsm"]["ssm"]["destIpAddr"] = {"ipv4Addr": group}
    check((group, "127.0.0.1") not in ssm_joins(), "17412d4b10f4: the host has not joined the group before the session is created")
    multicast = pkt_doc("PACKET_PROXY", "MULTICAST", ssm)
    created = request("POST", daemon.url, json.dumps(multicast))
    check(created.status == 201, "a session in the Packet Proxy mode with multicast ingest is created (got %d)" % created.status)
    joined = wait_until(lambda: (group, "127.0.0.1") in ssm_joins(), 10)
    check(joined, "17412d4b10f4: with multicast ingest the MBSTF joins the Source-Specific Multicast group that the afSsm names, with the source of the afSsm (the host lists %s)" % sorted(ssm_joins()))
    mid = multicast["distSession"]["distSessionId"]
    request("DELETE", daemon.url + "/" + mid)
    check(wait_until(lambda: (group, "127.0.0.1") not in ssm_joins(), 10), "17412d4b10f4: and leaves it when the session is released")
    forward = request("POST", daemon.url, json.dumps(pkt_doc("PACKET_FORWARD_ONLY", "MULTICAST", ssm)))
    check(forward.status == 400, "17412d4b10f4: multicast ingest is valid for the Proxy mode only, so one in the Forward-only mode is refused (got %d)" % forward.status)
    unicast = pkt_doc("PACKET_PROXY", "UNICAST")
    created = request("POST", daemon.url, json.dumps(unicast))
    listen = (((created.json() or {}).get("distSession", {}).get("pktDistributionData") or {}).get("mbStfIngestAddr") or {}).get("mbStfListenAddr") or {}
    check(created.status == 201 and "ipv4Addr" in listen and isinstance(listen.get("portNumber"), int), "17412d4b10f4: with unicast ingest the MBSTF returns the listening IP address and port number that it allocated (got %s)" % listen)
    check(listen.get("portNumber") in udp_ports_of(daemon.proc.pid), "17412d4b10f4: and the UDP port is one that it has bound to receive the packets")
    request("DELETE", daemon.url + "/" + unicast["distSession"]["distSessionId"])


# --- an error in the ACTIVE state --------------------------------------------------------------------------------------------------------------------

def test_214bb76eaea4_82f6d66a551a_a_session_that_cannot_ingest_notifies_each_failure_and_ends_inactive(daemon):
    sid = str(uuid.uuid4())
    created = request("POST", daemon.url, session_json(sid))
    check(created.status == 201, "a session whose origin does not answer is created (got %d)" % created.status)
    url = daemon.url + "/" + sid
    receiver = H2cReceiver()
    try:
        sub = request("POST", url + "/subscriptions", subscription_json(receiver.uri("/cb/ingest"), ["DATA_INGEST_FAILURE", "SESSION_DEACTIVATED"]))
        check(sub.status == 201, "a subscription to the failures and to the release is created (got %d)" % sub.status)
        check(len(receiver.notifications()) == 0, "214bb76eaea4: nothing is notified before the session is ACTIVE")
        activate(daemon, sid)
        check(wait_until(lambda: any(r["eventType"] == "SESSION_DEACTIVATED" for n in receiver.notifications() if n for r in n["reportList"]["eventReportList"]), 30),
              "82f6d66a551a: after the ingest has failed again and again, the MBSTF releases the session of itself")
        reports = [r for n in receiver.notifications() if n for r in n["reportList"]["eventReportList"]]
        failures = [r for r in reports if r["eventType"] == "DATA_INGEST_FAILURE"]
        check(len(failures) >= 1, "214bb76eaea4: the MBSTF notifies the failures to ingest that it meets in the ACTIVE state (got %d)" % len(failures))
        check(all(not SCHEMAS.validate(n, {"$ref": "#/components/schemas/StatusNotifyReqData"}, "StatusNotifyReqData", "request") for n in receiver.notifications() if n),
              "214bb76eaea4: and each is a StatusNotifyReqData of the pinned schema")
        types = [r["eventType"] for r in reports]
        check("DATA_INGEST_FAILURE" in types and "SESSION_DEACTIVATED" in types and types.index("DATA_INGEST_FAILURE") < types.index("SESSION_DEACTIVATED"), "214bb76eaea4: a failure is notified before the release")
        check(wait_until(lambda: request("GET", url).json()["distSessionState"] == "INACTIVE", 10), "82f6d66a551a: the state of the session in the MBSTF is then INACTIVE (got %s)" % request("GET", url).json()["distSessionState"])
    finally:
        receiver.close()
        request("DELETE", url)


def main():
    daemon = Daemon(sys.argv[1], prefix="mbstf-ingest-")
    try:
        test_0da1890f9f69_b0c1c95f5964_a_session_with_push_acquisition_waits_for_the_manifest_at_the_provisioned_path(daemon)
        test_e1bc409454e4_the_object_ingest_base_url_is_nominated_for_push_and_by_the_provider_for_pull(daemon)
        test_17412d4b10f4_the_packet_ingest_method_decides_whether_the_mbstf_joins_a_group_or_holds_a_port(daemon)
        test_214bb76eaea4_82f6d66a551a_a_session_that_cannot_ingest_notifies_each_failure_and_ends_inactive(daemon)
    finally:
        daemon.stop()
    return summary()


if __name__ == "__main__":
    sys.exit(main())
