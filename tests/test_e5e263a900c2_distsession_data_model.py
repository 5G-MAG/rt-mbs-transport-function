#!/usr/bin/env python3
"""
Tests of the data model of the Distribution Session in the Nmbstf-distsession API of the real open5gs-mbstfd (rows of card 637, the application data model of the API, and of
card 451, its enumerations). The test creates object and packet Distribution Sessions with and without each attribute that the tables of clause 6.1.6.2 of TS 29.581 V19.3.0 give
as mandatory or conditional, and sees which are accepted and which are refused 400, whether the write-only and read-only attributes are where the tables put them, and that each value
of the enumerations is taken, and it checks the bodies against the schemas of the pinned OpenAPI file (TS29581_Nmbstf_DistSession.yaml of the cache of the specifications). Every check
function carries the 12 hexadecimal digits of the rows that it proves in its name.

Usage: test_e5e263a900c2_distsession_data_model.py <path of open5gs-mbstfd>
"""
#
# TS 29.581 V19.3.0 Table 6.1.6.2.2-1: "distSession | DistSession | M | 1 | MBS Distribution Session to be created. |"
# TS 29.581 V19.3.0 Table 6.1.6.2.3-1: "distSession | DistSession | M | 1 | Representation of the created MBS session |"
# TS 29.581 V19.3.0 Table 6.1.6.2.4-1: "distSessionState | DistSessionState | M | 1 | The current state of the MBS Distribution Session (see clause 4.6.1 of 3GPP TS 26.502) |"
# TS 29.581 V19.3.0 Table 6.1.6.2.4-1: "mbr | BitRate | M | 1 | The maximum bit rate for this MBS Distribution Session Write-Only: true |"
# TS 29.581 V19.3.0 Table 6.1.6.2.4-1: "objDistributionData | ObjDistributionData | C | 0..1 | Additional MBS Distribution Session parameters for Object Distribution Method (NOTE 1) |"
# TS 29.581 V19.3.0 Table 6.1.6.2.4-1: "pktDistributionData | PktDistributionData | C | 0..1 | Additional MBS Distribution Session parameters for Packet Distribution Method (NOTE 1) |"
# TS 29.581 V19.3.0 Table 6.1.6.2.4-1: "NOTE 1: Either the objDistributionData IE or the pktDistributionData IE shall be present in a request/response."
# TS 29.581 V19.3.0 Table 6.1.6.2.4-1: "upTrafficFlowInfo | UpTrafficFlowInfo | C | 0..1 | Details of the User Plane traffic flow to be used by the MBSTF for this MBS Distribution Session. This IE shall be present in case of Object Distribution Method and Packet Distribution Method in Packet Proxy Mode. Write-Only: true |"
# TS 29.581 V19.3.0 Table 6.1.6.2.5-1: "objDistributionOperatingMode | ObjDistributionOperatingMode | M | 1 | Operating Mode for the Object distribution method |"
# TS 29.581 V19.3.0 Table 6.1.6.2.5-1: "objDistributionBaseUrl | Uri | O | 0..1 | Represents the object distribution base URL. It contains a URL prefix with which the MBSTF replaces the object ingest base URL to derive the object distribution URL prior to the distribution of ingested objects. (NOTE 4) |"
# TS 29.581 V19.3.0 Table 6.1.6.2.5-1: “objAcquisitionIdsPull | array(Uri) | C | 1..N | Represents the URL(s) (expressed as path(es) relative to the object ingest base URL provided in the "objIngestBaseUrl" attribute) pointing to the root object(s) to be pulled by the MBSTF and then distributed during this MBS Distribution Session. This attribute shall be present, if this information is provided by the MBS Application Provider for the PULL method. See clause 6.1 of 3GPP TS 26.502 [17] (NOTE 2, NOTE 5, NOTE 7) |”
# TS 29.581 V19.3.0 Table 6.1.6.2.6-1: "pktDistributionOperatingMode | PktDistributionOperatingMode | M | 1 | Operating Mode for the Packet distribution method |"
# TS 29.581 V19.3.0 Table 6.1.6.2.6-1: “pktIngestMethod | PktIngestMethod | C | 1 | Indicates whether packets are ingested using multicast or unicast ingest. It shall be present if operating mode of the packet distribution method is set to "PACKET_PROXY". |”
# TS 29.581 V19.3.0 Table 6.1.6.2.13-1: "destIpAddr | IpAddr | M | 1 | Multicast group destination IP address |"
# TS 29.581 V19.3.0 Table 6.1.6.2.13-1: "portNumber | Uinteger | M | 1 | Destination port number |"
# TS 29.581 V19.3.0 Table 6.1.6.2.13-1: “srcIpAddr | IpAddr | C | 0..1 | Source IP address An implementation complying with this version of the specification shall include this IE for any operating mode other than "PACKET_FORWARD_ONLY". |”
# TS 29.581 V19.3.0 Table 6.1.6.2.13-1: "transportSessionId | Uinteger | C | 0..1 | Delivery protocol transport session identifier An implementation complying with this version of the specification shall include this IE in case of Object Distribution Method. (NOTE 1) |"
# TS 29.581 V19.3.0 Table 6.1.6.2.14-1: “mbStfListenAddr | TunnelAddress | C | 0..1 | MBSTF side endpoint address and port for to receive unicast-addressed UDP/IP datagrams. It is applicable only if operating mode of the packet distribution method is set to "PACKET_PROXY" and packet ingest method is set to "UNICAST". This shall be present only in the response to the Create (or Retrieve) request over the Nmb2, Nmb10 and Nmb5 interfaces, or a notification request over the Nmb10 and Nmb5 interfaces. Read-Only: true |”
# TS 29.581 V19.3.0 Table 6.1.6.2.14-1: “afEgressTunAddr | TunnelAddress | C | 0..1 | AF side endpoint address and port for establishment of unicast tunnel at reference point Nmb8 prior to the commencement of MBS User Data Ingest Session. The MBSTF shall use this information to validate the source IP address and port of incoming packets pertaining to the MBS User Data Ingest Session from the MBS Application Provider. This IE shall be present, if the packet distribution method is used and when the operating mode is set to "PACKET_FORWARD_ONLY", or when the operating mode is set to "PACKET_PROXY" while the packet ingest method is set to "UNICAST". This shall be present only in the Create request over the Nmb2, Nmb10 and Nmb5 interfaces. Write-Only: true |”
# TS 29.581 V19.3.0 Table 6.1.6.2.14-1: “mbStfIngressTunAddr | TunnelAddress | C | 0..1 | MBSTF side endpoint address and port for establishment of unicast tunnel at reference point Nmb8 prior to the commencement of MBS User Data Ingest Session. It is applicable only if operating mode of the packet distribution method is set to "PACKET_FORWARD_ONLY". This IE shall be present only in either the response to the Create (or Retrieve) request over the Nmb2, Nmb10 and Nmb5 interfaces, or a notification request over the Nmb10 and Nmb5 interfaces. Read-Only: true |”
# TS 29.581 V19.3.0 Table 6.1.6.2.15-1: "ssm | Ssm | M | 1 | Source Specific Multicast Address consisting of multicast source IP address and the destination multicast address |"
# TS 29.581 V19.3.0 Table 6.1.6.2.15-1: "portNumber | Uinteger | M | 1 | Source Port |"
# TS 29.581 V19.3.0 clause 6.1.6.3.3: "The enumeration DistSessionState represents the current state of the MBS Distribution Session. It shall comply with the values defined in table 6.1.6.3.3-1."
# TS 29.581 V19.3.0 clause 6.1.6.3.4: "The enumeration ObjDistributionOperatingMode defines the mode of data ingestion for Object distribution method. It shall comply with the values defined in table 6.1.6.3.4-1."
# TS 29.581 V19.3.0 clause 6.1.6.3.6: "The enumeration PktDistributionOperatingMode defines the mode of data ingestion for Packet distribution method. It shall comply with the values defined in table 6.1.6.3.6-1."
# TS 29.581 V19.3.0 clause 6.1.6.3.8: "The enumeration PktIngestMethod defines the mode of data ingestion for Packet distribution method. It shall comply with the values defined in table 6.1.6.3.8-1."
# TS 29.581 V19.3.0 clause A.2: "summary: Retrieves an individual MBS distribution session resource in the MBSTF."
# TS 29.581 V19.3.0 clause A.2: "summary: Updates an individual MBS distribution session resource in the MBSTF."
# TS 29.581 V19.3.0 clause A.2: "summary: Deletes an individual MBS distribution session resource in the MBSTF."
# TS 29.581 V19.3.0 clause A.2: "Creates an individual MBS distribution session resource in the MBSTF."
#
import copy
import json
import os
import sys
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mbstf_api_support import (COMMON_DATA_29571, OPENAPI_29581, Daemon, Schemas, check, request, summary)  # noqa: E402
from test_01d10bdcc98b_status_subscription_api import patch, session_json  # noqa: E402

SCHEMAS = Schemas(OPENAPI_29581, COMMON_DATA_29571)


def valid(doc, name, direction):
    return SCHEMAS.validate(doc, {"$ref": "#/components/schemas/" + name}, name, direction)
STATES = ["INACTIVE", "ESTABLISHED", "ACTIVE", "DEACTIVATING"]
OBJ_MODES = ["SINGLE", "COLLECTION", "CAROUSEL", "STREAMING"]
PKT_MODES = ["PACKET_PROXY", "PACKET_FORWARD_ONLY"]
INGEST_METHODS = ["MULTICAST", "UNICAST"]
AF_TUNNEL = {"afEgressTunAddr": {"ipv4Addr": "127.0.0.9", "portNumber": 7000}}
AF_SSM = {"afSsm": {"ssm": {"sourceIpAddr": {"ipv4Addr": "127.0.0.1"}, "destIpAddr": {"ipv4Addr": "232.1.1.1"}}, "portNumber": 4000}}


class Context:
    pass


def obj_doc(sid=None):
    """A session that pulls one object from an origin that does not answer: the data model is what the test is about, not the transfer"""
    return json.loads(session_json(sid or str(uuid.uuid4())))


def pkt_doc(mode, ingest=None, addr=None, up=True, src=True):
    doc = {"distSession": {"distSessionId": str(uuid.uuid4()), "distSessionState": "INACTIVE", "mbUpfTunAddr": {"ipv4Addr": "127.0.0.7", "portNumber": 5678}, "mbr": "10 Mbps",
                           "pktDistributionData": {"pktDistributionOperatingMode": mode, "mbStfIngestAddr": copy.deepcopy(addr if addr is not None else AF_TUNNEL)}}}
    if ingest:
        doc["distSession"]["pktDistributionData"]["pktIngestMethod"] = ingest
    if up:
        flow = {"destIpAddr": {"ipv4Addr": "232.0.0.1"}, "portNumber": 5000}
        if src:
            flow["srcIpAddr"] = {"ipv4Addr": "127.0.0.7"}
        doc["distSession"]["upTrafficFlowInfo"] = flow
    return doc


def post(c, doc):
    reply = request("POST", c.base, json.dumps(doc))
    return reply


def without(doc, *path):
    out = copy.deepcopy(doc)
    node = out
    for key in path[:-1]:
        node = node[key]
    del node[path[-1]]
    return out


def refused(reply, what, causes=("MANDATORY_IE_MISSING",)):
    check(reply.status == 400 and reply.cause() in causes, "%s (400 with one of %s, got %d %s)" % (what, causes, reply.status, reply.cause()))


def udp_ports_of(pid):
    """The UDP ports that the process has bound, read as the inodes of its sockets in /proc/net/udp and /proc/net/udp6"""
    inodes = set()
    for name in os.listdir("/proc/%d/fd" % pid):
        try:
            target = os.readlink("/proc/%d/fd/%s" % (pid, name))
        except OSError:
            continue
        if target.startswith("socket:["):
            inodes.add(target[8:-1])
    ports = set()
    for table in ("/proc/net/udp", "/proc/net/udp6"):
        try:
            with open(table) as f:
                next(f)
                for line in f:
                    fields = line.split()
                    if fields[9] in inodes:
                        ports.add(int(fields[1].rsplit(":", 1)[1], 16))
        except OSError:
            pass
    return ports


# --- the attributes of the session --------------------------------------------------------------------------------------------------------------------

def test_69135b604208_9035ddc2f202_e5e263a900c2_fa99de3852a5_the_mandatory_attributes_of_the_session(c):
    sid = str(uuid.uuid4())
    doc = obj_doc(sid)
    refused(post(c, {}), "69135b604208: a CreateReqData without the distSession, which is mandatory, is refused")
    created = post(c, doc)
    check(created.status == 201, "69135b604208: a CreateReqData with the distSession creates the session (got %d)" % created.status)
    body = created.json() or {}
    check(not valid(body, "CreateRspData", "response") and body.get("distSession", {}).get("distSessionId") == sid,
          "9035ddc2f202: the CreateRspData has the distSession, the representation of the session that was created, of the pinned schema (%s)" % valid(body, "CreateRspData", "response"))
    refused(post(c, without(obj_doc(), "distSession", "distSessionState")), "e5e263a900c2: a session without the distSessionState is refused")
    for state in ("INACTIVE", "ESTABLISHED", "ACTIVE"):
        mine = obj_doc()
        mine["distSession"]["distSessionState"] = state
        reply = post(c, mine)
        check(reply.status == 201 and (reply.json() or {}).get("distSession", {}).get("distSessionState") == state,
              "e5e263a900c2: a session created in the state %s is in it, as the answer says (got %d %s)" % (state, reply.status, reply.body[:60]))
    refused(post(c, without(obj_doc(), "distSession", "mbr")), "fa99de3852a5: a session without the mbr is refused")
    got = request("GET", c.base + "/" + sid).json() or {}
    check("mbr" not in got and "mbr" not in body["distSession"], "fa99de3852a5: the mbr is write-only, so no representation of the session has it")


def test_e2db69264183_c6114f6ac881_aac83b26e107_a_session_has_the_object_or_the_packet_distribution_data_and_not_both(c):
    both = obj_doc()
    both["distSession"]["pktDistributionData"] = pkt_doc("PACKET_PROXY", "UNICAST")["distSession"]["pktDistributionData"]
    refused(post(c, both), "aac83b26e107: a session with the objDistributionData and the pktDistributionData is refused")
    refused(post(c, without(obj_doc(), "distSession", "objDistributionData")), "aac83b26e107: a session with neither is refused")
    obj = post(c, obj_doc())
    got = (obj.json() or {}).get("distSession", {})
    check(obj.status == 201 and "objDistributionData" in got and "pktDistributionData" not in got, "e2db69264183: a session with the objDistributionData is created, and its representation has that one only (got %s)" % obj.body[:100])
    pkt = post(c, pkt_doc("PACKET_PROXY", "UNICAST"))
    got = (pkt.json() or {}).get("distSession", {})
    check(pkt.status == 201 and "pktDistributionData" in got and "objDistributionData" not in got, "c6114f6ac881: a session with the pktDistributionData is created, and its representation has that one only (got %s)" % pkt.body[:100])
    check(not valid(pkt.json(), "CreateRspData", "response"), "aac83b26e107: and the response is of the pinned schema, which has the one or the other")


def test_980bb41c2e35_dcfa59afdb6b_f9f35451296f_edfc422c2787_8dfe7630f972_the_up_traffic_flow_info(c):
    refused(post(c, without(obj_doc(), "distSession", "upTrafficFlowInfo")), "980bb41c2e35: an object session without the upTrafficFlowInfo is refused")
    refused(post(c, without(pkt_doc("PACKET_PROXY", "UNICAST"), "distSession", "upTrafficFlowInfo")), "980bb41c2e35: and so is a packet session in the Packet Proxy mode without it")
    refused(post(c, without(obj_doc(), "distSession", "upTrafficFlowInfo", "destIpAddr")), "dcfa59afdb6b: an upTrafficFlowInfo without the destIpAddr is refused")
    refused(post(c, without(obj_doc(), "distSession", "upTrafficFlowInfo", "portNumber")), "f9f35451296f: an upTrafficFlowInfo without the portNumber is refused")
    refused(post(c, without(obj_doc(), "distSession", "upTrafficFlowInfo", "srcIpAddr")), "edfc422c2787: an object session without the srcIpAddr is refused")
    refused(post(c, pkt_doc("PACKET_PROXY", "UNICAST", src=False)), "edfc422c2787: so is a session in the Packet Proxy mode, which is not the Forward-only mode")
    refused(post(c, without(obj_doc(), "distSession", "upTrafficFlowInfo", "transportSessionId")), "8dfe7630f972: an object session without the transportSessionId is refused")
    ok = post(c, obj_doc())
    check(ok.status == 201 and "upTrafficFlowInfo" not in (ok.json() or {}).get("distSession", {}), "980bb41c2e35: the upTrafficFlowInfo is write-only, so the representation of the session has none (got %d)" % ok.status)
    check(not valid(ok.json(), "CreateRspData", "response"), "980bb41c2e35: as the pinned schema has it")


def test_9cd72c6ff4e7_f665644edf9c_66838078b211_e79b06921083_cc509262d097_the_object_distribution_data_and_the_enumerations_of_the_state_and_the_mode(c):
    schemas = SCHEMAS.doc["components"]["schemas"]
    check(schemas["DistSessionState"]["anyOf"][0]["enum"] == STATES, "the pinned OpenAPI file has the values of table 6.1.6.3.3-1 for the DistSessionState, e79b06921083 (got %s)" % schemas["DistSessionState"]["anyOf"][0]["enum"])
    check(schemas["ObjDistributionOperatingMode"]["anyOf"][0]["enum"] == OBJ_MODES, "cc509262d097: and those of table 6.1.6.3.4-1 for the ObjDistributionOperatingMode")
    refused(post(c, without(obj_doc(), "distSession", "objDistributionData", "objDistributionOperatingMode")), "9cd72c6ff4e7: an objDistributionData without the objDistributionOperatingMode is refused")
    for mode in OBJ_MODES:
        doc = obj_doc()
        doc["distSession"]["objDistributionData"]["objDistributionOperatingMode"] = mode
        reply = post(c, doc)
        got = ((reply.json() or {}).get("distSession", {}).get("objDistributionData") or {}).get("objDistributionOperatingMode")
        check(reply.status == 201 and got == mode, "9cd72c6ff4e7 cc509262d097: the operating mode %s is taken and is in the representation (got %d %s)" % (mode, reply.status, got))
    sid = str(uuid.uuid4())
    doc = obj_doc(sid)
    doc["distSession"]["objDistributionData"]["objDistributionBaseUrl"] = "http://distribution.example/live/"
    doc["distSession"]["objDistributionData"]["objAcquisitionIdsPull"] = ["master.m3u8"]
    reply = post(c, doc)
    got = (reply.json() or {}).get("distSession", {}).get("objDistributionData", {})
    check(reply.status == 201 and got.get("objDistributionBaseUrl") == "http://distribution.example/live/", "f665644edf9c: the objDistributionBaseUrl, which is optional, is taken and kept (got %d %s)" % (reply.status, got))
    check(got.get("objAcquisitionIdsPull") == ["master.m3u8"], "66838078b211: the objAcquisitionIdsPull that the Application Provider gave are the ones of the session (got %s)" % got.get("objAcquisitionIdsPull"))
    plain = obj_doc()
    plain["distSession"]["objDistributionData"].pop("objDistributionBaseUrl", None)
    check("objDistributionBaseUrl" not in ((post(c, plain).json() or {}).get("distSession", {}).get("objDistributionData") or {}), "f665644edf9c: without it the session has none")
    several = obj_doc()
    several["distSession"]["objDistributionData"]["objDistributionOperatingMode"] = "SINGLE"
    several["distSession"]["objDistributionData"]["objAcquisitionIdsPull"] = ["index.html", "a.css", "b.js"]
    reply = post(c, several)
    check(reply.status == 201 and ((reply.json() or {}).get("distSession", {}).get("objDistributionData") or {}).get("objAcquisitionIdsPull") == ["index.html", "a.css", "b.js"], "66838078b211: one or several, 1..N, URLs are taken (got %d)" % reply.status)
    none = obj_doc()
    none["distSession"]["objDistributionData"]["objAcquisitionIdsPull"] = []
    check(post(c, none).status == 400, "66838078b211: an empty array is not 1..N, so it is refused 400")
    got_state = request("GET", c.base + "/" + sid).json() or {}
    check(got_state.get("distSessionState") in STATES, "e79b06921083: the state that the session has is one of the values of the table (got %s)" % got_state.get("distSessionState"))
    check(patch(c.base + "/" + sid, [{"op": "replace", "path": "/distSessionState", "value": "ACTIVE"}]).status == 200, "e79b06921083: and the state ACTIVE of the table is what an Update takes the session to")


def test_269e5378c219_83bc915e9ff2_f3d91993661c_f4c51ffab659_the_packet_distribution_data_and_the_enumerations_of_the_mode_and_the_ingest_method(c):
    schemas = SCHEMAS.doc["components"]["schemas"]
    check(schemas["PktDistributionOperatingMode"]["anyOf"][0]["enum"] == PKT_MODES, "the pinned OpenAPI file has the values of table 6.1.6.3.6-1 for the PktDistributionOperatingMode, f3d91993661c")
    check(schemas["PktIngestMethod"]["anyOf"][0]["enum"] == INGEST_METHODS, "f4c51ffab659: and those of table 6.1.6.3.8-1 for the PktIngestMethod")
    refused(post(c, without(pkt_doc("PACKET_PROXY", "UNICAST"), "distSession", "pktDistributionData", "pktDistributionOperatingMode")),
            "269e5378c219: a pktDistributionData without the pktDistributionOperatingMode is refused", ("MANDATORY_IE_MISSING", "INVALID_MSG_FORMAT"))
    refused(post(c, pkt_doc("PACKET_PROXY", None)), "83bc915e9ff2: the pktIngestMethod has to be present if the operating mode is PACKET_PROXY")
    for ingest, addr in (("UNICAST", AF_TUNNEL), ("MULTICAST", AF_SSM)):
        reply = post(c, pkt_doc("PACKET_PROXY", ingest, addr))
        got = ((reply.json() or {}).get("distSession", {}).get("pktDistributionData") or {})
        check(reply.status == 201 and got.get("pktDistributionOperatingMode") == "PACKET_PROXY" and got.get("pktIngestMethod") == ingest,
              "269e5378c219 83bc915e9ff2 f3d91993661c f4c51ffab659: the Packet Proxy mode with the ingest method %s is taken and is in the representation (got %d %s)" % (ingest, reply.status, got))
    forward = post(c, pkt_doc("PACKET_FORWARD_ONLY", None, AF_TUNNEL, up=False))
    got = ((forward.json() or {}).get("distSession", {}).get("pktDistributionData") or {})
    check(forward.status == 201 and got.get("pktDistributionOperatingMode") == "PACKET_FORWARD_ONLY" and "pktIngestMethod" not in got,
          "269e5378c219 f3d91993661c 83bc915e9ff2: the Forward-only mode is taken with no ingest method, which only the Packet Proxy mode needs (got %d %s)" % (forward.status, got))
    check(not valid(forward.json(), "CreateRspData", "response"), "269e5378c219: and its representation is of the pinned schema")


def test_370fdadeeb14_fbe9c2590318_dc8b6fcdb72e_71822aa93018_22a2422a425c_the_ingest_addresses_of_the_mbstf_and_of_the_provider(c):
    unicast = post(c, pkt_doc("PACKET_PROXY", "UNICAST"))
    addr = ((unicast.json() or {}).get("distSession", {}).get("pktDistributionData") or {}).get("mbStfIngestAddr", {})
    listen = addr.get("mbStfListenAddr") or {}
    check(unicast.status == 201 and "ipv4Addr" in listen and isinstance(listen.get("portNumber"), int), "370fdadeeb14: the response to the Create of a session in the Packet Proxy mode with unicast ingest has the mbStfListenAddr, an address and a port (got %s)" % addr)
    check(listen.get("portNumber") in udp_ports_of(c.daemon.proc.pid), "370fdadeeb14: and the port is one that the MBSTF has bound to receive the datagrams (it has %s)" % sorted(udp_ports_of(c.daemon.proc.pid)))
    check("afEgressTunAddr" not in addr, "fbe9c2590318: the afEgressTunAddr is write-only, so the response has none")
    ref = (unicast.headers.get("location") or "").rsplit("/", 1)[-1]
    again = ((request("GET", c.base + "/" + ref).json() or {}).get("pktDistributionData") or {}).get("mbStfIngestAddr", {})
    check(again.get("mbStfListenAddr") == listen, "370fdadeeb14: the Retrieve has it too (got %s)" % again)
    multicast = post(c, pkt_doc("PACKET_PROXY", "MULTICAST", AF_SSM))
    check("mbStfListenAddr" not in (((multicast.json() or {}).get("distSession", {}).get("pktDistributionData") or {}).get("mbStfIngestAddr") or {}), "370fdadeeb14: a session that ingests by multicast has none, as the MBSTF listens for nothing")
    refused(post(c, pkt_doc("PACKET_PROXY", "UNICAST", {})), "fbe9c2590318: a unicast session without the afEgressTunAddr is refused")
    refused(post(c, pkt_doc("PACKET_FORWARD_ONLY", None, {}, up=False)), "fbe9c2590318: so is a Forward-only session without it")
    forward = post(c, pkt_doc("PACKET_FORWARD_ONLY", None, AF_TUNNEL, up=False))
    ingress = (((forward.json() or {}).get("distSession", {}).get("pktDistributionData") or {}).get("mbStfIngestAddr") or {}).get("mbStfIngressTunAddr") or {}
    check(forward.status == 201 and "ipv4Addr" in ingress and isinstance(ingress.get("portNumber"), int), "dc8b6fcdb72e: the response to the Create of a Forward-only session has the mbStfIngressTunAddr, an address and a port (got %s)" % forward.body[:200])
    check("mbStfIngressTunAddr" not in addr, "dc8b6fcdb72e: and a session in the Packet Proxy mode has none, the address is for the Forward-only mode")
    ssm = {"afSsm": {"ssm": AF_SSM["afSsm"]["ssm"]}}
    refused(post(c, pkt_doc("PACKET_PROXY", "MULTICAST", ssm)), "22a2422a425c: an afSsm without the portNumber is refused")
    port_only = {"afSsm": {"portNumber": 4000}}
    refused(post(c, pkt_doc("PACKET_PROXY", "MULTICAST", port_only)), "71822aa93018: an afSsm without the ssm is refused")
    full = post(c, pkt_doc("PACKET_PROXY", "MULTICAST", AF_SSM))
    check(full.status == 201 and "afSsm" not in full.body, "71822aa93018 22a2422a425c: an afSsm with the ssm and the portNumber is taken, and, being write-only, is not in the response (got %d)" % full.status)


def test_c6f61371c0c9_a0ef9d4b35db_9d107c7b4ecf_5e4ebfd89580_the_operations_of_the_annex_are_served(c):
    paths = SCHEMAS.doc["paths"]
    check("Creates an individual MBS distribution session resource in the MBSTF." in paths["/dist-sessions"]["post"]["requestBody"]["description"], "c6f61371c0c9: the annex describes the POST as the Create of an individual session")
    session = paths["/dist-sessions/{distSessionRef}"]
    check(session["patch"]["summary"] == "Updates an individual MBS distribution session resource in the MBSTF.", "a0ef9d4b35db: and the PATCH as the Update")
    check(session["delete"]["summary"] == "Deletes an individual MBS distribution session resource in the MBSTF.", "9d107c7b4ecf: and the DELETE as the Destroy")
    check(session["get"]["summary"] == "Retrieves an individual MBS distribution session resource in the MBSTF.", "5e4ebfd89580: and the GET as the Retrieve")
    sid = str(uuid.uuid4())
    results = (post(c, obj_doc(sid)).status, patch(c.base + "/" + sid, [{"op": "replace", "path": "/mbr", "value": "2 Mbps"}]).status,
               request("GET", c.base + "/" + sid).status, request("DELETE", c.base + "/" + sid).status)
    check(results == (201, 200, 200, 204), "c6f61371c0c9 a0ef9d4b35db 5e4ebfd89580 9d107c7b4ecf: the MBSTF serves the four, Create, Update, Retrieve and Destroy, as the annex has them (got %s)" % (results,))


def main():
    c = Context()
    c.daemon = Daemon(sys.argv[1], prefix="mbstf-datamodel-")
    try:
        c.base = c.daemon.url
        for test in (test_69135b604208_9035ddc2f202_e5e263a900c2_fa99de3852a5_the_mandatory_attributes_of_the_session,
                     test_e2db69264183_c6114f6ac881_aac83b26e107_a_session_has_the_object_or_the_packet_distribution_data_and_not_both,
                     test_980bb41c2e35_dcfa59afdb6b_f9f35451296f_edfc422c2787_8dfe7630f972_the_up_traffic_flow_info,
                     test_9cd72c6ff4e7_f665644edf9c_66838078b211_e79b06921083_cc509262d097_the_object_distribution_data_and_the_enumerations_of_the_state_and_the_mode,
                     test_269e5378c219_83bc915e9ff2_f3d91993661c_f4c51ffab659_the_packet_distribution_data_and_the_enumerations_of_the_mode_and_the_ingest_method,
                     test_370fdadeeb14_fbe9c2590318_dc8b6fcdb72e_71822aa93018_22a2422a425c_the_ingest_addresses_of_the_mbstf_and_of_the_provider,
                     test_c6f61371c0c9_a0ef9d4b35db_9d107c7b4ecf_5e4ebfd89580_the_operations_of_the_annex_are_served):
            test(c)
    finally:
        c.daemon.stop()
    return summary()


if __name__ == "__main__":
    sys.exit(main())
