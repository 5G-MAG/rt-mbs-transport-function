#!/usr/bin/env python3
"""
Test of the answer of the MBSTF to a request of the Nmbstf-distsession API whose Content-Length header field has an incorrect value
(cases 1279e15560da, 6bbed8ba3a0c and ca87499b09d2: the mandatory status codes of Table 5.2.7.1-1 of TS 29.500 for the POST and the PATCH).

It starts the real open5gs-mbstfd on free loopback ports and talks to it with a hand-made HTTP/2 client, because the point under test is what the HTTP/2
server of the SBI library does before the MBSTF sees the request: a library that resets the connection when the declared length differs from the received
length leaves the MBSTF no way to answer 411. The library of the vendored Open5GS answers it (lib/sbi/nghttp2-server.c, "the HTTP/2 server answers 411
INCORRECT_LENGTH to a request whose Content-Length is not the length of its content"), so the MBSTF does as well, for the POST that creates a Distribution
Session, for the PATCH of one and for a request that is right.

Usage: test_1279e15560da_6bbed8ba3a0c_ca87499b09d2_content_length_411.py <path of open5gs-mbstfd>
"""
#
# TS 29.500 V19.7.1 clause 5.2.7.1: “Table 5.2.7.1-1 specifies HTTP status codes per HTTP method which shall be supported on SBI.”
# TS 29.500 V19.7.1 clause 5.2.7.2: “The request is rejected due to incorrect value of a Content-length header field.”
# TS 29.581 V19.3.0 clause 6.1.3.2.3.1: “The mandatory HTTP error status code for the POST method listed in Table 5.2.7.1-1 of 3GPP TS 29.500 [4] also apply.”
# TS 29.581 V19.3.0 clause 6.1.3.3.3.1: “The mandatory HTTP error status code for the PATCH method listed in Table 5.2.7.1-1 of 3GPP TS 29.500 [4] also apply.”
#
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time

PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
HOST = "127.0.0.2"
ID = "66666666-6666-4666-8666-666666666666"
checks = 0
failures = 0


def check(cond, what):
    global checks, failures
    checks += 1
    print(("INFO: %s passed." if cond else "ERROR: %s failed.") % what)
    if not cond:
        failures += 1


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def frame(ftype, flags, sid, payload=b""):
    return struct.pack(">I", len(payload))[1:] + bytes([ftype, flags]) + struct.pack(">I", sid) + payload


def literal(name, value):
    """Literal header field without indexing, new name, no Huffman coding"""
    n, v = name.encode(), value.encode()
    return bytes([0x00, len(n)]) + n + bytes([len(v)]) + v


def huffman_digits(data):
    """Decodes a Huffman coded string of decimal digits (RFC 7541 Appendix B), enough for a status code"""
    bits = "".join(format(b, "08b") for b in data)
    out = ""
    while bits:
        if len(bits) >= 5 and int(bits[:5], 2) < 3:
            out += str(int(bits[:5], 2))
            bits = bits[5:]
        elif len(bits) >= 6 and 0x19 <= int(bits[:6], 2) <= 0x1f:
            out += str(int(bits[:6], 2) - 0x19 + 3)
            bits = bits[6:]
        else:
            break
    return int(out)


STATIC_STATUS = {8: 200, 9: 204, 10: 206, 11: 304, 12: 400, 13: 404, 14: 500}


def decode_status(block):
    """The :status of a response: it is the first field of the header block of the library under test"""
    first = block[0]
    if first & 0x80:
        return STATIC_STATUS.get(first & 0x7f)
    if (first & 0xc0) == 0x40 and (first & 0x3f) == 8:
        pos = 1
    elif (first & 0xf0) == 0x00 and (first & 0x0f) == 8:
        pos = 1
    else:
        return None
    huff, length = bool(block[pos] & 0x80), block[pos] & 0x7f
    value = block[pos + 1:pos + 1 + length]
    return huffman_digits(value) if huff else int(value)


class Connection:
    def __init__(self, port):
        self.sock = socket.create_connection((HOST, port), timeout=5)
        self.sock.sendall(PREFACE + frame(4, 0, 0))
        self.buf = b""
        self.status = {}
        self.body = {}
        self.ended = set()
        self.reset = {}
        self.goaway = None
        self.closed = False

    def request(self, sid, method, path, headers=(), body=()):
        """Sends a request: body is a sequence of DATA frame payloads, the last one ends the stream"""
        block = b""
        for name, value in [(":method", method), (":scheme", "http"), (":path", path), (":authority", HOST)]:
            block += literal(name, value)
        for name, value in headers:
            block += literal(name, value)
        self.sock.sendall(frame(1, 0x4 | (0 if body else 0x1), sid, block))
        for i, chunk in enumerate(body):
            self.sock.sendall(frame(0, 0x1 if i == len(body) - 1 else 0, sid, chunk))

    def wait(self, streams, timeout=8):
        """Reads until each stream of streams has ended, was reset, or the connection is gone"""
        deadline = time.time() + timeout
        while time.time() < deadline and not self.closed:
            if all(s in self.ended or s in self.reset for s in streams) or self.goaway is not None:
                break
            try:
                chunk = self.sock.recv(65536)
            except socket.timeout:
                break
            except OSError:
                self.closed = True
                break
            if not chunk:
                self.closed = True
                break
            self.buf += chunk
            self.parse()

    def parse(self):
        while len(self.buf) >= 9:
            length = int.from_bytes(self.buf[0:3], "big")
            ftype, flags = self.buf[3], self.buf[4]
            sid = int.from_bytes(self.buf[5:9], "big") & 0x7fffffff
            if len(self.buf) < 9 + length:
                return
            payload, self.buf = self.buf[9:9 + length], self.buf[9 + length:]
            if ftype == 4 and not flags & 1:
                self.sock.sendall(frame(4, 1, 0))
            elif ftype == 1:
                self.status[sid] = decode_status(payload)
            elif ftype == 0:
                self.body[sid] = self.body.get(sid, b"") + payload
            elif ftype == 3:
                self.reset[sid] = int.from_bytes(payload[:4], "big")
            elif ftype == 7:
                self.goaway = int.from_bytes(payload[4:8], "big")
            if ftype in (0, 1) and flags & 1:
                self.ended.add(sid)

    def answer(self, sid):
        """The status of the answer on a stream: the :status of its header block when that is a plain one, and else the status of its ProblemDetails"""
        status = self.status.get(sid)
        if status is None:
            try:
                status = json.loads(self.body.get(sid, b"{}")).get("status")
            except ValueError:
                status = None
        return status

    def close(self):
        self.sock.close()


def session_json():
    return json.dumps({"distSession": {
        "distSessionId": ID, "distSessionState": "INACTIVE",
        "mbUpfTunAddr": {"ipv4Addr": "127.0.0.7", "portNumber": 5678}, "mbr": "10 Mbps",
        "upTrafficFlowInfo": {"transportSessionId": 1001, "srcIpAddr": {"ipv4Addr": "127.0.0.7"},
                              "destIpAddr": {"ipv4Addr": "232.0.0.1"}, "portNumber": 5000},
        "objDistributionData": {"objDistributionOperatingMode": "STREAMING", "objAcquisitionMethod": "PULL",
                                "objIngestBaseUrl": "http://origin.example/live/", "objAcquisitionIdsPull": ["master.m3u8"]}}}).encode()


def main():
    daemon = sys.argv[1]
    api_port = free_port()
    directory = tempfile.mkdtemp(prefix="mbstf-411-")
    config = os.path.join(directory, "mbstf.yaml")
    with open(config, "w") as f:
        f.write("logger:\n  level: info\nglobal:\nmbstf:\n  sbi:\n    server:\n      - address: 127.0.0.1\n        port: %d\n"
                "    client:\n      nrf:\n        - uri: http://127.0.0.1:%d\n"
                "  distSessionAPI:\n    - addr: %s\n      port: %d\n" % (free_port(), free_port(), HOST, api_port))
    log = open(os.path.join(directory, "mbstf.log"), "w")
    proc = subprocess.Popen([daemon, "-c", config], stdout=log, stderr=log)
    try:
        for _ in range(100):
            try:
                socket.create_connection((HOST, api_port), timeout=1).close()
                break
            except OSError:
                time.sleep(0.2)
        base = "/nmbstf-distsession/v1/dist-sessions"
        json_type = [("content-type", "application/json")]
        patch_type = [("content-type", "application/json-patch+json")]
        body = session_json()

        # a POST of the right length is served
        c = Connection(api_port)
        c.request(1, "POST", base, json_type + [("content-length", str(len(body)))], [body])
        c.wait([1])
        check(c.status.get(1) == 201, "a POST whose Content-Length is the length of its content is created (201, got %s)" % c.status.get(1))

        # a POST whose body is longer, or shorter, than declared is answered 411 with INCORRECT_LENGTH, on its own stream
        c.request(3, "POST", base, json_type + [("content-length", "10")], [body])
        c.wait([3])
        check(c.answer(3) == 411, "a POST with a body longer than its Content-Length is answered 411 (got %s)" % c.answer(3))
        check(b"INCORRECT_LENGTH" in c.body.get(3, b""), "with the cause INCORRECT_LENGTH")
        c.request(5, "POST", base, json_type + [("content-length", str(len(body) + 50))], [body])
        c.wait([5])
        check(c.answer(5) == 411, "a POST with a body shorter than its Content-Length is answered 411 (got %s)" % c.answer(5))
        check(b"INCORRECT_LENGTH" in c.body.get(5, b""), "with the cause INCORRECT_LENGTH")

        # the same for a PATCH
        patch = b'[{"op": "replace", "path": "/objDistributionData/objIngestBaseUrl", "value": "http://origin.example/live2/"}]'
        c.request(7, "PATCH", base + "/" + ID, patch_type + [("content-length", "5")], [patch])
        c.wait([7])
        check(c.answer(7) == 411, "a PATCH with a body longer than its Content-Length is answered 411 (got %s)" % c.answer(7))
        check(b"INCORRECT_LENGTH" in c.body.get(7, b""), "with the cause INCORRECT_LENGTH")

        # the connection stays and the next request is served: the 411 did not take the session with it, and the patch that was refused did nothing
        c.request(9, "GET", base + "/" + ID)
        c.wait([9])
        check(c.goaway is None and c.status.get(9) == 200, "the next request on the same connection is served (200, got %s)" % c.status.get(9))
        check(b"live2" not in c.body.get(9, b"") and b"origin.example/live/" in c.body.get(9, b""), "and the refused PATCH changed nothing")
        c.request(11, "PATCH", base + "/" + ID, patch_type + [("content-length", str(len(patch)))], [patch])
        c.wait([11])
        check(c.status.get(11) == 200, "a PATCH of the right length is served (200, got %s)" % c.status.get(11))
        c.close()
        check(proc.poll() is None, "the MBSTF is still running")
    finally:
        proc.terminate()
        try:
            proc.wait(10)
        except subprocess.TimeoutExpired:
            proc.kill()
    print("%d passed, %d failed" % (checks - failures, failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
