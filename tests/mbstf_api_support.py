"""What the Python tests of the Nmbstf-distsession API of the real open5gs-mbstfd have in common: counting of checks, a free port, the daemon as a process,
an HTTP/2 request (through curl, prior knowledge), a receiver of notifications that speaks HTTP/2 without TLS, and a validator of JSON documents against
the schemas of the pinned OpenAPI file of TS 29.581."""

import json
import os
import re
import socket
import struct
import subprocess
import tempfile
import threading
import time

import yaml

HOST = "127.0.0.2"
OPENAPI_29581 = os.path.expanduser("~/.local/share/standards/3gpp/Rel-19/TS_29.581/19.3.0/TS29581_Nmbstf_DistSession.yaml")
OPENAPI_26517_MANIFEST = os.path.expanduser("~/.local/share/standards/3gpp/Rel-19/TS_26.517/19.3.0/TS26517_MBSObjectManifest.yaml")
COMMON_DATA_29571 = os.path.expanduser("~/.local/share/standards/3gpp/Rel-19/TS_29.571/19.8.0/TS29571_CommonData.yaml")
BASE_PATH = "/nmbstf-distsession/v1/dist-sessions"

checks = 0
failures = 0


def check(cond, what):
    global checks, failures
    checks += 1
    print(("INFO: %s passed." if cond else "ERROR: %s failed.") % what)
    if not cond:
        failures += 1


def summary():
    print("%d passed, %d failed" % (checks - failures, failures))
    return 1 if failures else 0


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def configuration(api_port, settings="", nrf_port=None):
    return ("logger:\n  level: info\nglobal:\nmbstf:\n  sbi:\n    server:\n      - address: 127.0.0.1\n        port: %d\n"
            "    client:\n      nrf:\n        - uri: http://127.0.0.1:%d\n"
            "  distSessionAPI:\n    - addr: %s\n      port: %d\n%s" % (free_port(), nrf_port or free_port(), HOST, api_port, settings))


class Daemon:
    """The daemon on a configuration of its own, stopped at the end"""

    def __init__(self, daemon, settings="", prefix="mbstf-api-", nrf_port=None):
        self.api_port = free_port()
        self.directory = tempfile.mkdtemp(prefix=prefix, dir=os.environ.get("TMPDIR"))
        config = os.path.join(self.directory, "mbstf.yaml")
        with open(config, "w") as f:
            f.write(configuration(self.api_port, settings, nrf_port))
        self.log_path = os.path.join(self.directory, "mbstf.log")
        self.log = open(self.log_path, "w")
        self.proc = subprocess.Popen([daemon, "-c", config], stdout=self.log, stderr=self.log)
        self.url = "http://%s:%d%s" % (HOST, self.api_port, BASE_PATH)
        for _ in range(100):
            try:
                socket.create_connection((HOST, self.api_port), timeout=1).close()
                break
            except OSError:
                time.sleep(0.2)

    def stop(self):
        self.proc.terminate()
        try:
            self.proc.wait(10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        self.log.close()

    def logtext(self):
        with open(self.log_path, errors="replace") as f:
            return f.read()


class Reply:
    def __init__(self, status, headers, body, version):
        self.status = status
        self.headers = headers
        self.body = body
        self.version = version

    def json(self):
        return json.loads(self.body) if self.body.strip() else None

    def cause(self):
        try:
            return self.json().get("cause")
        except Exception:
            return None


def request(method, url, body=None, content_type="application/json", fields=()):
    """An HTTP/2 request (prior knowledge) through curl; the reply has the status, the header fields (names in lower case), the body and the HTTP version"""
    command = ["curl", "-sS", "-i", "--http2-prior-knowledge", "-X", method, "--max-time", "30", "-w", "\n%{http_version}", url]
    if body is not None:
        command += ["-H", "Content-Type: " + content_type, "--data-binary", "@-"]
        data = body if isinstance(body, bytes) else body.encode()
    else:
        data = None
    for field in fields:
        command += ["-H", field]
    done = subprocess.run(command, input=data, capture_output=True)
    raw = done.stdout
    if not raw.startswith(b"HTTP/"):
        return Reply(0, {}, "", "")
    head, _, rest = raw.partition(b"\r\n\r\n")
    # interim responses are not expected; the http version is the last line
    text, _, version = rest.rpartition(b"\n")
    lines = head.decode(errors="replace").split("\r\n")
    status = int(lines[0].split()[1])
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            name, value = line.split(":", 1)
            headers[name.strip().lower()] = value.strip()
    return Reply(status, headers, text.decode(errors="replace"), version.decode().strip())


def frame(ftype, flags, sid, payload=b""):
    return struct.pack(">I", len(payload))[1:] + bytes([ftype, flags]) + struct.pack(">I", sid) + payload


# The Huffman code of each octet of HPACK, and of the end of a string (the last), as IETF RFC 7541 Appendix B gives them
HUFFMAN_CODES = [
    0x1ff8, 0x7fffd8, 0xfffffe2, 0xfffffe3, 0xfffffe4, 0xfffffe5, 0xfffffe6, 0xfffffe7,
    0xfffffe8, 0xffffea, 0x3ffffffc, 0xfffffe9, 0xfffffea, 0x3ffffffd, 0xfffffeb, 0xfffffec,
    0xfffffed, 0xfffffee, 0xfffffef, 0xffffff0, 0xffffff1, 0xffffff2, 0x3ffffffe, 0xffffff3,
    0xffffff4, 0xffffff5, 0xffffff6, 0xffffff7, 0xffffff8, 0xffffff9, 0xffffffa, 0xffffffb,
    0x14, 0x3f8, 0x3f9, 0xffa, 0x1ff9, 0x15, 0xf8, 0x7fa,
    0x3fa, 0x3fb, 0xf9, 0x7fb, 0xfa, 0x16, 0x17, 0x18,
    0x0, 0x1, 0x2, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
    0x1e, 0x1f, 0x5c, 0xfb, 0x7ffc, 0x20, 0xffb, 0x3fc,
    0x1ffa, 0x21, 0x5d, 0x5e, 0x5f, 0x60, 0x61, 0x62,
    0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a,
    0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72,
    0xfc, 0x73, 0xfd, 0x1ffb, 0x7fff0, 0x1ffc, 0x3ffc, 0x22,
    0x7ffd, 0x3, 0x23, 0x4, 0x24, 0x5, 0x25, 0x26,
    0x27, 0x6, 0x74, 0x75, 0x28, 0x29, 0x2a, 0x7,
    0x2b, 0x76, 0x2c, 0x8, 0x9, 0x2d, 0x77, 0x78,
    0x79, 0x7a, 0x7b, 0x7ffe, 0x7fc, 0x3ffd, 0x1ffd, 0xffffffc,
    0xfffe6, 0x3fffd2, 0xfffe7, 0xfffe8, 0x3fffd3, 0x3fffd4, 0x3fffd5, 0x7fffd9,
    0x3fffd6, 0x7fffda, 0x7fffdb, 0x7fffdc, 0x7fffdd, 0x7fffde, 0xffffeb, 0x7fffdf,
    0xffffec, 0xffffed, 0x3fffd7, 0x7fffe0, 0xffffee, 0x7fffe1, 0x7fffe2, 0x7fffe3,
    0x7fffe4, 0x1fffdc, 0x3fffd8, 0x7fffe5, 0x3fffd9, 0x7fffe6, 0x7fffe7, 0xffffef,
    0x3fffda, 0x1fffdd, 0xfffe9, 0x3fffdb, 0x3fffdc, 0x7fffe8, 0x7fffe9, 0x1fffde,
    0x7fffea, 0x3fffdd, 0x3fffde, 0xfffff0, 0x1fffdf, 0x3fffdf, 0x7fffeb, 0x7fffec,
    0x1fffe0, 0x1fffe1, 0x3fffe0, 0x1fffe2, 0x7fffed, 0x3fffe1, 0x7fffee, 0x7fffef,
    0xfffea, 0x3fffe2, 0x3fffe3, 0x3fffe4, 0x7ffff0, 0x3fffe5, 0x3fffe6, 0x7ffff1,
    0x3ffffe0, 0x3ffffe1, 0xfffeb, 0x7fff1, 0x3fffe7, 0x7ffff2, 0x3fffe8, 0x1ffffec,
    0x3ffffe2, 0x3ffffe3, 0x3ffffe4, 0x7ffffde, 0x7ffffdf, 0x3ffffe5, 0xfffff1, 0x1ffffed,
    0x7fff2, 0x1fffe3, 0x3ffffe6, 0x7ffffe0, 0x7ffffe1, 0x3ffffe7, 0x7ffffe2, 0xfffff2,
    0x1fffe4, 0x1fffe5, 0x3ffffe8, 0x3ffffe9, 0xffffffd, 0x7ffffe3, 0x7ffffe4, 0x7ffffe5,
    0xfffec, 0xfffff3, 0xfffed, 0x1fffe6, 0x3fffe9, 0x1fffe7, 0x1fffe8, 0x7ffff3,
    0x3fffea, 0x3fffeb, 0x1ffffee, 0x1ffffef, 0xfffff4, 0xfffff5, 0x3ffffea, 0x7ffff4,
    0x3ffffeb, 0x7ffffe6, 0x3ffffec, 0x3ffffed, 0x7ffffe7, 0x7ffffe8, 0x7ffffe9, 0x7ffffea,
    0x7ffffeb, 0xffffffe, 0x7ffffec, 0x7ffffed, 0x7ffffee, 0x7ffffef, 0x7fffff0, 0x3ffffee,
    0x3fffffff,
]
HUFFMAN_BITS = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6,
    5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6,
    15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5, 6, 7, 6, 5, 5, 6, 7, 7,
    7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23,
    24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22, 21, 20, 22, 22, 23, 23, 21,
    23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23,
    26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19, 21, 26, 27, 27, 26, 27, 24,
    21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23,
    26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26, 30,
]

HPACK_STATIC = [None, (":authority", ""), (":method", "GET"), (":method", "POST"), (":path", "/"), (":path", "/index.html"), (":scheme", "http"), (":scheme", "https"),
                (":status", "200"), (":status", "204"), (":status", "206"), (":status", "304"), (":status", "400"), (":status", "404"), (":status", "500"),
                ("accept-charset", ""), ("accept-encoding", "gzip, deflate"), ("accept-language", ""), ("accept-ranges", ""), ("accept", ""),
                ("access-control-allow-origin", ""), ("age", ""), ("allow", ""), ("authorization", ""), ("cache-control", ""), ("content-disposition", ""),
                ("content-encoding", ""), ("content-language", ""), ("content-length", ""), ("content-location", ""), ("content-range", ""),
                ("content-type", ""), ("cookie", ""), ("date", ""), ("etag", ""), ("expect", ""), ("expires", ""), ("from", ""), ("host", ""),
                ("if-match", ""), ("if-modified-since", ""), ("if-none-match", ""), ("if-range", ""), ("if-unmodified-since", ""), ("last-modified", ""),
                ("link", ""), ("location", ""), ("max-forwards", ""), ("proxy-authenticate", ""), ("proxy-authorization", ""), ("range", ""),
                ("referer", ""), ("refresh", ""), ("retry-after", ""), ("server", ""), ("set-cookie", ""), ("strict-transport-security", ""),
                ("transfer-encoding", ""), ("user-agent", ""), ("vary", ""), ("via", ""), ("www-authenticate", "")]
HUFFMAN_TREE = {(code, bits): symbol for symbol, (code, bits) in enumerate(zip(HUFFMAN_CODES, HUFFMAN_BITS))}


class HpackDecoder:
    """The decoder of the header blocks of one HTTP/2 connection (IETF RFC 7541): the indexed and the literal fields, with and without Huffman coding, and the dynamic table"""

    def __init__(self):
        self.dynamic = []
        self.size = 0
        self.limit = 4096

    def add(self, name, value):
        self.dynamic.insert(0, (name, value))
        self.size += len(name) + len(value) + 32
        while self.size > self.limit and self.dynamic:
            old_name, old_value = self.dynamic.pop()
            self.size -= len(old_name) + len(old_value) + 32

    def entry(self, index):
        return HPACK_STATIC[index] if index < len(HPACK_STATIC) else self.dynamic[index - len(HPACK_STATIC)]

    @staticmethod
    def integer(data, pos, prefix):
        mask = (1 << prefix) - 1
        value = data[pos] & mask
        pos += 1
        if value < mask:
            return value, pos
        shift = 0
        while True:
            octet = data[pos]
            pos += 1
            value += (octet & 0x7f) << shift
            shift += 7
            if not octet & 0x80:
                return value, pos

    def string(self, data, pos):
        coded = data[pos] & 0x80
        length, pos = self.integer(data, pos, 7)
        raw = bytes(data[pos:pos + length])
        pos += length
        if coded:
            out, code, bits = bytearray(), 0, 0
            for octet in raw:
                for shift in range(7, -1, -1):
                    code = (code << 1) | ((octet >> shift) & 1)
                    bits += 1
                    symbol = HUFFMAN_TREE.get((code, bits))
                    if symbol is not None and symbol < 256:
                        out.append(symbol)
                        code, bits = 0, 0
            raw = bytes(out)
        return raw.decode("latin-1"), pos

    def decode(self, block):
        fields, pos = [], 0
        while pos < len(block):
            first = block[pos]
            if first & 0x80:
                index, pos = self.integer(block, pos, 7)
                fields.append(self.entry(index))
            elif first & 0xe0 == 0x20:
                self.limit, pos = self.integer(block, pos, 5)
                while self.size > self.limit and self.dynamic:
                    old_name, old_value = self.dynamic.pop()
                    self.size -= len(old_name) + len(old_value) + 32
            else:
                prefix = 6 if first & 0x40 else 4
                index, pos = self.integer(block, pos, prefix)
                if index:
                    name = self.entry(index)[0]
                else:
                    name, pos = self.string(block, pos)
                value, pos = self.string(block, pos)
                fields.append((name, value))
                if first & 0x40:
                    self.add(name, value)
        return fields


class H2cReceiver(threading.Thread):
    """An HTTP/2 server without TLS that takes the bodies of the requests that it receives and answers each with the status 204 (or 200 for any other value of status)"""

    def __init__(self, status=204):
        super().__init__(daemon=True)
        self.status = status
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(8)
        self.port = self.listener.getsockname()[1]
        self.bodies = []
        self.methods = []
        self.requests = []  # the header fields of each request, as (name, value) pairs
        self.lock = threading.Lock()
        self.stopping = False
        self.start()

    def uri(self, path="/notify"):
        return "http://127.0.0.1:%d%s" % (self.port, path)

    def run(self):
        self.listener.settimeout(0.2)
        while not self.stopping:
            try:
                conn, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(target=self.serve, args=(conn,), daemon=True).start()

    def serve(self, conn):
        conn.settimeout(0.5)
        buf = b""
        streams = {}
        decoder = HpackDecoder()
        started = False
        try:
            conn.sendall(frame(4, 0, 0))
            while not self.stopping:
                try:
                    chunk = conn.recv(65536)
                except socket.timeout:
                    continue
                if not chunk:
                    return
                buf += chunk
                if not started:
                    if len(buf) < 24:
                        continue
                    buf = buf[24:]
                    started = True
                while len(buf) >= 9:
                    length = int.from_bytes(buf[0:3], "big")
                    if len(buf) < 9 + length:
                        break
                    ftype, flags = buf[3], buf[4]
                    sid = int.from_bytes(buf[5:9], "big") & 0x7fffffff
                    payload = buf[9:9 + length]
                    buf = buf[9 + length:]
                    if ftype == 4 and not flags & 1:
                        conn.sendall(frame(4, 1, 0))
                    elif ftype == 6 and not flags & 1:
                        conn.sendall(frame(6, 1, 0, payload))
                    elif ftype in (0, 1):
                        if ftype == 0:
                            if flags & 8 and payload:
                                payload = payload[1:len(payload) - payload[0]]
                            streams.setdefault(sid, b"")
                            streams[sid] += payload
                        else:
                            streams.setdefault(sid, b"")
                            if payload:
                                block = payload
                                if flags & 8:
                                    block = block[1:len(block) - block[0]]
                                if flags & 0x20:
                                    block = block[5:]
                                with self.lock:
                                    self.methods.append(payload[0])
                                    self.requests.append(decoder.decode(block))
                        if flags & 1:
                            with self.lock:
                                self.bodies.append(streams.pop(sid, b""))
                            # the static table of HPACK has ":status: 204" at 9 and ":status: 200" at 8
                            conn.sendall(frame(1, 0x5, sid, bytes([0x80 | (9 if self.status == 204 else 8)])))
        except OSError:
            return
        finally:
            conn.close()

    def notifications(self):
        with self.lock:
            out = []
            for body in self.bodies:
                try:
                    out.append(json.loads(body))
                except ValueError:
                    out.append(None)
            return out

    def wait_for(self, count, seconds=15):
        until = time.time() + seconds
        while time.time() < until:
            if len(self.notifications()) >= count:
                return True
            time.sleep(0.1)
        return len(self.notifications()) >= count

    def close(self):
        self.stopping = True
        self.listener.close()


class Schemas:
    """The schemas of an OpenAPI file; validation of the keywords that the data types of the API use (type, required, properties, items, minItems, enum, anyOf,
    allOf, pattern, format date-time and the markers readOnly and writeOnly). The files that are referenced from outside are read as strings."""

    def __init__(self, path, common_data=None):
        """common_data: the path of TS29571_CommonData.yaml, to resolve the data types of TS 29.571 that the file references (TunnelAddress, IpAddr, Uinteger, ...); without it they are read as strings"""
        with open(path) as f:
            self.doc = yaml.safe_load(f)
        self.common = None
        if common_data and os.path.exists(common_data):
            with open(common_data) as f:
                self.common = yaml.safe_load(f)

    def resolve(self, ref):
        if not ref.startswith("#/"):
            file, _, fragment = ref.partition("#")
            if not (self.common and file == "TS29571_CommonData.yaml" and fragment.startswith("/")):
                return {"type": "string"}  # a type of TS 29.571 (Uri, DateTime, NfInstanceId, ...)
            node = self.common
            for part in fragment[1:].split("/"):
                node = node[part]
            return node
        node = self.doc
        for part in ref[2:].split("/"):
            node = node[part]
        return node

    def validate(self, value, schema, where="$", direction=None):
        """The errors of a value against a schema; direction "request" or "response" applies readOnly (not in a request) and writeOnly (not in a response)"""
        errors = []
        if "$ref" in schema:
            return self.validate(value, self.resolve(schema["$ref"]), where, direction)
        for sub in schema.get("allOf", []):
            errors += self.validate(value, sub, where, direction)
        if "anyOf" in schema:
            if not any(not self.validate(value, sub, where, direction) for sub in schema["anyOf"]):
                errors.append("%s: no alternative of anyOf matches" % where)
            return errors
        kind = schema.get("type")
        if kind == "string":
            if not isinstance(value, str):
                return errors + ["%s: not a string" % where]
            if "enum" in schema and value not in schema["enum"]:
                errors.append("%s: %r is not one of %s" % (where, value, schema["enum"]))
            if "pattern" in schema and not re.search(schema["pattern"], value):
                errors.append("%s: %r does not match the pattern" % (where, value))
        elif kind == "integer":
            if not isinstance(value, int) or isinstance(value, bool):
                return errors + ["%s: not an integer" % where]
        elif kind == "number":
            if not isinstance(value, (int, float)) or isinstance(value, bool):
                return errors + ["%s: not a number" % where]
        elif kind == "boolean":
            if not isinstance(value, bool):
                return errors + ["%s: not a boolean" % where]
        elif kind == "array":
            if not isinstance(value, list):
                return errors + ["%s: not an array" % where]
            if len(value) < schema.get("minItems", 0):
                errors.append("%s: fewer than %d items" % (where, schema["minItems"]))
            for index, item in enumerate(value):
                errors += self.validate(item, schema.get("items", {}), "%s[%d]" % (where, index), direction)
        elif kind == "object" or "properties" in schema:
            if not isinstance(value, dict):
                return errors + ["%s: not an object" % where]
            for name in schema.get("required", []):
                if name in value:
                    continue
                sub = schema.get("properties", {}).get(name, {})
                flags = [sub] + ([self.resolve(sub["$ref"])] if "$ref" in sub else []) + [self.resolve(x["$ref"]) if "$ref" in x else x for x in sub.get("allOf", [])]
                if direction == "response" and any(f.get("writeOnly") for f in flags):
                    continue  # a write-only attribute is not in a response
                if direction == "request" and any(f.get("readOnly") for f in flags):
                    continue  # a read-only attribute is not in a request
                errors.append("%s: the required %s is missing" % (where, name))
            for name, item in value.items():
                sub = schema.get("properties", {}).get(name)
                if sub is None:
                    continue
                resolved = self.resolve(sub["$ref"]) if "$ref" in sub else sub
                flags = [resolved] + [self.resolve(x["$ref"]) if "$ref" in x else x for x in sub.get("allOf", [])]
                if direction == "request" and any(f.get("readOnly") for f in flags + [sub]):
                    errors.append("%s.%s: a read-only attribute is in a request" % (where, name))
                if direction == "response" and any(f.get("writeOnly") for f in flags + [sub]):
                    errors.append("%s.%s: a write-only attribute is in a response" % (where, name))
                errors += self.validate(item, sub, "%s.%s" % (where, name), direction)
        return errors


def wait_until(condition, seconds=15, step=0.2):
    until = time.time() + seconds
    while time.time() < until:
        if condition():
            return True
        time.sleep(step)
    return condition()
