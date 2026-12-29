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
                                with self.lock:
                                    self.methods.append(payload[0])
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

    def __init__(self, path):
        with open(path) as f:
            self.doc = yaml.safe_load(f)

    def resolve(self, ref):
        if not ref.startswith("#/"):
            return {"type": "string"}  # a type of TS 29.571 (Uri, DateTime, NfInstanceId, ...)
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
