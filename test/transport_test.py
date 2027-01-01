#!/usr/bin/env python3
"""Exercise the actual host executable; all state stays in build/transport-* ."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import signal
import hmac
import os
import resource
import secrets
import ssl
import re
import sys
import select
import queue
import threading
import traceback
from urllib.parse import quote, urlsplit
import socket
import struct
import subprocess
import tempfile
import time
import unittest

SERVER = None
HEARTBEAT_MS = None
HANDSHAKE_MS = None
TRACKER_PORT = None
ABUSE_COOLDOWN_MS = None


def exact(sock, count):
    result = bytearray()
    while len(result) < count:
        chunk = sock.recv(count - len(result))
        if not chunk:
            raise EOFError("connection closed")
        result.extend(chunk)
    return bytes(result)


def frame(opcode, data=b"", fin=True, mask=True):
    first = opcode | (0x80 if fin else 0)
    size = len(data)
    if size < 126:
        head = bytes([first, size | (0x80 if mask else 0)])
    elif size <= 65535:
        head = bytes([first, 126 | (0x80 if mask else 0)]) + struct.pack("!H", size)
    else:
        head = bytes([first, 127 | (0x80 if mask else 0)]) + struct.pack("!Q", size)
    if not mask:
        return head + data
    key = b"\x17\x37\x55\xa1"
    return head + key + bytes(c ^ key[i % 4] for i, c in enumerate(data))


def receive(sock, auto_ping=True):
    while True:
        head = exact(sock, 2)
        assert head[0] & 0x80 and not head[1] & 0x80
        size = head[1] & 127
        if size == 126:
            size = struct.unpack("!H", exact(sock, 2))[0]
        elif size == 127:
            size = struct.unpack("!Q", exact(sock, 8))[0]
        assert size <= 8 * 1024 * 1024
        opcode, data = head[0] & 15, exact(sock, size)
        if opcode == 9 and auto_ping:
            sock.sendall(frame(10, data))
            continue
        return opcode, data


def write_config(path, text):
    path.write_text(text)
    path.chmod(0o600)


def psk_context(key, caller, recipient, server=False):
    identity = f"mcd2-control-v1|{caller}|{recipient}"
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    if not server:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.set_psk_client_callback(lambda hint: (identity, key))
    else:
        context.set_psk_server_callback(lambda supplied: key if supplied == identity else b"")
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_2
    context.set_ciphers("PSK-AES128-GCM-SHA256")
    return context

def code_context(code, caller, recipient):
    """First contact by party code, as a friend's console does it."""
    secret = hashlib.pbkdf2_hmac("sha256", code.encode(), b"mcd2-party-v1", 100000, 48)[16:]
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.set_psk_client_callback(lambda hint: (f"mcd2-code-v1|{caller}|{recipient}", secret))
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_2
    context.set_ciphers("ECDHE-PSK-CHACHA20-POLY1305")
    return context


def x25519(scalar, u):
    """RFC 7748, independent of the server's code."""
    p, k = 2**255 - 19, int.from_bytes(scalar, "little") & ~7 & (2**255 - 1) | 2**254
    x1 = int.from_bytes(u, "little") & (2**255 - 1)
    x2, z2, x3, z3 = 1, 0, x1, 1
    for i in range(254, -1, -1):
        bit = k >> i & 1
        if bit:
            x2, z2, x3, z3 = x3, z3, x2, z2
        a, b, c, d = x2 + z2, x2 - z2, x3 + z3, x3 - z3
        aa, bb, da, cb = a * a % p, b * b % p, d * a % p, c * b % p
        e = aa - bb
        x3, z3 = (da + cb) ** 2 % p, x1 * (da - cb) ** 2 % p
        x2, z2 = aa * bb % p, e * (aa + 121665 * e) % p
        if bit:
            x2, z2, x3, z3 = x3, z3, x2, z2
    return (x2 * pow(z2, p - 2, p) % p).to_bytes(32, "little")


class Identity:
    """A console: its id is the fingerprint of its public key."""
    def __init__(self, token=None):
        self.token = token or secrets.token_hex(32)
        self.secret = hashlib.sha256(b"mcd2-key-v1|" + self.token.encode()).digest()
        self.public = x25519(self.secret, (9).to_bytes(32, "little")).hex()
        raw = bytearray(hashlib.sha256(b"mcd2-id-v1|" + self.public.encode()).digest()[:16])
        raw[6], raw[8] = raw[6] & 15 | 0x40, raw[8] & 63 | 0x80
        h = raw.hex()
        self.id = f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}"

    def pair_key(self, public, host, guest):
        return hmac.digest(x25519(self.secret, bytes.fromhex(public)), f"mcd2-pair-v2|{host}|{guest}".encode(), "sha256").hex()


def contact_proof(key, role, host_random, guest_random):
    return hmac.digest(bytes.fromhex(key), f"mcd2-proof-v2|{role}|{host_random}|{guest_random}".encode(), "sha256").hex()


def free_port():
    """Below the ports that the system hands out, so that nobody else takes it before the server starts."""
    while True:
        port = 20000 + secrets.randbelow(2500) * 4
        try:
            with socket.socket() as probe:
                probe.bind(("0.0.0.0", port))
                return port
        except OSError:
            pass


class FakeTurn:
    """STUN and the part of TURN (RFC 8656) that the payload uses. Every console looks as if it sat behind a
    router: with direct=False the address it is told leads nowhere, so that only the relay works."""
    COOKIE = 0x2112A442

    def __init__(self, direct, address):
        self.direct, self.user, self.password = direct, "user-" + "x" * 60, "secret"
        self.net = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.net.bind((address, 0))
        self.name = "%s:%d" % self.net.getsockname()
        self.relays, self.relayed, self.stale = {}, 0, True
        threading.Thread(target=self.run, daemon=True).start()

    def address(self, kind, where):
        ip = struct.unpack("!I", socket.inet_aton(where[0]))[0] ^ self.COOKIE
        return self.attribute(kind, struct.pack("!BBHI", 0, 1, where[1] ^ (self.COOKIE >> 16), ip))

    @staticmethod
    def attribute(kind, value):
        return struct.pack("!HH", kind, len(value)) + value + bytes(-len(value) % 4)

    def read(self, data):
        found, at = {}, 20
        while at < len(data):
            kind, size = struct.unpack("!HH", data[at:at + 4])
            if kind == 0x0008:
                signed = data[:2] + struct.pack("!H", at - 20 + 24) + data[4:at]
                key = hashlib.md5(f"{self.user}:realm:{self.password}".encode()).digest()
                found["signed"] = hmac.compare_digest(data[at + 4:at + 24], hmac.new(key, signed, "sha1").digest())
            found[kind] = data[at + 4:at + 4 + size]
            at += 4 + size + (-size % 4)
        return found

    def peer(self, value):
        port, ip = struct.unpack("!HI", value[2:])
        return socket.inet_ntoa(struct.pack("!I", ip ^ self.COOKIE)), port ^ (self.COOKIE >> 16)

    def run(self):
        while True:
            try:
                data, who = self.net.recvfrom(4096)
            except OSError:
                return
            kind, attributes = struct.unpack("!H", data[:2])[0], self.read(data)
            def reply(code, body):
                self.net.sendto(struct.pack("!HHI", code, len(body), self.COOKIE) + data[8:20] + body, who)
            if kind == 0x0001:
                reply(0x0101, self.address(0x0020, who if self.direct else ("192.0.2.1", who[1])))
            elif kind == 0x0016:
                relay, allowed = self.relays[who]
                to = self.peer(attributes[0x0012])
                if allowed:
                    self.relayed += 1
                    relay.sendto(attributes[0x0013], to)
            elif not attributes.get("signed") or attributes.get(0x0015) != b"nonce2":
                code = 1 if 0x0008 not in attributes else 38
                reply(kind | 0x0110, self.attribute(0x0009, bytes([0, 0, 4, code])) + self.attribute(0x0014, b"realm") +
                      self.attribute(0x0015, b"nonce2" if code == 38 else b"nonce1"))
            elif kind == 0x0003:
                assert attributes[0x0019][0] == 17 and attributes[0x0006] == self.user.encode()
                relay = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                relay.bind((self.net.getsockname()[0], 0))
                self.relays[who] = (relay, False)
                threading.Thread(target=self.forward, args=(relay, who), daemon=True).start()
                reply(0x0103, self.address(0x0016, relay.getsockname()))
            elif kind == 0x0008:
                self.relays[who] = (self.relays[who][0], True)
                reply(0x0108, b"")

    def forward(self, relay, who):
        while True:
            try:
                data, peer = relay.recvfrom(4096)
            except OSError:
                return
            self.relayed += 1
            body = self.address(0x0012, peer) + self.attribute(0x0013, data)
            self.net.sendto(struct.pack("!HHI", 0x0017, len(body), self.COOKIE) + secrets.token_bytes(12) + body, who)


class CountingRelay:
    """Forwards TCP and counts connections, as the guest's network provider sees them."""
    def __init__(self, address, target_port):
        self.target, self.count = (address, target_port), 0
        self.stalled, self.links = False, []
        self.listener = socket.create_server((address, 0))
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            try:
                near, _ = self.listener.accept()
            except OSError:
                return
            self.count += 1
            if self.stalled:  # a mobile network accepts the connection and then carries nothing
                self.links.append(near)
                continue
            try:
                far = socket.create_connection(self.target, timeout=3)
            except OSError:
                near.close()
                continue
            far.settimeout(None)
            self.links += near, far
            for source, sink in ((near, far), (far, near)):
                threading.Thread(target=self.pump, args=(source, sink), daemon=True).start()

    def stall(self, on):
        self.stalled = on
        for link in self.links:
            try:
                link.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        self.links = []

    @staticmethod
    def pump(source, sink):
        try:
            while data := source.recv(65536):
                sink.sendall(data)
            sink.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def local_ipv4():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.connect(("192.0.2.1", 9))  # Route lookup only; never sends a packet.
        return probe.getsockname()[0]

def local_ipv4s():
    addresses = []
    try:
        addresses.append(local_ipv4())
    except OSError:
        pass
    command = ["ifconfig"] if sys.platform == "darwin" else ["ip", "-o", "-4", "addr", "show"]
    try:
        output = subprocess.run(command, capture_output=True, text=True, timeout=1, check=True).stdout
        addresses.extend(re.findall(r"\binet\s+(\d+\.\d+\.\d+\.\d+)", output))
    except (OSError, subprocess.SubprocessError):
        pass
    def private(address):
        a, b, _, _ = map(int, address.split("."))
        return a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168)
    return list(dict.fromkeys(address for address in addresses if private(address)))

class FakeTracker:
    """The tracker over plain HTTP; it names the address it was told to name."""
    def __init__(self, address, port):
        self.named, self.entries, self.seen, self.pings = (address, port), {}, bytearray(), 0
        self.lobby, self.listed = {}, []
        self.closed = {}  # port of a console behind a closed router: an address that does not answer
        self.calls, self.statuses = [], []
        self.talks, self.turn, self.relays = {}, None, 0
        self.own_port = False  # name the port that the host announced
        self.changed = threading.Condition()
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            try:
                sock, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self.serve, args=(sock,), daemon=True).start()

    def serve(self, sock):
        entry = None
        try:
            head = bytearray()
            while not head.endswith(b"\r\n\r\n"):
                head.extend(exact(sock, 1))
            self.seen.extend(head)
            path = head.split()[1].decode()
            match = re.fullmatch(r"/v1/party/([0-9a-f]{32})(/host|/call|/tunnel)?", path) or re.fullmatch(r"(/v1)(/match)", path)
            assert match and b"user-agent: mcd2-payload/" in head.lower()
            if match[2] == "/call":
                caller = json.loads(exact(sock, int(re.search(rb"(?i)content-length: (\d+)", head)[1])))
                assert set(caller) == {"host", "port"}
                self.calls.append(caller)
                self.entries[match[1]]["sock"].sendall(frame(1, json.dumps({"call": caller | {"address": self.named[0]}}).encode(), mask=False))
                sock.sendall(b'HTTP/1.1 202 X\r\nContent-Length: 15\r\n\r\n{"called":true}')
                return
            if not match[2]:
                found = self.entries.get(match[1])
                body = json.dumps({"host": found["host"], "address": self.named[0], "port": self.closed.get(found["port"]) or (found["port"] if self.own_port else self.named[1]), "direct": found["port"] not in self.closed}
                                  if found else {"error": "not_found"}).encode()
                sock.sendall(f"HTTP/1.1 {200 if found else 404} X\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body)
                return
            key = re.search(rb"(?i)sec-websocket-key: (\S+)", head)[1]
            accept = base64.b64encode(hashlib.sha1(key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest())
            sock.sendall(b"HTTP/1.1 101 X\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + b"\r\n\r\n")
            while True:
                first, size = exact(sock, 2)
                size &= 127
                if size == 126:
                    size = struct.unpack("!H", exact(sock, 2))[0]
                mask, data = exact(sock, 4), exact(sock, size)
                data = bytes(c ^ mask[i % 4] for i, c in enumerate(data))
                self.seen.extend(data)
                assert first == 0x81
                if data == b"ping":
                    self.pings += 1
                    sock.sendall(frame(1, b"pong", mask=False))
                    continue
                message = json.loads(data)
                if path.endswith("/tunnel"):
                    assert set(message) == {"host", "data"} and len(message["data"]) <= 600
                    talk = secrets.token_hex(8)
                    self.talks[talk] = sock
                    self.entries[match[1]]["sock"].sendall(frame(1, json.dumps({"tunnel": message | {"id": talk}}).encode(), mask=False))
                    continue
                if "status" in message:
                    assert entry and set(message) == {"status"} and set(message["status"]) == {"players", "state", "public", "area"}
                    self.statuses.append(message["status"])
                    continue
                if "tunnel" in message:
                    self.talks[message["tunnel"]["id"]].sendall(frame(1, json.dumps({"data": message["tunnel"]["data"]}).encode(), mask=False))
                    continue
                if "relay" in message:
                    self.relays += 1
                    answer = {"username": self.turn.user, "credential": self.turn.password} if self.turn else {"error": "unavailable"}
                    sock.sendall(frame(1, json.dumps({"relay": {"id": message["relay"]} | answer}).encode(), mask=False))
                    continue
                if path == "/v1/match":
                    self.lobby_message(sock, message)
                    continue
                assert set(message) == {"host", "port", "lan", "owner"}
                entry = match[1]
                with self.changed:
                    holder = self.entries.get(entry)
                    if holder and holder["owner"] != message["owner"]:
                        entry = None
                        sock.sendall(frame(8, struct.pack("!H", 4009), mask=False))
                        return
                    if holder and holder["sock"] is not sock:
                        holder["sock"].sendall(frame(8, struct.pack("!H", 4000), mask=False))
                    self.entries[entry] = message | {"sock": sock}
                    self.changed.notify_all()
                sock.sendall(frame(1, json.dumps({"address": "203.0.113.9", "direct": message["port"] not in self.closed}).encode(), mask=False))
        except (OSError, EOFError):
            pass
        finally:
            self.lobby.pop(sock, None)
            with self.changed:
                if self.entries.get(entry, {}).get("sock") is sock:
                    self.entries.pop(entry)
                self.changed.notify_all()
            sock.close()

    def lobby_message(self, sock, message):
        """/v1/match of the Worker; its rules for story and level are tested there."""
        if "find" in message:
            me = self.lobby[sock]
            found = [{k: c[k] for k in ("host", "port", "key", "playing", "players", "story", "level", "difficulty")} | {"address": self.named[0]}
                     for c in list(self.lobby.values())
                     if c["host"] != me["host"] and c["free"] >= me["players"] and (c["state"] == "open" or me["host"] > c["host"])]
            found.sort(key=lambda c: not c["playing"])
            sock.sendall(frame(1, json.dumps({"candidates": found}).encode(), mask=False))
            return
        assert set(message) == {"host", "port", "lan", "key", "owner", "state", "playing", "players", "free", "story", "level", "difficulty"}
        first = sock not in self.lobby
        self.lobby[sock] = message
        self.listed.append(message)
        if first:
            sock.sendall(frame(1, b'{"address":"203.0.113.9","direct":true}', mask=False))

    def wait(self, count):
        with self.changed:
            assert self.changed.wait_for(lambda: len(self.entries) == count, timeout=6), self.entries.keys()


class LocalTracker:
    """The real Worker, started by hand in ../mcd2-directory (see its README); --tracker-port."""
    def __init__(self, port):
        self.port = port

    def direct(self, code):
        party = hashlib.pbkdf2_hmac("sha256", code.encode(), b"mcd2-party-v1", 100000, 16).hex()
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as sock:
            sock.sendall(f"GET /v1/party/{party} HTTP/1.1\r\nHost: localhost\r\nUser-Agent: mcd2-payload/1\r\n"
                         "Connection: close\r\n\r\n".encode())
            reply = b""
            while chunk := sock.recv(4096):
                reply += chunk
        return b" 200 " in reply.split(b"\r\n", 1)[0] and b'"direct":true' in reply

    def wait(self, code, present):
        deadline = time.monotonic() + 8
        while self.direct(code) != present:
            assert time.monotonic() < deadline, "the tracker did not follow the party"
            time.sleep(1)


class PartySocket:
    """Keep a real game websocket alive while synchronous save requests run."""
    def __init__(self, sock):
        self.sock = sock
        self.events = queue.Queue()
        self.party = {}  # as the game was last told
        self.stopping = threading.Event()
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _read(self):
        try:
            while not self.stopping.is_set():
                opcode, body = receive(self.sock)
                if opcode == 8:
                    raise EOFError("party websocket closed before the test finished")
                if opcode != 1:
                    continue
                message = json.loads(body)
                if message.get("type") != "message":
                    continue
                self.sock.sendall(frame(1, json.dumps(
                    {"type": "sequenceAck", "sequenceId": message["sequenceId"]},
                    separators=(",", ":")).encode()))
                data = message["data"]
                body = json.loads(data["body"])
                if data["topic"] == "Party" and "party" in body:
                    self.party = body["party"]
                self.events.put((data["topic"], data["event"], body))
        except (OSError, EOFError, KeyError, ValueError) as error:
            if not self.stopping.is_set():
                self.events.put(error)

    def wait_event(self, topic, event, seconds=4):
        deadline = time.monotonic() + seconds
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AssertionError(f"party did not publish {topic}/{event}")
            item = self.events.get(timeout=remaining)
            if isinstance(item, BaseException):
                raise AssertionError("party websocket failed during real save flow") from item
            actual_topic, actual_event, body = item
            if actual_topic == "Error":
                raise AssertionError("party preparation reported an error")
            if actual_topic == topic and actual_event == event:
                return body

    def close(self):
        self.stopping.set()
        try:
            try:
                self.sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            # Keep the descriptor valid until its reader observes shutdown.
            self.reader.join(timeout=1)
            if self.reader.is_alive():
                blocked = sys._current_frames().get(self.reader.ident)
                if blocked is not None:
                    traceback.print_stack(blocked)
                raise AssertionError("party websocket reader did not stop")
        finally:
            self.sock.close()

class Surface(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        build = Path(SERVER).resolve().parent
        cls.work = tempfile.TemporaryDirectory(prefix="transport-", dir=build)
        cls.root = Path(cls.work.name)
        cls.data = cls.root / "data"
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            cls.port = probe.getsockname()[1]
        cls.config = cls.root / "server.conf"
        cls.addresses = local_ipv4s()
        cls.peer_keys = {name: secrets.token_hex(32) for name in ("peer-a", "peer-b", "peer-c")}
        cls.peer_ips = {}
        records = ""
        if cls.addresses:
            cls.peer_ips = {"peer-a": cls.addresses[0], "peer-b": cls.addresses[0],
                            "peer-c": cls.addresses[min(1, len(cls.addresses) - 1)]}
            records = f"advertise={cls.addresses[0]}\n" + "".join(
                f"peer={name},https://{cls.peer_ips[name]}:{free_port()},{key}\n"
                for name, key in cls.peer_keys.items())
        write_config(cls.config, f"bind=0.0.0.0\nport={cls.port}\ndata_dir={cls.data}\npatch=false\n" + records)
        cls.observed_secrets = []
        cls.logs = cls.root / "stderr.log"
        cls.log_handle = cls.logs.open("wb")
        cls.proc = cls.start()
        cls.wait_ready(cls.proc)
        cls.identity = json.loads((cls.data / "identity.json").read_text())

    @classmethod
    def start(cls, config=None, **kwargs):
        return subprocess.Popen([str(Path(SERVER).resolve()), "--config", str(config or cls.config)],
                                stdout=cls.log_handle, stderr=cls.log_handle, **kwargs)

    @classmethod
    def wait_ready(cls, proc, port=None):
        deadline = time.monotonic() + 4
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                raise AssertionError("server exited before ready")
            try:
                with socket.create_connection(("127.0.0.1", port or cls.port), timeout=0.1) as sock:
                    sock.sendall(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
                    if sock.recv(200).startswith(b"HTTP/1.1 200"):
                        return
            except OSError:
                time.sleep(0.02)
        raise AssertionError("server did not become ready")

    @classmethod
    def tearDownClass(cls):
        if cls.proc.poll() is None:
            cls.proc.send_signal(signal.SIGTERM)
        cls.proc.wait(timeout=15)
        cls.log_handle.close()
        logs = cls.logs.read_text(errors="replace")
        assert cls.identity["token"] not in logs, "identity token leaked into logs"
        assert not any(key in logs for key in cls.peer_keys.values()), "pairing key leaked into logs"
        assert "sensitive-probe-token" not in logs, "request authorization leaked into logs"
        assert not any(secret in logs for secret in cls.observed_secrets), "websocket token leaked into logs"
        cls.work.cleanup()

    patience = 2

    def request(self, request, host="127.0.0.1", tls=False, key=None, port=None,
                peer="peer-a", caller=None, recipient=None, source=None):
        port = port or self.port
        authority = f"Host: 127.0.0.1:{port}".encode()
        request = request.replace(b"Host: x\r\n", authority + b"\r\n").replace(b"Host: localhost\r\n", authority + b"\r\n")
        if b"host:" not in request.split(b"\r\n\r\n", 1)[0].lower():
            request = request.replace(b"\r\n", b"\r\n" + authority + b"\r\n", 1)
        if tls and not self.peer_ips:
            self.skipTest("paired TLS requires a local LAN interface")
        raw = socket.create_connection((host, port), timeout=self.patience,
                                       source_address=(source, 0) if source else None)
        sock = psk_context(bytes.fromhex(key or self.peer_keys[peer]), caller or peer,
                           recipient or self.identity["id"]).wrap_socket(raw, server_hostname=None) if tls else raw
        with sock:
            sock.sendall(request)
            if not tls:
                sock.shutdown(socket.SHUT_WR)
            return self.read_response(sock)

    def read_response(self, sock):
        result = bytearray()
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            result.extend(chunk)
        head, body = bytes(result).split(b"\r\n\r\n", 1)
        fields = dict(line.split(b": ", 1) for line in head.split(b"\r\n")[1:])
        self.assertEqual(int(fields[b"Content-Length"]), len(body))
        self.assertEqual(fields[b"Connection"], b"close")
        return int(head.split()[1]), body

    def websocket(self, query="", coalesced=b"", expect_connected=True, port=None):
        port = port or self.port
        sock = socket.create_connection(("127.0.0.1", port), timeout=2)
        key = "dGhlIHNhbXBsZSBub25jZQ=="
        request = (f"GET /websocket/client{query} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\n"
                   f"Connection: keep-alive, Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n"
                   "Sec-WebSocket-Protocol: json.reliable.webpubsub.azure.v1\r\n\r\n")
        sock.sendall(request.encode() + coalesced)
        response = bytearray()
        while not response.endswith(b"\r\n\r\n"):
            response.extend(exact(sock, 1))
        self.assertTrue(response.startswith(b"HTTP/1.1 101"))
        accept = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest())
        self.assertIn(b"Sec-WebSocket-Accept: " + accept, response)
        if not expect_connected:
            return sock, None
        opcode, data = receive(sock)
        self.assertEqual(opcode, 1)
        connected = json.loads(data)
        self.assertEqual(connected["event"], "connected")
        self.observed_secrets.append(connected["reconnectionToken"])
        return sock, connected

    def until(self, sock, wanted):
        for _ in range(70):
            opcode, body = receive(sock)
            if opcode == wanted:
                return body
        self.fail("expected frame never arrived")

    def test_http_framing(self):
        cases = [
            (b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n", 200),
            (b"GET /healthz HTTP/1.1\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n", 400),
            (b"GET /healthz HTTP/1.1\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n", 400),
            (b"GET /healthz HTTP/1.1\r\nContent-Length: 0\r\nTransfer-Encoding:\r\n\r\n", 400),
            (b"GET /healthz HTTP/1.1\r\nContent-Length: +1\r\n\r\n", 400),
            (b"GET /healthz HTTP/1.1\r\nContent-Length: 8388609\r\n\r\n", 413),
            (b"GET /healthz HTTP/1.1\r\nHost: x\x00y\r\n\r\n", 400),
            (b"GET /%2e%2e/identity.json HTTP/1.1\r\nHost: x\r\n\r\n", 400),
            (b"GET /x%00 HTTP/1.1\r\nHost: x\r\n\r\n", 400),
            (b"GET /x?foo=%00 HTTP/1.1\r\nHost: x\r\n\r\n", 400),
            (b"GET /healthz HTTP/1.1\r\nX: " + b"a" * 17000 + b"\r\n\r\n", 431),
        ]
        for request, expected in cases:
            with self.subTest(expected=expected, request=request[:45]):
                self.assertEqual(self.request(request)[0], expected)

    def test_negotiated_initial_party_visibility(self):
        """Everything that the game may choose, but "anyone can join" stays closed."""
        closed = {"PUBLIC": "PRIVATE"}
        variants = [(name, closed.get(name, name)) for name in ("PUBLIC", "FRIENDS", "PRIVATE", "LOCKED")]
        variants += [(f"ESpicewoodPartyType::{name}", closed.get(name, name))
                     for name in ("PUBLIC", "FRIENDS", "PRIVATE", "LOCKED")]
        variants.append((None, "PRIVATE"))
        for number, (requested, expected) in enumerate(variants):
            with self.subTest(requested=requested):
                port = free_port()
                config = self.root / f"visibility-{number}.conf"
                write_config(config, f"port={port}\ndata_dir={self.root / f'visibility-{number}'}\npatch=false\n")
                proc = self.start(config)
                sockets = []
                try:
                    self.wait_ready(proc, port)
                    query = "" if requested is None else "?partyType=" + quote(requested, safe="")
                    status, body = self.request(
                        f"GET /websocket/client/negotiate{query} HTTP/1.1\r\nHost: x\r\n\r\n".encode(),
                        port=port)
                    self.assertEqual(status, 200)
                    first_url = urlsplit(json.loads(body)["url"])
                    self.assertEqual(first_url.scheme, "ws")
                    self.assertEqual((first_url.hostname, first_url.port), ("127.0.0.1", port))
                    # A later negotiation cannot rewrite the first URL's context.
                    status, other = self.request(
                        b"GET /websocket/client/negotiate?partyType=FRIENDS HTTP/1.1\r\nHost: x\r\n\r\n",
                        port=port)
                    self.assertEqual(status, 200)
                    other_url = urlsplit(json.loads(other)["url"])
                    sock, _ = self.websocket("?" + first_url.query if first_url.query else "", port=port)
                    active = PartySocket(sock)
                    sockets.append(active)
                    party = active.wait_event("Party", "PartyCreated")["party"]
                    self.assertEqual(party["type"], expected)
                    if number == 0:
                        sock, connected = self.websocket("?" + other_url.query, port=port)
                        second = PartySocket(sock)
                        sockets.append(second)
                        retained = second.wait_event("Party", "PartyCreated")["party"]
                        self.assertEqual((retained["id"], retained["type"]), (party["id"], "PRIVATE"))
                        # Reliable reconnects lose the original URL query. Even an
                        # explicit different preference cannot rewrite this room.
                        reconnect = ("?awps_connection_id=" + connected["connectionId"] +
                                     "&awps_reconnection_token=" + connected["reconnectionToken"] +
                                     "&partyType=LOCKED")
                        sock, _ = self.websocket(reconnect, port=port)
                        resumed = PartySocket(sock)
                        sockets.append(resumed)
                        retained = resumed.wait_event("Party", "PartyCreated")["party"]
                        self.assertEqual((retained["id"], retained["type"]), (party["id"], "PRIVATE"))
                finally:
                    for active in reversed(sockets):
                        active.close()
                    if proc.poll() is None:
                        proc.send_signal(signal.SIGTERM)
                    proc.wait(timeout=5)

    def test_invalid_initial_party_visibility(self):
        invalid = ("", "public", "UNKNOWN", "1", "ESpicewoodPartyType::UNKNOWN",
                   "ESpicewoodPartyType::PUBLIC::PRIVATE", "X" * 120)
        queries = ["partyType=" + quote(value, safe="") for value in invalid]
        queries.append("partyType=PUBLIC&partyType=PRIVATE")
        for query in queries:
            with self.subTest(query=query):
                status, _ = self.request(
                    f"GET /websocket/client/negotiate?{query} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
                self.assertEqual(status, 400)
                handshake = (
                    f"GET /websocket/client?{query} HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n"
                    "Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
                    "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                    "Sec-WebSocket-Protocol: json.reliable.webpubsub.azure.v1\r\n\r\n")
                self.assertEqual(self.request(handshake.encode())[0], 400)

    def test_body_limit_and_short_body(self):
        body = b"x" * (8 * 1024 * 1024)
        self.assertEqual(self.request(b"POST /unknown HTTP/1.1\r\nContent-Length: 8388608\r\n\r\n" + body)[0], 404)
        self.assertEqual(self.request(b"POST /unknown HTTP/1.1\r\nContent-Length: 5\r\n\r\nxx")[0], 400)

    def test_peer_tls_commits_exact_eight_mib_owner_hero(self):
        if not self.addresses:
            self.skipTest("real paired save flow requires a LAN interface")
        self.paired_save_flow(self.addresses[0])

    def test_pairing_through_a_local_tunnel(self):
        """Each console reaches the other on its own 127.0.0.1, as with ps5-tailscale."""
        self.paired_save_flow("127.0.0.1")

    def test_unreachable_guest_is_called_back(self):
        """The host knows no address for the guest and only uses connections the guest opened."""
        if not self.addresses:
            self.skipTest("requires a LAN interface")
        self.paired_save_flow(self.addresses[0], dial=True)

    def test_join_by_party_code_alone(self):
        """No console is configured: the code finds the host and proves the right to join."""
        if not self.addresses:
            self.skipTest("requires a LAN interface")
        self.paired_save_flow(self.addresses[0], dial=True, by_code=True)

    def test_join_through_the_real_tracker(self):
        if not TRACKER_PORT:
            self.skipTest("needs a locally running tracker")
        self.paired_save_flow(self.addresses[0], dial=True, by_code=True, local=LocalTracker(TRACKER_PORT))

    def test_party_code_contact_is_bound_to_one_console(self):
        """Whoever has the code can only ask for a key, and only for an id that is its own."""
        if not self.addresses:
            self.skipTest("requires a LAN interface")
        port, data = free_port(), self.root / "contact"
        tracker = FakeTracker(self.addresses[0], port)
        config = self.root / "contact.conf"
        write_config(config, f"bind=0.0.0.0\nport={port}\nadvertise={self.addresses[0]}\ndata_dir={data}\npatch=false\n"
                     f"tracker=127.0.0.1:{tracker.port}\n"
                     f"peer=configured,https://{self.addresses[0]}:{free_port()},{secrets.token_hex(32)}\n")
        process = self.start(config)
        party = None
        try:
            self.wait_ready(process, port)
            host = json.loads((data / "identity.json").read_text())["id"]
            sock, _ = self.websocket(port=port)
            party = PartySocket(sock)
            code = party.wait_event("Party", "PartyCreated")["party"]["code"]
            tracker.wait(1)

            def exchange(sock, body, path, method):
                sock.sendall(f"{method} {path} HTTP/1.1\r\nHost: peer\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body)
                head = bytearray()
                while not head.endswith(b"\r\n\r\n"):
                    head.extend(exact(sock, 1))
                size = int(re.search(rb"(?i)content-length: (\d+)", head)[1])
                return int(head.split()[1]), json.loads(exact(sock, size) or b"null")

            def ask(who, claim=None, path="/peer/pair", method="POST", secret=code, proof=None):
                """Returns the status and the key. claim: an id that may belong to somebody else."""
                claim, random = claim or who.id, secrets.token_hex(32)
                raw = socket.create_connection((self.addresses[0], port), timeout=2)
                with code_context(secret, claim, host).wrap_socket(raw) as sock:
                    status, shown = exchange(sock, json.dumps({"public": who.public, "random": random}).encode(), path, method)
                    if status != 200:
                        return status, None
                    self.assertEqual(set(shown), {"public", "random"})
                    self.assertEqual(host_identity.public, shown["public"])
                    key = who.pair_key(shown["public"], host, claim)
                    status, answer = exchange(sock, json.dumps({"proof": proof or contact_proof(key, "guest", shown["random"], random)}).encode(), path, method)
                    if status != 200:
                        return status, None
                    self.assertEqual(answer, {"proof": contact_proof(key, "host", shown["random"], random)})
                return status, key

            def call(who, key, path="/peer/nothing", body=b"", method="GET"):
                raw = socket.create_connection((self.addresses[0], port), timeout=2)
                with psk_context(bytes.fromhex(key), who.id, host).wrap_socket(raw) as sock:
                    sock.sendall(f"{method} {path} HTTP/1.1\r\nHost: peer\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body)
                    return self.read_response(sock)[0]

            host_identity = Identity(json.loads((data / "identity.json").read_text())["token"])
            self.assertEqual(host_identity.id, host)
            friend, liar = Identity(), Identity()
            status, key = ask(friend)
            self.assertEqual(status, 200)
            self.observed_secrets.append(key)
            self.assertEqual(ask(friend), (200, key))  # the same console again
            self.assertEqual(ask(liar, claim=friend.id)[0], 403)  # its id does not belong to this key
            self.assertEqual(ask(liar, claim="configured")[0], 403)
            thief = Identity()
            thief.public, thief.id = friend.public, friend.id  # knows all that the friend shows to others
            self.assertEqual(ask(thief)[0], 403)
            self.assertEqual(ask(friend, proof="x")[0], 403)
            for path in ("/peer/party/join", "/peer/park", "/peer/characters/x", "/healthz"):
                self.assertEqual(ask(friend, path=path)[0], 403)
            with self.assertRaises((ssl.SSLError, OSError)):
                ask(friend, secret="ABCD2345")
            # The agreed key still works, also after all that.
            self.assertEqual(call(friend, key), 404)
            # Deep nesting and large bodies must not hurt the server; only hero saves are large.
            for body, expected in ((b'{"a":' * 1000, 400), (b'{"userId":"' + friend.id.encode() + b'","x":' + b"[" * 2000 + b"]" * 2000 + b"}", 400),
                                   (b"[" + b"0," * 40000 + b"0]", 413)):
                answer = call(friend, key, "/peer/party/join", body, "POST")
                self.assertIn(answer, (expected, 403))
                self.assertEqual(call(friend, key), 404)
            self.assertEqual(call(friend, key, "/peer/party/join", b" " * 70000, "POST"), 413)
            # One address cannot take all the places.
            results = [ask(Identity())[0] for _ in range(5)]
            self.assertEqual(results, [200, 200, 200, 409, 409])
            # Hanging up during the handshake counts as a failed attempt.
            for _ in range(8):
                socket.create_connection((self.addresses[0], port), timeout=2).close()
                time.sleep(0.02)
            time.sleep(0.1)
            with self.assertRaises((ssl.SSLError, OSError)):
                ask(friend)
            time.sleep(ABUSE_COOLDOWN_MS / 1000 + 0.2)
            self.assertEqual(ask(friend)[0], 200)
        finally:
            tracker.listener.close()
            if party:
                party.close()
            process.terminate()
            process.wait(timeout=5)

    def consoles(self, name, count, tracker):
        """Consoles with default settings and a game in camp."""
        made = []
        for i in range(count):
            port = free_port()
            config = self.root / f"{name}-{i}.conf"
            write_config(config, f"bind=0.0.0.0\nport={port}\ndata_dir={self.root}/{name}-{i}\npatch=false\ntracker={self.addresses[0] if isinstance(tracker, LocalTracker) else '127.0.0.1'}:{tracker.port}\n")
            process = self.start(config)
            self.made = [*getattr(self, "made", []), process]
            self.addCleanup(process.wait, 8)
            self.addCleanup(process.terminate)
            self.wait_ready(process, port)
            sock, _ = self.websocket(port=port)
            sock.settimeout(None)
            sock = PartySocket(sock)
            self.addCleanup(sock.close)
            hero = f"a{i}000000-0000-4000-8000-000000001001"
            self.json_call(port, "POST", "/spicewood/characters/online", {"id": hero, "playerType": "PLAYER", "data": "", "skin": "SW.Skin.Valorie"})
            self.json_call(port, "PUT", "/spicewood/profiles/characters/primary", {"characterId": hero, "userType": "MAIN"})
            sock.wait_event("Party", "PartyCreated")
            made.append((port, sock, hero))
        return made

    def json_call(self, port, method, path, value, status=200):
        body = json.dumps(value).encode()
        answer = self.request(f"{method} {path} HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body, port=port)
        self.assertEqual(answer[0], status, answer)

    def search(self, console):
        port, sock, _ = console
        self.json_call(port, "POST", "/spicewood/matchmaking/", {"preferredRegions": ["WestEurope"], "partyId": sock.party["id"]})
        sock.wait_event("Matchmaking", "MatchMakingStarted")

    def test_strangers_find_each_other(self):
        """Two consoles search at the same time; one becomes the host and both heroes are in its game."""
        if not self.addresses:
            self.skipTest("requires a LAN interface")
        tracker = FakeTracker(self.addresses[0], 0)
        self.addCleanup(tracker.listener.close)
        self.strangers("match", tracker)
        self.assertEqual({(m["story"], m["level"], m["difficulty"]) for m in tracker.listed}, {(0, 1, 1)})
        # The statistics: how many, and what they do. Only the host speaks for a party, and only about changes.
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline and not any(s["players"] == 2 for s in tracker.statuses):
            time.sleep(0.05)
        seen = [(s["players"], s["state"], s["public"], s["area"]) for s in tracker.statuses]
        self.assertEqual(seen.count((2, "camp", True, "")), 1, seen)

    def test_strangers_meet_through_the_real_server(self):
        if not TRACKER_PORT:
            self.skipTest("requires --tracker-port")
        self.strangers("real", LocalTracker(TRACKER_PORT))

    def strangers(self, name, tracker):
        consoles = self.consoles(name, 2, tracker)
        for console in consoles:
            self.search(console)
        for _, sock, _ in consoles:
            party = sock.wait_event("Matchmaking", "MatchMakingPartyCreated", 12)["party"]
            self.assertEqual((len(party["partyMembers"]), party["type"]), (2, "PUBLIC"))
            sock.wait_event("GameServer", "ServerRequested", 8)
        # Exactly one of them is the host, and it has both heroes.
        answers = [[self.request(f"GET /spicewood/gameserver/characters/id/{hero} HTTP/1.1\r\n\r\n".encode(), port=port)[0] for _, _, hero in consoles]
                   for port, _, _ in consoles]
        self.assertEqual(answers.count([200, 200]), 1, answers)

    def test_failed_accept_does_not_stop_the_payload(self):
        """Too few file descriptors stand in for a console that ends our sockets."""
        port = free_port()
        config = self.root / "accept.conf"
        write_config(config, f"bind=127.0.0.1\nport={port}\ndata_dir={self.root}/accept\npatch=false\n")
        process = self.start(config, preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_NOFILE, (16, 16)))
        try:
            self.wait_ready(process, port)
            held = []
            for _ in range(20):
                try:
                    held.append(socket.create_connection(("127.0.0.1", port), timeout=2))
                except OSError:
                    pass
            time.sleep(1)
            for sock in held:
                sock.close()
            time.sleep(1)
            self.assertIsNone(process.poll())
            self.wait_ready(process, port)
        finally:
            process.terminate()
            process.wait(timeout=8)

    def reverse_party(self, both_closed=False):
        if not self.addresses:
            self.skipTest("requires a LAN interface")
        tracker = FakeTracker(self.addresses[0], 0)
        tracker.own_port = True
        self.addCleanup(tracker.listener.close)
        made = iter([free_port(), free_port()])
        # The ports have to be known before the consoles announce themselves.
        ports, original = list(made), globals()["free_port"]
        tracker.closed = {port: original() for port in (ports if both_closed else ports[:1])}
        sequence = iter(ports)
        globals()["free_port"] = lambda: next(sequence)
        try:
            consoles = self.consoles(f"reverse-{ports[0]}", 2, tracker)
        finally:
            globals()["free_port"] = original
        tracker.wait(2)
        time.sleep(0.5)
        return tracker, consoles

    def test_host_behind_a_closed_router_calls_back(self):
        """Nobody can connect to the host; the friend can be reached, so the host connects to the friend."""
        tracker, (host, friend) = self.reverse_party()
        self.json_call(friend[0], "PUT", "/spicewood/parties/join/code", {"code": host[1].party["code"]})
        friend[1].wait_event("Party", "SelfJoined")
        host[1].wait_event("Party", "PlayerJoined")
        self.assertEqual([c["port"] for c in tracker.calls], [friend[0]])
        time.sleep(4)  # longer than the grace time: both directions keep working
        for _, sock, _ in (host, friend):
            self.assertEqual([m["status"] for m in sock.party["partyMembers"]], ["CONNECTED"] * 2)
        self.json_call(host[0], "POST", f"/spicewood/parties/{host[1].party['id']}/gamesession", {"preferredRegions": ["WestEurope"]})
        friend[1].wait_event("GameServer", "ServerRequested")
        self.assertEqual(self.request(f"GET /spicewood/gameserver/characters/id/{friend[2]} HTTP/1.1\r\n\r\n".encode(), port=host[0])[0], 200)

    def both_unreachable(self, direct):
        self.patience = 20
        """Neither console accepts connections; they meet through both routers, or through the relay."""
        turn = FakeTurn(direct, self.addresses[0])
        self.addCleanup(turn.net.close)
        os.environ["MCD_RELAY"] = turn.name
        try:
            tracker, (host, friend) = self.reverse_party(both_closed=True)
        finally:
            del os.environ["MCD_RELAY"]
        tracker.turn = None if direct else turn
        self.json_call(friend[0], "PUT", "/spicewood/parties/join/code", {"code": host[1].party["code"]})
        friend[1].wait_event("Party", "SelfJoined")
        host[1].wait_event("Party", "PlayerJoined")
        self.assertEqual((tracker.calls, tracker.relays), ([], 0 if direct else 1))
        time.sleep(4.5)  # longer than the grace time
        for _, sock, _ in (host, friend):
            self.assertEqual([m["status"] for m in sock.party["partyMembers"]], ["CONNECTED"] * 2)
        self.json_call(host[0], "POST", f"/spicewood/parties/{host[1].party['id']}/gamesession", {"preferredRegions": ["WestEurope"]})
        friend[1].wait_event("GameServer", "ServerRequested")
        # A hero goes to the host and, changed and much larger, back to its owner.
        answer = self.request(f"GET /spicewood/gameserver/characters/id/{friend[2]} HTTP/1.1\r\n\r\n".encode(), port=host[0])
        self.assertEqual(answer[0], 200)
        target = urlsplit(json.loads(answer[1])["sasUrl"]["url"])
        save = json.dumps({"SerializeMeta": {"InternalVersion": 0, "HardFormat": "CharacterSaveV1", "SoftVersion": 2, "FormatHash": 1},
                           "CharacterSaveV1": {"MetaData": {"Level": 7}, "Filler": "x" * 300000}}).encode()
        begin = time.monotonic()
        status = self.request(f"PUT {target.path}?{target.query} HTTP/1.1\r\nx-ms-blob-type: BlockBlob\r\nContent-Length: {len(save)}\r\n\r\n".encode() + save, port=host[0])
        self.assertEqual(status[0], 201, status)
        self.assertLess(time.monotonic() - begin, 5)
        self.assertEqual(turn.relayed > 0, not direct)
        # The tunnel breaks; the guest makes a new one before the party gives it up.
        process = next(p for p in self.made if f"-0.conf" in p.args[-1])
        process.send_signal(signal.SIGSTOP)
        time.sleep(1.6)
        process.send_signal(signal.SIGCONT)
        time.sleep(7)
        for _, sock, _ in (host, friend):
            self.assertEqual([m["status"] for m in sock.party["partyMembers"]], ["CONNECTED"] * 2)

    def test_two_closed_routers_directly(self):
        self.both_unreachable(True)

    def test_two_closed_routers_through_the_relay(self):
        self.both_unreachable(False)

    def test_two_closed_routers_give_a_clear_answer(self):
        self.patience = 30
        turn = FakeTurn(False, self.addresses[0])  # no way through the routers, and the server offers no relay
        self.addCleanup(turn.net.close)
        os.environ["MCD_RELAY"] = turn.name
        try:
            tracker, (host, friend) = self.reverse_party(both_closed=True)
        finally:
            del os.environ["MCD_RELAY"]
        self.json_call(friend[0], "PUT", "/spicewood/parties/join/code", {"code": host[1].party["code"]}, 502)
        self.assertEqual(tracker.calls, [])
        self.assertIn(b"Neither your console nor the host's accepts connections", self.logs.read_bytes())

    def test_playing_alone_needs_no_server(self):
        """The party server does not answer; a solo mission starts at once all the same."""
        if not self.addresses:
            self.skipTest("requires a LAN interface")
        nowhere = type("Nowhere", (), {"port": free_port()})
        (port, sock, hero), = self.consoles("solo", 1, nowhere)
        begin = time.monotonic()
        self.json_call(port, "POST", f"/spicewood/parties/{sock.party['id']}/gamesession", {"preferredRegions": ["WestEurope"]})
        sock.wait_event("GameServer", "ServerRequested")
        sock.wait_event("Party", "ServerReady")
        self.assertLess(time.monotonic() - begin, 1)
        self.assertEqual(self.request(f"GET /spicewood/gameserver/characters/id/{hero} HTTP/1.1\r\n\r\n".encode(), port=port)[0], 200)

    def test_nobody_found_starts_a_public_game(self):
        if not self.addresses:
            self.skipTest("requires a LAN interface")
        tracker = FakeTracker(self.addresses[0], 0)
        self.addCleanup(tracker.listener.close)
        console, = self.consoles("alone", 1, tracker)
        self.search(console)
        party = console[1].wait_event("Matchmaking", "MatchMakingPartyCreated", 12)["party"]
        self.assertEqual((len(party["partyMembers"]), party["type"]), (1, "PUBLIC"))
        console[1].wait_event("GameServer", "ServerRequested")
        console[1].wait_event("Party", "ServerReady")

    def test_short_outage_does_not_end_the_party(self):
        """More timeouts than refused attempts are allowed, but shorter than the grace time."""
        if not self.addresses:
            self.skipTest("requires a LAN interface")
        ports = [free_port() for _ in range(2)]
        relay = CountingRelay(self.addresses[0], ports[0])
        tracker = FakeTracker(self.addresses[0], relay.port)
        processes, sockets = [], []
        try:
            for i, port in enumerate(ports):
                config = self.root / f"outage-{i}.conf"
                write_config(config, f"bind=0.0.0.0\nport={port}\ndata_dir={self.root}/outage-{i}\npatch=false\ntracker=127.0.0.1:{tracker.port}\n")
                processes.append(self.start(config))
                self.wait_ready(processes[-1], port)
                sock, _ = self.websocket(port=port)
                sock.settimeout(None)
                sockets.append(PartySocket(sock))
                sockets[i].wait_event("Party", "PartyCreated")
            tracker.wait(2)
            party = sockets[0].party
            body = json.dumps({"code": party["code"]}).encode()
            self.assertEqual(self.request(f"PUT /spicewood/parties/join/code HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body, port=ports[1])[0], 200)
            sockets[1].wait_event("Party", "SelfJoined")
            time.sleep(1.5)
            relay.stall(True)
            time.sleep(2)
            relay.stall(False)
            time.sleep(5.5)  # longer than the grace time of this build
            for sock in sockets:
                self.assertEqual(sock.party["id"], party["id"])
                self.assertEqual([m["status"] for m in sock.party["partyMembers"]], ["CONNECTED"] * 2)
        finally:
            tracker.listener.close()
            relay.listener.close()
            for sock in sockets:
                sock.close()
            for process in processes:
                process.terminate()
            for process in processes:
                process.wait(timeout=8)

    def test_four_consoles_host_leaves(self):
        self.four_consoles("leaves")

    def test_four_consoles_host_switched_off(self):
        self.four_consoles("off")

    def four_consoles(self, end):
        """A full party by code; then the host goes, and the others stay together and start a new game."""
        if not self.addresses:
            self.skipTest("requires a LAN interface")
        ports = [free_port() for _ in range(4)]
        tracker = FakeTracker(self.addresses[0], ports[0])
        tracker.own_port = True
        processes, sockets, codes = [], [], []
        try:
            for i, port in enumerate(ports):
                config = self.root / f"four-{i}.conf"
                write_config(config, f"bind=0.0.0.0\nport={port}\ndata_dir={self.root}/four-{i}\npatch=false\ntracker=127.0.0.1:{tracker.port}\n")
                processes.append(self.start(config))
                self.wait_ready(processes[-1], port)
                sock, _ = self.websocket(port=port)
                sock.settimeout(None)
                sockets.append(PartySocket(sock))
                hero = f"f{i}000000-0000-4000-8000-000000001001"
                for method, path, value in (
                        ("POST", "/spicewood/characters/online", {"id": hero, "playerType": "PLAYER", "data": "", "skin": "SW.Skin.Valorie"}),
                        ("PUT", "/spicewood/profiles/characters/primary", {"characterId": hero, "userType": "MAIN"})):
                    body = json.dumps(value).encode()
                    self.assertIn(self.request(f"{method} {path} HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body, port=port)[0], (200, 201))
                codes.append(sockets[-1].wait_event("Party", "PartyCreated")["party"])
            tracker.wait(4)
            for i in (1, 2, 3):
                body = json.dumps({"code": codes[0]["code"]}).encode()
                self.assertEqual(self.request(f"PUT /spicewood/parties/join/code HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body, port=ports[i])[0], 200)
                self.assertEqual(len(sockets[i].wait_event("Party", "SelfJoined")["party"]["partyMembers"]), i + 1)
                for other in range(i):
                    self.assertEqual(len(sockets[other].wait_event("Party", "PlayerJoined")["party"]["partyMembers"]), i + 1)
            time.sleep(4)  # everybody keeps answering, nobody is removed
            # Starting needs no address in the settings; every guest gives its hero.
            body = b'{"preferredRegions":["WestEurope"]}'
            self.assertEqual(self.request(f"POST /spicewood/parties/{codes[0]['id']}/gamesession HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body, port=ports[0])[0], 200)
            sockets[0].wait_event("Party", "ServerReady")
            for i in (1, 2, 3):
                sockets[i].wait_event("GameServer", "ServerRequested")
                hero = f"f{i}000000-0000-4000-8000-000000001001"
                self.assertEqual(self.request(f"GET /spicewood/gameserver/characters/id/{hero} HTTP/1.1\r\n\r\n".encode(), port=ports[0])[0], 200)
            time.sleep(1.5)  # the host has named who takes over
            if end == "leaves":
                self.assertEqual(self.request(f"DELETE /spicewood/parties/{codes[0]['id']}/partymembers?postPartyStatus=NEW_PARTY HTTP/1.1\r\n\r\n".encode(), port=ports[0])[0], 200)
            else:
                processes[0].send_signal(signal.SIGSTOP)  # like a power cut: no connection is closed
            def party(i):
                return sockets[i].party
            deadline = time.monotonic() + 45
            def together():
                views = [party(i) for i in (1, 2, 3)]
                return all(v.get("id") == codes[0]["id"] and len(v["partyMembers"]) == 3 and
                           all(m["status"] == "CONNECTED" for m in v["partyMembers"]) for v in views)
            def new_host():
                return next((i for i in (1, 2, 3) if any(e["port"] == ports[i] for e in list(tracker.entries.values()))), None)
            # The first news still shows the old state, so it has to last.
            since = time.monotonic()
            while time.monotonic() - since < 3:
                if not together() or new_host() is None:
                    since = time.monotonic()
                self.assertLess(time.monotonic(), deadline, [party(i) for i in (1, 2, 3)])
                time.sleep(0.1)
            heir = new_host()
            self.assertEqual(self.request(f"POST /spicewood/parties/{codes[0]['id']}/gamesession HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body, port=ports[heir])[0], 200)
            for i in {1, 2, 3} - {heir}:
                hero = f"f{i}000000-0000-4000-8000-000000001001"
                self.assertEqual(self.request(f"GET /spicewood/gameserver/characters/id/{hero} HTTP/1.1\r\n\r\n".encode(), port=ports[heir])[0], 200)
            if end == "off":
                processes[0].send_signal(signal.SIGCONT)  # it comes back and must not take the code again
                time.sleep(6)
                holders = [e["port"] for e in list(tracker.entries.values())]
                self.assertIn(ports[heir], holders)
                self.assertNotIn(ports[0], holders)
        finally:
            tracker.listener.close()
            for sock in sockets:
                sock.close()
            processes[0].send_signal(signal.SIGCONT)
            for process in processes:
                process.terminate()
            for process in processes:
                process.wait(timeout=8)

    def paired_save_flow(self, address, dial=False, by_code=False, local=None):
        host_id = "e1000000-0000-4000-8000-000000000001"
        owner_id = "e2000000-0000-4000-8000-000000000002"
        tokens = {host_id: secrets.token_hex(32), owner_id: secrets.token_hex(32)}
        if by_code:
            made = Identity(), Identity()
            (host_id, owner_id), tokens = (x.id for x in made), {x.id: x.token for x in made}
        host_hero = "e1000000-0000-4000-8000-000000001001"
        owner_hero = "e2000000-0000-4000-8000-000000001002"
        key = secrets.token_hex(32)
        self.observed_secrets.append(key)
        host_port, owner_port = free_port(), free_port()
        while abs(owner_port - host_port) <= 3:
            owner_port = free_port()
        host_data, owner_data = (self.root / f"save-{name}-{address}" for name in (f"host-{dial}{by_code}{bool(local)}", f"owner-{dial}{by_code}{bool(local)}"))
        processes, sockets, configs = [], [], {}
        relay = CountingRelay(address, host_port) if dial and not local else None
        tracker = FakeTracker(address, relay.port) if by_code and not local else None

        def json_call(port, method, path, value):
            body = json.dumps(value, separators=(",", ":")).encode()
            request = (f"{method} {path} HTTP/1.1\r\nContent-Type: application/json\r\n"
                       f"Content-Length: {len(body)}\r\n\r\n").encode() + body
            return self.request(request, port=port)

        def sas_path(metadata, port):
            target = urlsplit(metadata["sasUrl"]["url"])
            self.assertEqual(target.hostname, "127.0.0.1")
            self.assertEqual(target.port, port)
            return target.path + ("?" + target.query if target.query else "")

        try:
            fixtures = (
                (host_id, host_port, host_data, owner_id, owner_port),
                (owner_id, owner_port, owner_data, host_id, host_port),
            )
            for identity, port, data, peer_id, peer_port in fixtures:
                data.mkdir(mode=0o700)
                token = tokens[identity]
                self.observed_secrets.append(token)
                write_config(data / "identity.json",
                             json.dumps({"id": identity, "name": "TLS save fixture", "token": token}))
                config = data.parent / (data.name + ".conf")
                write_config(config, f"bind=0.0.0.0\nport={port}\nadvertise={'127.0.0.1' if dial and identity == owner_id else address}\n"
                             f"data_dir={data}\npatch=false\n" +
                             (f"tracker={address if local else '127.0.0.1'}:{(tracker or local).port}\n" if by_code else
                              f"peer={peer_id},guest,{key}\n" if dial and identity == host_id else
                              f"peer={peer_id},https://{address}:{relay.port if relay else peer_port},{key}\n") +
                             ("dial=true\n" if dial and not by_code and identity == owner_id else ""))
                configs[identity] = config
                process = self.start(config)
                processes.append(process)
                self.wait_ready(process, port)

            for port, hero in ((host_port, host_hero), (owner_port, owner_hero)):
                status, _ = json_call(port, "POST", "/spicewood/characters/online",
                                     {"id": hero, "playerType": "PLAYER", "data": "", "skin": "SW.Skin.Valorie"})
                self.assertIn(status, (200, 201))
                self.assertEqual(json_call(port, "PUT", "/spicewood/profiles/characters/primary",
                                           {"characterId": hero, "userType": "MAIN"})[0], 200)
                sock, _ = self.websocket(port=port)
                sockets.append(PartySocket(sock))

            host_ws, owner_ws = sockets
            host_party = host_ws.wait_event("Party", "PartyCreated")["party"]
            owner_ws.wait_event("Party", "PartyCreated")
            if local:
                local.wait(host_party["code"], True)
            if tracker:
                tracker.wait(2)
                wrong = "ABCD2345" if host_party["code"] != "ABCD2345" else "ABCD2346"
                status, body = json_call(owner_port, "PUT", "/spicewood/parties/join/code", {"code": wrong})
                self.assertEqual((status, json.loads(body)["details"]["errorCode"]), (404, "INVITE_CODE_NOT_FOUND"))
            self.assertEqual(json_call(owner_port, "PUT", "/spicewood/parties/join/code",
                                       {"code": host_party["code"]})[0], 200)
            owner_ws.wait_event("Party", "SelfJoined")
            if tracker:
                tracker.wait(1)  # a guest is no longer the host of its own code
                self.assertGreater(tracker.pings, 0)
                self.assertNotIn(host_party["code"].encode(), bytes(tracker.seen))
            self.assertEqual(json_call(host_port, "POST",
                                       f"/spicewood/parties/{host_party['id']}/gamesession",
                                       {"preferredRegions": ["WestEurope"]})[0], 200)
            # Production SessionPrepare issues/imports the owner's private grant
            # before this host-listen notification; no UE listener is needed.
            host_ws.wait_event("Party", "ServerReady")

            self.assertEqual(self.request(
                f"GET /spicewood/characters/id/{owner_hero} HTTP/1.1\r\n\r\n".encode(), port=host_port)[0], 404)
            status, wire = self.request(
                f"GET /spicewood/gameserver/characters/id/{owner_hero} HTTP/1.1\r\n\r\n".encode(), port=host_port)
            self.assertEqual(status, 200)
            host_metadata = json.loads(wire)
            self.assertEqual(host_metadata["id"], owner_hero)
            for private in ("grant", "sessionId", "revision", "lastOperation"):
                self.assertNotIn(private, host_metadata)
            host_blob = sas_path(host_metadata, host_port)
            core = {
                "SerializeMeta": {"InternalVersion": 0, "HardFormat": "CharacterSaveV1",
                                  "SoftVersion": 2, "FormatHash": 3777917472},
                "CharacterSaveV1": {"Metadata": {"CharacterId": owner_hero}, "Inventory": {}},
            }
            prefix = json.dumps(core, separators=(",", ":")).encode()[:-1] + b',"UnknownFuturePadding":"'
            suffix = b'"}'
            payload = prefix + b"x" * (8 * 1024 * 1024 - len(prefix) - len(suffix)) + suffix
            request = (f"PUT {host_blob} HTTP/1.1\r\nContent-Type: application/octet-stream\r\n"
                       "Content-Length: 8388608\r\n\r\n").encode() + payload
            status, response = self.request(request, port=host_port)
            self.assertEqual((status, response), (201, b""))
            status, actual = self.request(f"GET {host_blob} HTTP/1.1\r\n\r\n".encode(), port=host_port)
            self.assertEqual(status, 200)
            self.assertTrue(actual == payload, "host relay changed the owner's 8 MiB save")

            status, wire = self.request(
                f"GET /spicewood/characters/id/{owner_hero} HTTP/1.1\r\n\r\n".encode(), port=owner_port)
            self.assertEqual(status, 200)
            owner_blob = sas_path(json.loads(wire), owner_port)
            status, actual = self.request(f"GET {owner_blob} HTTP/1.1\r\n\r\n".encode(), port=owner_port)
            self.assertEqual(status, 200)
            self.assertTrue(actual == payload, "owner-local checkpoint differs from the relayed save")
            self.assertEqual(self.request(
                (f"PUT {host_blob} HTTP/1.1\r\nContent-Length: 8388609\r\n\r\n").encode(),
                port=host_port)[0], 413)
            status, actual = self.request(f"GET {host_blob} HTTP/1.1\r\n\r\n".encode(), port=host_port)
            self.assertEqual(status, 200)
            self.assertTrue(actual == payload, "oversized proposal changed the checkpoint")
            status, actual = self.request(f"GET {owner_blob} HTTP/1.1\r\n\r\n".encode(), port=owner_port)
            self.assertEqual(status, 200)
            self.assertTrue(actual == payload, "oversized proposal changed the owner-local save")

            if relay:
                # Both consoles check each other every second; that must not
                # open a new connection every time.
                before = relay.count
                time.sleep(5)
                self.assertLessEqual(relay.count - before, 1)
                self.assertLessEqual(relay.count, 20)

            if local:
                host_ws.close()
                sockets.remove(host_ws)
                local.wait(host_party["code"], False)

            # Verify owner-local persistence through its public game API after
            # a real process restart, without relying on storage filenames.
            owner_ws.close()
            sockets.remove(owner_ws)
            processes[1].terminate()
            self.assertEqual(processes[1].wait(timeout=3), 0)
            restarted = self.start(configs[owner_id])
            processes.append(restarted)
            self.wait_ready(restarted, owner_port)
            status, wire = self.request(
                f"GET /spicewood/characters/id/{owner_hero} HTTP/1.1\r\n\r\n".encode(), port=owner_port)
            self.assertEqual(status, 200)
            restored_blob = sas_path(json.loads(wire), owner_port)
            status, actual = self.request(f"GET {restored_blob} HTTP/1.1\r\n\r\n".encode(), port=owner_port)
            self.assertEqual(status, 200)
            self.assertTrue(actual == payload, "owner restart lost or changed the 8 MiB checkpoint")
        finally:
            if relay:
                relay.listener.close()
            if tracker:
                tracker.listener.close()
            for connection in sockets:
                connection.close()
            for process in processes:
                if process.poll() is None:
                    process.terminate()
            for process in processes:
                process.wait(timeout=3)

    def test_failed_tls_source_cooldown_preserves_live_channel(self):
        if ABUSE_COOLDOWN_MS is None or not self.addresses:
            self.skipTest("requires scaled cooldown and a LAN interface")
        server_id, a_id, c_id = "abuse-server", "abuse-a", "abuse-c"
        key_a, key_c = secrets.token_hex(32), secrets.token_hex(32)
        token = secrets.token_hex(32)
        self.observed_secrets.extend((key_a, key_c, token))
        data = self.root / "abuse-server"
        data.mkdir(mode=0o700)
        write_config(data / "identity.json", json.dumps({"id": server_id, "name": "Abuse fixture", "token": token}))
        port = free_port()
        config = self.root / "abuse-server.conf"
        write_config(config, f"bind=0.0.0.0\nport={port}\nadvertise={self.addresses[0]}\ndata_dir={data}\n"
                     f"peer={a_id},https://127.0.0.1:18001,{key_a}\n"
                     f"peer={c_id},https://{self.addresses[0]}:18002,{key_c}\n")
        process = self.start(config)
        live = None
        try:
            self.wait_ready(process, port)
            live = psk_context(bytes.fromhex(key_a), a_id, server_id).wrap_socket(
                socket.create_connection(("127.0.0.1", port), timeout=2), server_hostname=None)
            bad = bytearray.fromhex(key_a)
            bad[0] ^= 1
            for attempt in range(8):
                raw = socket.create_connection(("127.0.0.1", port), timeout=2)
                # Keep only a raw observer after the expected TLS failure so
                # server close proves its failure-accounting step completed.
                observer = raw.dup()
                try:
                    with self.assertRaises((ssl.SSLError, ConnectionResetError)):
                        psk_context(bytes(bad), a_id, server_id).wrap_socket(raw, server_hostname=None)
                    observer.settimeout(1)
                    while True:
                        try:
                            if not observer.recv(4096):
                                break
                        except ConnectionResetError:
                            break
                finally:
                    raw.close()
                    observer.close()
                if attempt == 3:
                    self.assertEqual(self.request(b"GET /healthz HTTP/1.1\r\n\r\n", tls=True, port=port,
                                                  key=key_a, caller=a_id, recipient=server_id)[0], 200)

            def denied_new_a():
                with socket.create_connection(("127.0.0.1", port), timeout=2) as raw:
                    with self.assertRaises((ssl.SSLError, ConnectionResetError)):
                        psk_context(bytes.fromhex(key_a), a_id, server_id).wrap_socket(raw, server_hostname=None)

            denied_new_a()
            self.assertEqual(self.request(b"GET /healthz HTTP/1.1\r\n\r\n", host=self.addresses[0],
                                          tls=True, port=port, key=key_c, caller=c_id, recipient=server_id,
                                          source=self.addresses[0])[0], 200)
            live.sendall(f"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".encode())
            self.assertEqual(self.read_response(live), (200, b"{}"))
            live.close()
            live = None
            # Neither a successful established FD nor a shared-IP success
            # before threshold is permitted to erase bad-actor history.
            denied_new_a()
            self.assertEqual(self.request(b"GET /healthz HTTP/1.1\r\n\r\n", port=port)[0], 200)
            time.sleep(ABUSE_COOLDOWN_MS / 1000 + 0.05)
            self.assertEqual(self.request(b"GET /healthz HTTP/1.1\r\n\r\n", tls=True, port=port,
                                          key=key_a, caller=a_id, recipient=server_id)[0], 200)
        finally:
            if live is not None:
                live.close()
            process.terminate()
            self.assertEqual(process.wait(timeout=3), 0)

    def test_local_patcher_status_is_private(self):
        status, body = self.request(b"GET /status HTTP/1.1\r\n\r\n")
        self.assertEqual(status, 200)
        report = json.loads(body)
        self.assertRegex(report.pop("version"), r"^\d+\.\d+\.\d+$")
        self.assertEqual(report, {"patcher": "disabled", "launch": "idle", "update": "idle",
                                  "game": {"installed": False, "version": "", "needed": "01.100.100"}})
        self.assertEqual(self.request(b"POST /status HTTP/1.1\r\n\r\n")[0], 405)
        status, body = self.request(b"POST /launcher/start HTTP/1.1\r\nContent-Length: 0\r\n\r\n")
        self.assertEqual((status, json.loads(body)["error"]), (409, "game_missing"))
        self.assertEqual(self.request(b"GET /launcher/start HTTP/1.1\r\n\r\n")[0], 405)
        for path in (b"GET /status", b"POST /launcher/start"):
            self.assertEqual(self.request(path + b" HTTP/1.1\r\nHost: other.example\r\n\r\n")[0], 403)
            self.assertEqual(self.request(path + b" HTTP/1.1\r\nOrigin: http://other.example\r\n\r\n")[0], 403)
        if self.peer_ips:
            self.assertEqual(self.request(b"GET /status HTTP/1.1\r\n\r\n", tls=True)[0], 403)
            self.assertEqual(self.request(b"GET /status HTTP/1.1\r\n\r\n",
                                          host=self.addresses[0], tls=True)[0], 403)

    def test_negotiate_and_principal_auth(self):
        status, body = self.request(b"GET /websocket/client/negotiate HTTP/1.1\r\nHost: x\r\n\r\n")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["url"], f"ws://127.0.0.1:{self.port}/websocket/client")
        for token in ("sensitive-probe-token", self.identity["token"]):
            request = b"GET /peer/unknown HTTP/1.1\r\nAuthorization: Bearer " + token.encode() + b"\r\n\r\n"
            status, body = self.request(request)
            self.assertEqual(status, 403)
            self.assertNotIn("details", json.loads(body))
        # Each pair authenticates its own principal, without a root bearer.
        for peer in ("peer-a", "peer-c"):
            self.assertEqual(self.request(b"GET /peer/unknown HTTP/1.1\r\n\r\n", tls=True, peer=peer)[0], 404)

    def test_tls_principal_is_not_the_json_user_id(self):
        body = json.dumps({"userId": "peer-a", "topic": "Party", "event": "MemberUpdated", "body": {}}).encode()
        request = (f"POST /peer/party/event HTTP/1.1\r\nContent-Length: {len(body)}\r\n\r\n").encode() + body
        self.assertEqual(self.request(request, tls=True, peer="peer-c")[0], 403)

    def test_tls_identity_reflection_recipient_and_pair_isolation(self):
        if not self.peer_ips:
            self.skipTest("paired TLS requires a local LAN interface")
        cases = [
            (self.peer_keys["peer-a"], "peer-c", self.identity["id"]),
            (self.peer_keys["peer-c"], "peer-a", self.identity["id"]),
            (self.peer_keys["peer-a"], "peer-a", "peer-c"),
            (self.peer_keys["peer-a"], self.identity["id"], self.identity["id"]),
            (self.peer_keys["peer-a"], "unconfigured-console", self.identity["id"]),
        ]
        for key, caller, recipient in cases:
            with self.subTest(caller=caller, recipient=recipient):
                with socket.create_connection(("127.0.0.1", self.port), timeout=2) as raw:
                    with self.assertRaises((ssl.SSLError, ConnectionResetError)):
                        psk_context(bytes.fromhex(key), caller, recipient).wrap_socket(raw, server_hostname=None)
        self.assertEqual(self.request(b"GET /peer/unknown HTTP/1.1\r\n\r\n", tls=True, peer="peer-c")[0], 404)

    def test_remote_surface(self):
        # UDP connect selects a local interface; no packet is sent to this documentation address.
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
                probe.connect(("192.0.2.1", 9))
                address = probe.getsockname()[0]
        except OSError:
            self.skipTest("no nonloopback IPv4 interface")
        if address.startswith("127."):
            self.skipTest("no nonloopback IPv4 interface")
        self.assertEqual(self.request(b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n", address, tls=True)[0], 200)
        self.assertEqual(self.request(b"GET /websocket/client/negotiate HTTP/1.1\r\nHost: x\r\n\r\n", address, tls=True)[0], 403)
        self.assertEqual(self.request(b"GET /peer/unknown HTTP/1.1\r\nHost: x\r\n\r\n", address, tls=True)[0], 404)
        with socket.create_connection((address, self.port), timeout=1) as plain:
            plain.sendall(b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n")
            try:
                reply = plain.recv(100)
            except ConnectionResetError:
                reply = b""
            self.assertEqual(reply, b"")  # No remote plaintext response or TLS fallback.

    def test_ws_fragment_ping_and_coalescing(self):
        sock, _ = self.websocket(coalesced=frame(9, b"early"))
        with sock:
            self.assertEqual(self.until(sock, 10), b"early")
            sock.sendall(frame(1, b'{"type":', fin=False) + frame(9, b"control") + frame(0, b'"ping"}'))
            self.assertEqual(self.until(sock, 10), b"control")
            for _ in range(70):
                opcode, body = receive(sock)
                if opcode == 1 and json.loads(body).get("type") == "pong":
                    break
            else:
                self.fail("fragmented application ping not answered")
            sock.sendall(frame(8, struct.pack("!H", 1000)))
            self.assertEqual(self.until(sock, 8), struct.pack("!H", 1000))

    def test_ws_protocol_errors(self):
        cases = [
            (frame(1, b"{}", mask=False), 1002),
            (frame(9, b"a" * 126), 1002),
            (frame(9, b"a", fin=False), 1002),
            (frame(0, b"{}"), 1002),
            (frame(1, b"\xff"), 1007),
            (frame(8, b"x"), 1002),
            (frame(8, struct.pack("!H", 1005)), 1002),
            (bytes([0x81, 0xff]) + struct.pack("!Q", 8388609), 1009),
            (frame(1, b'{"type":"sequenceAck","sequenceId":1.5}'), 1008),
        ]
        for packet, code in cases:
            with self.subTest(code=code, packet=packet[:8]):
                sock, _ = self.websocket()
                with sock:
                    sock.sendall(packet)
                    self.assertEqual(struct.unpack("!H", self.until(sock, 8)[:2])[0], code)

    def test_ws_reconnect_replays_without_stale_close(self):
        first, connected = self.websocket()
        try:
            # party_connected emits a reliable initial snapshot on the actual surface.
            original = None
            for _ in range(70):
                opcode, body = receive(first)
                if opcode == 1 and json.loads(body).get("type") == "message":
                    original = json.loads(body)
                    break
            self.assertIsNotNone(original)
            query = ("?awps_connection_id=" + connected["connectionId"] +
                     "&awps_reconnection_token=" + connected["reconnectionToken"])
            second, replay_connected = self.websocket(query)
            with second:
                self.assertEqual(replay_connected["connectionId"], connected["connectionId"])
                first.close()
                opcode, replay = receive(second)
                self.assertEqual(opcode, 1)
                self.assertEqual(json.loads(replay), original)
                second.sendall(frame(1, json.dumps({"type": "sequenceAck", "sequenceId": original["sequenceId"]}).encode()))
                second.sendall(frame(9, b"still-current"))
                self.assertEqual(self.until(second, 10), b"still-current")
                third, _ = self.websocket(query)
                with third:
                    second.close()
                    third.sendall(frame(9, b"acked-replay"))
                    for _ in range(70):
                        opcode, data = receive(third)
                        if opcode == 10:
                            self.assertEqual(data, b"acked-replay")
                            break
                        if opcode == 1 and json.loads(data).get("type") == "message":
                            self.assertGreater(json.loads(data)["sequenceId"], original["sequenceId"])
                    else:
                        self.fail("reconnected socket did not answer ping")
        finally:
            first.close()

    def test_host_and_origin_isolation(self):
        base = b"GET /websocket/client/negotiate HTTP/1.1\r\n"
        self.assertEqual(self.request(base + b"Host: evil.example\r\n\r\n")[0], 403)
        for origin in ("http://evil.example", "null", f"http://127.0.0.1:{self.port + 1}"):
            request = base + b"Host: x\r\nOrigin: " + origin.encode() + b"\r\nContent-Length: 8388608\r\n\r\n"
            self.assertEqual(self.request(request)[0], 403)
        for origin in ("127.0.0.1", f"127.0.0.1:{self.port}", "http://127.0.0.1",
                       f"http://127.0.0.1:{self.port}", f"ws://127.0.0.1:{self.port}"):
            self.assertEqual(self.request(base + b"Host: x\r\nOrigin: " + origin.encode() + b"\r\n\r\n")[0], 200)

    def test_remote_workers_cannot_starve_game(self):
        try:
            address = local_ipv4()
        except OSError:
            self.skipTest("no nonloopback IPv4 interface")
        if address.startswith("127."):
            self.skipTest("no nonloopback IPv4 interface")
        sockets = []
        try:
            for _ in range(24):
                sockets.append(socket.create_connection((address, self.port), timeout=1))
            self.assertEqual(self.request(b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n")[0], 200)
        finally:
            for sock in sockets:
                sock.close()
        # No body is supplied: authorization must happen before reading it.
        self.assertEqual(self.request(b"POST /spicewood/characters HTTP/1.1\r\nContent-Length: 8388608\r\n\r\n", address, tls=True)[0], 403)

    def test_unconfigured_source_does_not_use_remote_slots(self):
        unconfigured = next((ip for ip in self.addresses if ip not in self.peer_ips.values()), None)
        if not unconfigured:
            self.skipTest("requires an additional local LAN source address")
        sockets = []
        try:
            for _ in range(8):
                sock = socket.create_connection((self.addresses[0], self.port), timeout=1,
                                                source_address=(unconfigured, 0))
                sockets.append(sock)
            for sock in sockets:
                sock.settimeout(0.5)
                try:
                    data = sock.recv(1)
                except ConnectionResetError:
                    data = b""
                self.assertEqual(data, b"")
            self.assertEqual(self.request(b"GET /healthz HTTP/1.1\r\n\r\n", host=self.addresses[0],
                                          tls=True, source=self.peer_ips["peer-a"])[0], 200)
        finally:
            for sock in sockets:
                sock.close()

    def test_paired_handshake_source_fairness_and_expiry(self):
        if HANDSHAKE_MS is None or len(set(self.peer_ips.values())) < 2:
            self.skipTest("requires scaled handshake timeout and two local LAN source addresses")
        address = self.addresses[0]
        held = [socket.create_connection((address, self.port), timeout=1,
                                         source_address=(self.peer_ips["peer-a"], 0)) for _ in range(2)]
        try:
            self.assertEqual(select.select(held, [], [], HANDSHAKE_MS / 4000)[0], [])
            with self.assertRaises((ssl.SSLError, ConnectionResetError)):
                self.request(b"GET /healthz HTTP/1.1\r\n\r\n", host=address, tls=True,
                             source=self.peer_ips["peer-a"])
            # Another configured source and the local game retain independent capacity.
            self.assertEqual(self.request(b"GET /healthz HTTP/1.1\r\n\r\n", host=address, tls=True,
                                          peer="peer-c", source=self.peer_ips["peer-c"])[0], 200)
            self.assertEqual(self.request(b"GET /healthz HTTP/1.1\r\n\r\n")[0], 200)
            for sock in held:
                sock.settimeout(HANDSHAKE_MS / 1000 + 0.5)
                try:
                    data = sock.recv(1)
                except ConnectionResetError:
                    data = b""
                self.assertEqual(data, b"")
            self.assertEqual(self.request(b"GET /healthz HTTP/1.1\r\n\r\n", host=address, tls=True,
                                          source=self.peer_ips["peer-a"])[0], 200)
        finally:
            for sock in held:
                sock.close()

    def test_ws_heartbeat_and_missing_pong(self):
        if HEARTBEAT_MS is None:
            self.skipTest("run transport-check for scaled heartbeat deadlines")
        sock, _ = self.websocket()
        with sock:
            for _ in range(3):
                for _ in range(70):
                    opcode, body = receive(sock, auto_ping=False)
                    if opcode == 9:
                        sock.sendall(frame(10, body))
                        break
                else:
                    self.fail("server did not ping idle connection")
            sock.sendall(frame(9, b"alive"))
            self.assertEqual(self.until(sock, 10), b"alive")
        sock, _ = self.websocket()
        with sock:
            for _ in range(70):
                opcode, _ = receive(sock, auto_ping=False)
                if opcode == 9:
                    break
            self.assertEqual(struct.unpack("!H", self.until(sock, 8)[:2])[0], 1001)

    def test_tls_wrong_key_cannot_reach_http(self):
        wrong = secrets.token_bytes(32)
        with socket.create_connection(("127.0.0.1", self.port), timeout=2) as raw:
            with self.assertRaises((ssl.SSLError, ConnectionResetError)):
                psk_context(wrong, "peer-a", self.identity["id"]).wrap_socket(raw, server_hostname=None)
        self.assertEqual(self.request(b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n", tls=True)[0], 200)

    def test_private_pairing_config_required(self):
        if not self.addresses:
            self.skipTest("no LAN IPv4 interface")
        config = self.root / "public-pairing.conf"
        port = free_port()
        write_config(config, f"mode=offline\nbind=0.0.0.0\nadvertise={self.addresses[0]}\nport={port}\n"
                     f"data_dir={self.root / 'private-config'}\npeer=peer-a,https://127.0.0.1:8093,{secrets.token_hex(32)}\n")
        config.chmod(0o644)
        result = subprocess.run([SERVER, "--config", str(config)], capture_output=True, timeout=2)
        self.assertNotEqual(result.returncode, 0)
        config.chmod(0o600)
        proc = self.start(config)
        try:
            self.wait_ready(proc, port)
        finally:
            proc.terminate()
            self.assertEqual(proc.wait(timeout=2), 0)

    def test_pair_record_validation_and_endpoint_normalization(self):
        if not self.addresses:
            self.skipTest("no LAN IPv4 interface")
        address = self.addresses[0]
        a, b, c, d = "ab" * 32, "cd" * 32, "ef" * 32, "12" * 32
        records = [
            f"peer=peer-a,http://127.0.0.1:8093,{a}\n",
            "peer=peer-a,https://127.0.0.1:8093,\n",
            f"peer=peer-a,https://127.0.0.1:8093,{'0' * 64}\n",
            f"peer=invalid/id,https://127.0.0.1:8093,{a}\n",
            f"peer=peer-a,https://127.0.0.1:8093,{a},extra\n",
            f"peer=peer-a,https://127.0.0.1:8093,{a}\npeer=peer-a,https://127.0.0.1:8094,{b}\n",
            f"peer=peer-a,https://127.0.0.1,{a}\npeer=peer-b,https://127.0.0.1:443,{b}\n",
            f"peer=peer-a,https://127.0.0.1:8093,{a}\npeer=peer-b,https://127.0.0.1:8094,{a.upper()}\n",
            "".join(f"peer=peer-{i},https://127.0.0.1:{8093+i},{key}\n" for i, key in enumerate((a, b, c, d))),
        ]
        config = self.root / "bad-pairing.conf"
        for index, record in enumerate(records):
            with self.subTest(case=index):
                write_config(config, f"bind=0.0.0.0\nadvertise={address}\n" + record)
                result = subprocess.run([SERVER, "--config", str(config)], capture_output=True, timeout=2)
                self.assertNotEqual(result.returncode, 0)
                for key in (a, b, c, d):
                    self.assertNotIn(key.encode(), result.stderr)

    def test_tunnel_needs_separate_ports_and_only_local_peers(self):
        config = self.root / "bad-tunnel.conf"
        peers = ["peer=peer-a,https://127.0.0.1:8095,{}\n", "peer=peer-a,https://127.0.0.1:8089,{}\n",
                 "peer=peer-a,https://10.0.0.39:8192,{}\n",
                 "peer=peer-a,https://127.0.0.1:8192,{}\npeer=peer-b,https://10.0.0.39:8292,{}\n"]
        for index, peer in enumerate(peers):
            with self.subTest(case=index):
                write_config(config, "bind=0.0.0.0\nport=8092\nadvertise=127.0.0.1\n" +
                             peer.format(secrets.token_hex(32), secrets.token_hex(32)))
                result = subprocess.run([SERVER, "--config", str(config)], capture_output=True, timeout=2)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b"separate ports", result.stderr)

    def test_internet_options_must_be_explicit_and_consistent(self):
        config = self.root / "internet.conf"
        if not self.addresses:
            self.skipTest("requires a LAN interface")
        cases = ["tracker=https://tracker.example.com\n", "tracker=tracker.example.com/x\n", "peer=peer-a,https://203.0.113.9:8092,{}\n",
                 "dial=true\npeer=peer-a,guest,{}\n",
                 "peer=peer-a,guest,{}\nport_map=203.0.113.1\n",
                 "port_map=automatic\n",
                 "dial=true\nport_map=10.0.0.1\npeer=peer-a,https://203.0.113.9:8092,{}\n"]
        for address in ("0.0.0.0", "169.254.1.1", "224.0.0.1", "255.255.255.255"):
            cases.append("dial=true\npeer=peer-a,https://" + address + ":8092,{}\n")
        for index, lines in enumerate(cases):
            with self.subTest(case=index):
                write_config(config, f"bind=0.0.0.0\nport={free_port()}\nadvertise={self.addresses[0]}\n" +
                             lines.format(secrets.token_hex(32)))
                result = subprocess.run([SERVER, "--config", str(config)], capture_output=True, timeout=2)
                self.assertNotEqual(result.returncode, 0)

    def test_pair_record_cannot_name_local_identity(self):
        if not self.addresses:
            self.skipTest("no LAN IPv4 interface")
        data = self.root / "self-pair"
        data.mkdir()
        write_config(data / "identity.json", json.dumps({"id": "same-console", "name": "Self", "token": secrets.token_hex(32)}))
        config = self.root / "self-pair.conf"
        write_config(config, f"bind=0.0.0.0\nadvertise={self.addresses[0]}\ndata_dir={data}\n"
                     f"peer=same-console,https://127.0.0.1:8093,{secrets.token_hex(32)}\n")
        result = subprocess.run([SERVER, "--config", str(config)], capture_output=True, timeout=2)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"paired console identity must differ", result.stderr)

    def test_native_offline_needs_no_identity_or_game_state(self):
        port = free_port()
        data = self.root / "native-offline"
        config = self.root / "native-offline.conf"
        write_config(config, f"mode=offline\npatch=false\nbind=0.0.0.0\nport={port}\ndata_dir={data}\n")
        proc = self.start(config)
        try:
            self.wait_ready(proc, port)
            self.assertFalse((data / "identity.json").exists())
            self.assertFalse((data / "characters").exists())
            for path in ("/websocket/client/negotiate", "/websocket/client", "/blob/a",
                         "/spicewood/dev/login/playfab", "/peer/party/join"):
                self.assertEqual(self.request(f"GET {path} HTTP/1.1\r\nHost: x\r\n\r\n".encode(), port=port)[0], 403)
            self.assertEqual(self.request(b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n", port=port)[0], 200)
            status, body = self.request(b"GET /status HTTP/1.1\r\n\r\n", port=port)
            self.assertEqual((status, json.loads(body)["patcher"]), (200, "disabled"))
            if self.addresses:
                self.assertEqual(self.request(b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n",
                                              host=self.addresses[0], port=port)[0], 200)
                self.assertEqual(self.request(b"GET /status HTTP/1.1\r\n\r\n",
                                              host=self.addresses[0], port=port)[0], 403)
        finally:
            proc.terminate()
            self.assertEqual(proc.wait(timeout=2), 0)

    def test_offline_mode_rejects_host_patches(self):
        config = self.root / "offline-invalid.conf"
        write_config(config, "mode=offline\nhost_patches=true\n")
        result = subprocess.run([SERVER, "--config", str(config)], capture_output=True, timeout=2)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"offline mode cannot enable host patches", result.stderr)

    def test_unknown_mode_rejected(self):
        config = self.root / "mode-invalid.conf"
        write_config(config, "mode=not-a-mode\n")
        result = subprocess.run([SERVER, "--config", str(config)], capture_output=True, timeout=2)
        self.assertNotEqual(result.returncode, 0)

    def test_handoff_cancels_unresponsive_peer(self):
        try:
            address = local_ipv4()
        except OSError:
            self.skipTest("no LAN IPv4 interface")
        if address.startswith("127."):
            self.skipTest("no LAN IPv4 interface")
        with socket.socket() as peer:
            peer.bind(("127.0.0.1", 0))
            peer.listen(2)
            peer.settimeout(2)
            port = free_port()
            config = self.root / "peer-handoff.conf"
            control_key = secrets.token_hex(32)
            self.observed_secrets.append(control_key)
            write_config(config, f"bind=0.0.0.0\nport={port}\ndata_dir={self.root / 'peer-handoff'}\n"
                         f"advertise={address}\npeer=peer-a,https://127.0.0.1:{peer.getsockname()[1]},{control_key}\n")
            old = self.start(config)
            new = None
            request_sock = None
            stalled = None
            try:
                self.wait_ready(old, port)
                request_sock = socket.create_connection(("127.0.0.1", port), timeout=2)
                body = b'{"code":"LAN42"}'
                request_sock.sendall((f"PUT /spicewood/parties/join/code HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                                      f"Content-Length: {len(body)}\r\n\r\n").encode() + body)
                raw_peer, _ = peer.accept()
                owner_identity = json.loads((self.root / "peer-handoff" / "identity.json").read_text())
                stalled = psk_context(bytes.fromhex(control_key), owner_identity["id"], "peer-a", server=True).wrap_socket(raw_peer, server_side=True)
                outgoing = stalled.recv(4096)
                self.assertTrue(outgoing.startswith(b"POST /peer/party/join "))
                self.assertNotIn(b"Authorization:", outgoing)
                self.assertNotIn(owner_identity["token"].encode(), outgoing)
                # A real authenticated request is now blocked waiting for a response.
                new = self.start(config)
                self.assertEqual(old.wait(timeout=3), 0)
                self.wait_ready(new, port)
            finally:
                if request_sock:
                    request_sock.close()
                if stalled:
                    stalled.close()
                for proc in (old, new):
                    if proc and proc.poll() is None:
                        proc.terminate()
                        proc.wait(timeout=3)

    def test_rejected_config_never_logs_credentials(self):
        for content in (
            "peer_token=sensitive-probe-token\n",
            "peer_url=http://8.8.8.8:8092\npeer_token=" + "a" * 64 + "\n",
            "bind=localhost\n",
            "port=8092\nport=8093\n",
            "bind=192.168.1.4\n",
            "bind=0.0.0.0\npeer_url=http://127.0.0.1:8093\npeer_token=" + "a" * 64 + "\n",
            "bind=127.0.0.1\nadvertise=192.168.1.4\npeer_url=http://127.0.0.1:8093\npeer_token=" + "a" * 64 + "\n",
        ):
            config = self.root / "invalid.conf"
            write_config(config, content)
            result = subprocess.run([str(Path(SERVER).resolve()), "--config", str(config)],
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=2)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn(b"sensitive-probe-token", result.stderr)
            self.assertNotIn(b"a" * 64, result.stderr)

    def test_symlink_identity_is_rejected_without_touching_target(self):
        data = self.root / "unsafe-data"
        data.mkdir()
        target = self.root / "identity-target"
        target.write_text("do not modify")
        (data / "identity.json").symlink_to(target)
        config = self.root / "unsafe.conf"
        write_config(config, f"data_dir={data}\npatch=false\n")
        result = subprocess.run([str(Path(SERVER).resolve()), "--config", str(config)],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=2)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(target.read_text(), "do not modify")

    def test_identity_permissions_and_handoff(self):
        self.assertEqual(self.data.stat().st_mode & 0o777, 0o777)
        self.assertEqual((self.data / "identity.json").stat().st_mode & 0o777, 0o600)
        previous_ws, previous_connected = self.websocket()
        replacement = self.start()
        try:
            self.proc.wait(timeout=15)
            self.assertEqual(self.proc.returncode, 0)
            self.wait_ready(replacement)
            self.assertEqual(json.loads((self.data / "identity.json").read_text()), self.identity)
            previous_ws.close()
            active, _ = self.websocket()
            with active:
                query = ("?awps_connection_id=" + previous_connected["connectionId"] +
                         "&awps_reconnection_token=" + previous_connected["reconnectionToken"])
                stale, _ = self.websocket(query, expect_connected=False)
                with stale:
                    self.assertEqual(struct.unpack("!H", receive(stale)[1][:2])[0], 1008)
                active.sendall(frame(9, b"not-displaced"))
                self.assertEqual(self.until(active, 10), b"not-displaced")
        except BaseException:
            replacement.terminate()
            replacement.wait(timeout=15)
            raise
        type(self).proc = replacement


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--server", required=True)
    parser.add_argument("--heartbeat-ms", type=int)
    parser.add_argument("--handshake-ms", type=int)
    parser.add_argument("--abuse-cooldown-ms", type=int)
    parser.add_argument("--tracker-port", type=int)
    args, rest = parser.parse_known_args()
    SERVER = str(Path(args.server).resolve())
    HEARTBEAT_MS = args.heartbeat_ms
    HANDSHAKE_MS = args.handshake_ms
    ABUSE_COOLDOWN_MS = args.abuse_cooldown_ms
    TRACKER_PORT = args.tracker_port
    unittest.main(argv=[__file__] + rest)
