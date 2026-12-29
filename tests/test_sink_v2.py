"""Loopback-only regression tests for the benchmark sink (stdlib unittest)."""

from __future__ import annotations

import concurrent.futures
import hashlib
import http.client
import json
import os
import pathlib
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from shadebench import sink
from shadebench.sink import MAX_BYTES, SinkLimits, expected_sha256, verify_download

ROOT = pathlib.Path(__file__).resolve().parent.parent
POST = b"POST /sink HTTP/1.1\r\nHost: t\r\n"
CHUNKED = POST + b"Transfer-Encoding: chunked\r\n\r\n"
HEALTH = b"GET /healthz HTTP/1.1\r\nHost: t\r\n\r\n"


def read_all(sock) -> bytes:
    out = b""
    while True:
        try:
            data = sock.recv(65536)
        except ConnectionResetError:
            return out
        if not data:
            return out
        out += data


def parse(raw: bytes):
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    headers = {k.lower(): v.strip() for k, v in (ln.split(":", 1) for ln in lines[1:])}
    return int(lines[0].split()[1]), headers, body


class SinkCase(unittest.TestCase):
    def start(self, **kwargs):
        limits = {"linger_timeout": 0.3, **kwargs.pop("limits", {})}
        srv, _ = sink.start_sink_background(limits=SinkLimits(**limits), **kwargs)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        self.port = srv.server_address[1]
        return srv

    def connect(self, timeout=5):
        s = socket.create_connection(("127.0.0.1", self.port), timeout=timeout)
        self.addCleanup(s.close)
        return s

    def raw(self, data: bytes, half_close=False):
        """Send data and read until the server closes."""
        s = self.connect()
        s.sendall(data)
        if half_close:
            s.shutdown(socket.SHUT_WR)
        return read_all(s)

    def assert_rejected(self, data: bytes, status: int, **kwargs):
        raw = self.raw(data, **kwargs)
        self.assertEqual(raw.count(b"HTTP/1.1 "), 1, raw)
        got, headers, body = parse(raw)
        self.assertEqual(got, status, raw)
        self.assertEqual(headers["connection"], "close")
        doc = json.loads(body)
        self.assertIs(doc["ok"], False)
        self.assertNotIn("bytes_received", doc)

    def get_json(self, path, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        self.addCleanup(c.close)
        c.request("GET", path, headers=headers or {})
        r = c.getresponse()
        return r, json.loads(r.read())


class TestUploads(SinkCase):
    def setUp(self):
        self.srv = self.start()

    def test_exact_ack_and_keepalive(self):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        self.addCleanup(c.close)
        c.connect()
        local = c.sock.getsockname()
        for n in (0, 1, 65535, 65536, 65537, 1_000_000):
            c.request("POST", "/sink", body=b"x" * n)
            r = c.getresponse()
            self.assertEqual((r.status, json.loads(r.read())), (200, {"ok": True, "bytes_received": n}))
            self.assertEqual(c.sock.getsockname(), local)

    def test_chunked_ack_excludes_framing_and_next_request_works(self):
        body = b"5;ext=1\r\nhello\r\nA\r\n0123456789\r\n0\r\nX-Trailer: 1\r\n\r\n"
        raw = self.raw(CHUNKED + body + HEALTH[:-2] + b"Connection: close\r\n\r\n")
        self.assertIn(b'{"ok":true,"bytes_received":15}', raw)
        self.assertEqual(raw.count(b"HTTP/1.1 200 "), 2)

    def test_chunked_split_at_every_byte(self):
        s = self.connect()
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        for b in CHUNKED + b"3\r\nabc\r\n0\r\n\r\n":
            s.sendall(bytes([b]))
        s.shutdown(socket.SHUT_WR)
        self.assertIn(b'"bytes_received":3}', read_all(s))

    def test_partial_uploads_are_never_acked(self):
        cases = {
            "content-length": POST + b"Content-Length: 100\r\n\r\n" + b"x" * 99,
            "chunk data": CHUNKED + b"A\r\n12345",
            "chunk crlf": CHUNKED + b"5\r\nhello",
            "no zero chunk": CHUNKED + b"5\r\nhello\r\n",
            "no final crlf": CHUNKED + b"5\r\nhello\r\n0\r\n",
            "size line": CHUNKED + b"5",
        }
        for name, data in cases.items():
            with self.subTest(name):
                self.assert_rejected(data, 400, half_close=True)

    def test_bad_framing(self):
        both = POST + b"Content-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
        cases = [
            (POST + b"\r\n", 411),
            (both, 400),
            (POST + b"Content-Length: 5\r\nContent-Length: 5\r\n\r\nhello", 400),
            (POST + b"Content-Length: 5, 5\r\n\r\nhello", 400),
            (POST + b"Content-Length: +5\r\n\r\nhello", 400),
            (POST + b"Content-Length: -1\r\n\r\n", 400),
            (POST + b"Content-Length: 1_0\r\n\r\n", 400),
            (POST + b"Content-Length: " + b"9" * 5000 + b"\r\n\r\n", 400),
            (POST + b"Content-Length : 5\r\n\r\nhello", 400),
            (POST + b"X: a\r\n folded\r\nContent-Length: 0\r\n\r\n", 400),
            (POST + b"Content-Length: 0\n\r\n", 400),
            (POST + b"Transfer-Encoding: gzip, chunked\r\n\r\n", 501),
            (POST + b"Transfer-Encoding: xchunked\r\n\r\n", 501),
            (b"POST /sink HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 400),
            (CHUNKED + b"-5\r\nhello\r\n0\r\n\r\n", 400),
            (CHUNKED + b"0x5\r\nhello\r\n0\r\n\r\n", 400),
            (CHUNKED + b"\r\nhello\r\n0\r\n\r\n", 400),
            (CHUNKED + b"5\nhello\r\n0\r\n\r\n", 400),
            (CHUNKED + b"5\r\nhelloXX0\r\n\r\n", 400),
            (CHUNKED + b"0\r\nbad trailer\r\n\r\n", 400),
            (CHUNKED + b"1;" + b"a" * 2000 + b"\r\n", 400),
            (POST + b"Expect: magic\r\nContent-Length: 0\r\n\r\n", 417),
        ]
        for data, status in cases:
            with self.subTest(data[:120]):
                self.assert_rejected(data, status)

    def test_size_limits_checked_before_reading(self):
        over = MAX_BYTES + 1
        self.assert_rejected(POST + b"Content-Length: %d\r\n\r\n" % over, 413)
        self.assert_rejected(CHUNKED + b"%x\r\n" % over, 413)
        self.assert_rejected(CHUNKED + b"1\r\na\r\n%x\r\n" % MAX_BYTES, 413)

    def test_chunk_count_limit(self):
        self.start(limits={"max_chunks": 3})
        ok = CHUNKED + b"1\r\na\r\n" * 3 + b"0\r\n\r\n"
        self.assertIn(b'"bytes_received":3}', self.raw(ok, half_close=True))
        self.assert_rejected(CHUNKED + b"1\r\na\r\n" * 4 + b"0\r\n\r\n", 413)

    def test_rejection_closes_and_does_not_parse_body_as_request(self):
        # The unread body is itself a valid request; it must not be answered.
        self.assert_rejected(
            b"POST /nope HTTP/1.1\r\nHost: t\r\nContent-Length: %d\r\n\r\n" % len(HEALTH) + HEALTH, 404
        )

    def test_error_response_survives_client_still_sending(self):
        raw = self.raw(POST + b"Content-Length: %d\r\n\r\n" % (MAX_BYTES + 1) + b"x" * 200_000)
        self.assertEqual(parse(raw)[0], 413)

    def test_expect_100_continue(self):
        s = self.connect()
        s.sendall(POST + b"Expect: 100-continue\r\nContent-Length: 3\r\nConnection: close\r\n\r\n")
        self.assertEqual(s.recv(1024), b"HTTP/1.1 100 Continue\r\n\r\n")
        s.sendall(b"abc")
        self.assertIn(b'"bytes_received":3}', read_all(s))


class TestRequests(SinkCase):
    def setUp(self):
        self.srv = self.start(server_id="test-1")

    def test_invalid_requests(self):
        host = b" HTTP/1.1\r\nHost: t\r\n"
        cases = [
            (b"nonsense\r\n\r\n", 400),
            (b"GET / HTTP/2.0\r\nHost: t\r\n\r\n", 400),
            (b"GET / HTTP/1.1\r\n\r\n", 400),
            (b"GET /" + b"a" * 9000 + host + b"\r\n", 414),
            (b"GET /" + host + b"X: 1\r\n" * 200 + b"\r\n", 431),
            (b"GET /" + host + (b"X: " + b"a" * 7000 + b"\r\n") * 5 + b"\r\n", 431),
            (b"GET /" + host + b"Content-Length: 3\r\n\r\nabc", 400),
            (b"GET http://[bad/" + host + b"\r\n", 400),
            (b"PUT /sink" + host + b"\r\n", 405),
            (b"GET /missing" + host + b"\r\n", 404),
        ]
        for n in (b"-1", b"+5", b"1_0", b"abc", b"", b"%d" % (MAX_BYTES + 1), b"9" * 5000):
            cases.append((b"GET /bytes/" + n + host + b"\r\n", 400))
        for data, status in cases:
            with self.subTest(data[:60]):
                self.assert_rejected(data, status)

    def test_metadata(self):
        for path in ("/healthz", "/ip"):
            r, doc = self.get_json(path)
            self.assertEqual(r.getheader("X-Shadebench-Server-Id"), "test-1")
            self.assertEqual(doc["server_id"], "test-1")
            self.assertEqual(doc["server_address"], f"127.0.0.1:{self.port}")

    def test_server_id_sources(self):
        with mock.patch.dict(os.environ, {"SHADEBENCH_SINK_ID": "from-env"}):
            self.assertEqual(self.start().server_id, "from-env")
        with mock.patch.dict(os.environ):
            os.environ.pop("SHADEBENCH_SINK_ID", None)
            self.assertNotEqual(self.start().server_id, self.start().server_id)
        with self.assertRaises(ValueError):
            sink.create_sink_server(port=0, server_id="a\r\nX: 1")

    def test_downloads_verify(self):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        self.addCleanup(c.close)
        block = b"".join(hashlib.sha256(b"shadebench-sink-%d" % i).digest() for i in range(2048))
        for n in (0, 1, 10_000, 65535, 65536, 65537, 1_000_000):
            c.request("GET", f"/bytes/{n}")
            r = c.getresponse()
            body = r.read()
            self.assertEqual(body, (block * (n // 65536 + 1))[:n])
            self.assertEqual(r.getheader("X-Shadebench-SHA256"), hashlib.sha256(body).hexdigest())
            self.assertIn("no-store", r.getheader("Cache-Control"))
            self.assertTrue(verify_download(n, [body]))
        self.assertFalse(verify_download(n, [body[:-1]]))
        self.assertFalse(verify_download(n, [body, b"x"]))
        self.assertFalse(verify_download(n, [bytes([body[0] ^ 1]) + body[1:]]))
        with self.assertRaises(ValueError):
            expected_sha256(MAX_BYTES + 1)


class TestForwarding(SinkCase):
    def ip(self, xff=None, **extra):
        headers = dict(extra)
        if xff:
            headers["X-Forwarded-For"] = xff
        _, doc = self.get_json("/ip", headers)
        return doc["ip"], doc["ip_source"]

    def test_ignored_by_default(self):
        self.start()
        self.assertEqual(self.ip("198.51.100.7"), ("127.0.0.1", "socket"))

    def test_ignored_from_untrusted_peer(self):
        self.start(trust_proxy=True, trusted_proxies=["10.0.0.0/8"])
        self.assertEqual(self.ip("198.51.100.7"), ("127.0.0.1", "socket"))

    def test_trusted_proxy(self):
        self.start(trust_proxy=True, trusted_proxies=["127.0.0.0/8"])
        src = "x-forwarded-for"
        self.assertEqual(self.ip("198.51.100.7"), ("198.51.100.7", src))
        self.assertEqual(self.ip("1.1.1.1, 198.51.100.7"), ("198.51.100.7", src))  # spoofed left
        self.assertEqual(self.ip("198.51.100.7, 127.0.0.1"), ("198.51.100.7", src))
        self.assertEqual(self.ip("junk"), ("127.0.0.1", "socket"))
        self.assertEqual(self.ip(**{"X-Real-IP": "1.1.1.1"}), ("127.0.0.1", "socket"))


class TestBounds(SinkCase):
    def assert_closes_within(self, sock, seconds):
        start = time.monotonic()
        raw = read_all(sock)
        self.assertLess(time.monotonic() - start, seconds)
        return raw

    def wait_active(self, srv, count, seconds=5):
        deadline = time.monotonic() + seconds
        while len(srv._active) != count and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertEqual(len(srv._active), count)

    def test_connection_cap_and_slot_recovery(self):
        srv = self.start(limits={"max_connections": 2})
        held = [self.connect() for _ in range(2)]
        for s in held:
            s.sendall(HEALTH)
            self.assertIn(b"200 OK", s.recv(4096))
        self.assertEqual(self.assert_closes_within(self.connect(), 2), b"")
        self.assertEqual(srv.rejected_connections, 1)
        held[0].close()
        self.wait_active(srv, 1)
        time.sleep(0.05)  # the slot is released just after the worker is unlisted
        s = self.connect()
        s.sendall(HEALTH)
        self.assertIn(b"200 OK", s.recv(4096))

    def test_idle_connection_closed(self):
        self.start(limits={"keepalive_timeout": 0.2})
        self.assertEqual(self.assert_closes_within(self.connect(), 2), b"")

    def drip(self, sock, prefix, byte):
        """Feed one byte at a time, so per-recv timeouts alone never fire."""
        sock.sendall(prefix)
        stop = threading.Event()

        def run():
            while not stop.wait(0.05):
                try:
                    sock.sendall(byte)
                except OSError:
                    return

        t = threading.Thread(target=run, daemon=True)
        t.start()
        self.addCleanup(t.join, 2)
        self.addCleanup(stop.set)

    def test_dripped_header_hits_deadline(self):
        self.start(limits={"header_timeout": 0.4})
        s = self.connect()
        self.drip(s, b"GET / HTTP/1.1\r\nX: ", b"a")
        self.assertEqual(parse(self.assert_closes_within(s, 3))[0], 408)

    def test_dripped_body_hits_deadline(self):
        self.start(limits={"transfer_timeout": 0.4})
        s = self.connect()
        self.drip(s, POST + b"Content-Length: 1000\r\n\r\n", b"a")
        status, _, body = parse(self.assert_closes_within(s, 3))
        self.assertEqual((status, json.loads(body)["ok"]), (408, False))

    def test_stalled_body(self):
        self.start(limits={"stall_timeout": 0.2})
        s = self.connect()
        s.sendall(POST + b"Content-Length: 1000\r\n\r\nabc")
        self.assertEqual(parse(self.assert_closes_within(s, 3))[0], 408)

    def test_client_that_never_reads_releases_worker(self):
        srv = self.start(limits={"stall_timeout": 0.3})
        s = self.connect()
        s.sendall(b"GET /bytes/%d HTTP/1.1\r\nHost: t\r\n\r\n" % MAX_BYTES)
        self.wait_active(srv, 1)
        self.wait_active(srv, 0)

    def test_max_requests(self):
        self.start(limits={"max_requests": 2})
        self.assertEqual(self.raw(HEALTH * 3).count(b"HTTP/1.1 200 "), 2)

    def test_server_close_cuts_live_connections(self):
        srv, _ = sink.start_sink_background()
        s = socket.create_connection(srv.server_address, timeout=5)
        self.addCleanup(s.close)
        s.sendall(HEALTH)
        s.recv(4096)
        srv.shutdown()
        srv.server_close()
        self.assertEqual(self.assert_closes_within(s, 2), b"")
        self.assertFalse(srv._active)


@unittest.skipUnless(shutil.which("openssl"), "openssl CLI needed for a throwaway cert")
class TestTLS(SinkCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.cert = os.path.join(cls.tmp.name, "cert.pem")
        cls.key = os.path.join(cls.tmp.name, "key.pem")
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
             "-nodes", "-days", "1", "-subj", "/CN=localhost",
             "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", cls.key, "-out", cls.cert],
            check=True, capture_output=True,
        )
        cls.ctx = ssl.create_default_context(cafile=cls.cert)

    def start_tls(self, **limits):
        return self.start(certfile=self.cert, keyfile=self.key, limits=limits)

    def tls(self):
        s = self.ctx.wrap_socket(self.connect(), server_hostname="127.0.0.1")
        self.addCleanup(s.close)
        return s

    def upload(self, n):
        c = http.client.HTTPSConnection("127.0.0.1", self.port, timeout=5, context=self.ctx)
        try:
            c.request("POST", "/sink", body=b"x" * n)
            return json.loads(c.getresponse().read())
        finally:
            c.close()

    def test_stalled_handshakes_do_not_block_others(self):
        self.start_tls()
        for _ in range(8):
            self.connect()  # connected, never sends a ClientHello
        sizes = [100_000 + i for i in range(16)]
        start = time.monotonic()
        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            docs = list(pool.map(self.upload, sizes))
        self.assertLess(time.monotonic() - start, 4)
        self.assertEqual([d["bytes_received"] for d in docs], sizes)

    def test_handshake_deadline_is_absolute(self):
        self.start_tls(handshake_timeout=0.4)
        s = self.connect()
        start = time.monotonic()
        s.sendall(b"\x16\x03\x01\x02\x00\x01")  # start of a 512-byte handshake record
        s.settimeout(0.05)
        closed = False
        while time.monotonic() - start < 3 and not closed:
            try:
                s.sendall(b"\x00")
                closed = s.recv(1024) == b""
            except socket.timeout:
                continue
            except OSError:
                closed = True
        elapsed = time.monotonic() - start
        self.assertTrue(closed)
        self.assertGreater(elapsed, 0.3)  # closed by the deadline, not a parse error
        self.assertLess(elapsed, 2)

    def test_plaintext_to_tls_port_does_not_kill_server(self):
        self.start_tls()
        self.assertNotIn(b"200 OK", self.raw(HEALTH))
        self.assertEqual(self.upload(5), {"ok": True, "bytes_received": 5})

    def test_partial_tls_upload_not_acked(self):
        self.start_tls(stall_timeout=0.3)
        s = self.tls()
        s.sendall(POST + b"Content-Length: 100\r\n\r\n" + b"x" * 99)
        status, _, body = parse(read_all(s))
        self.assertEqual((status, json.loads(body)["ok"]), (408, False))

    def test_tls_rejection_is_readable_and_closes(self):
        self.start_tls()
        s = self.tls()
        s.sendall(POST + b"Content-Length: %d\r\n\r\n" % (MAX_BYTES + 1) + b"x" * 100_000)
        self.assertEqual(parse(read_all(s))[0], 413)

    def test_tls_download(self):
        self.start_tls()
        s = self.tls()
        s.sendall(b"GET /bytes/1000000 HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
        self.assertTrue(verify_download(1_000_000, [parse(read_all(s))[2]]))

    def test_key_without_cert_refused(self):
        with self.assertRaises(ValueError):
            sink.create_sink_server(port=0, keyfile=self.key)


class TestCLI(unittest.TestCase):
    def test_existing_flags_still_start_the_sink(self):
        proc = subprocess.Popen(
            [sys.executable, "shadebench.py", "sink", "--host", "127.0.0.1", "--port", "0", "--trust-proxy"],
            cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            line = proc.stdout.readline().strip()
            prefix = "shadebench sink listening on http://127.0.0.1:"
            self.assertTrue(line.startswith(prefix), line)
            c = http.client.HTTPConnection("127.0.0.1", int(line[len(prefix):]), timeout=5)
            c.request("GET", "/healthz")
            self.assertIs(json.loads(c.getresponse().read())["ok"], True)
            c.close()
            proc.send_signal(signal.SIGINT)
            _, err = proc.communicate(timeout=5)
            self.assertEqual((proc.returncode, err), (0, ""))
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.communicate()


if __name__ == "__main__":
    unittest.main()
