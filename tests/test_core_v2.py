"""Core tests. Loopback servers, a fake client script and synthetic slot files only."""

from __future__ import annotations

import contextlib
import hashlib
import http.server
import json
import os
import pathlib
import select
import signal
import socket
import socketserver
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from shadebench import core, curlrun, slot_state
from shadebench.sink import start_sink_background
from shadebench.slot_state import Cursor, SlotLease, SlotStateError

KEY = "12345"
REPO = pathlib.Path(__file__).resolve().parent.parent


def gone(pid, timeout=5.0):
    """True once the process has exited (a zombie counts)."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if pathlib.Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0] == "Z":
                return True
        except OSError:
            return True
        time.sleep(0.05)
    return False


class _Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        if self.path.startswith("/slow"):
            time.sleep(4)
        body = b"hello"
        self.send_response(502 if self.path == "/502" else 200)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-ShadeNet-Error", "node_refused")  # an origin trying to forge a code
        self.send_header("X-ShadeNet-Queued", "99")
        if self.path == "/close":
            self.send_header("Connection", "close")
        self.end_headers()
        try:
            self.wfile.write(body)
        except OSError:
            pass

    def log_message(self, *args):
        pass


class _RefusingProxy(socketserver.BaseRequestHandler):
    code = "node_refused"

    def handle(self):
        self.request.recv(65536)
        self.request.sendall(
            f"HTTP/1.1 502 Bad Gateway\r\nX-ShadeNet-Error: {self.code}\r\n"
            "Connection: close\r\nContent-Length: 0\r\n\r\n".encode()
        )


class _Http10(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.recv(65536)
        self.request.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok")


def _relay(a, b):
    while True:
        for s in select.select([a, b], [], [])[0]:
            data = s.recv(65536)
            if not data:
                return
            (b if s is a else a).sendall(data)


class _ConnectProxy(socketserver.BaseRequestHandler):
    extra = b""

    def handle(self):
        host, port = self.request.recv(65536).split()[1].decode().split(":")
        with socket.create_connection((host, int(port))) as up:
            self.request.sendall(b"HTTP/1.1 200 OK\r\n" + self.extra + b"\r\n")
            _relay(self.request, up)


class _QueuedProxy(_ConnectProxy):
    extra = b"X-ShadeNet-Queued: 7\r\n"


class _Socks5h(socketserver.BaseRequestHandler):
    """Accepts only domain-name requests, and maps the name to the port on loopback."""

    def handle(self):
        r = self.request
        r.recv(300)
        r.sendall(b"\x05\x02")
        r.recv(600)
        r.sendall(b"\x01\x00")
        req = r.recv(600)
        if req[3] != 3:
            return
        port = int.from_bytes(req[5 + req[4]:7 + req[4]], "big")
        with socket.create_connection(("127.0.0.1", port)) as up:
            r.sendall(b"\x05\x00\x00\x01" + bytes(6))
            _relay(r, up)


def serve(case, handler, http_server=False):
    cls = http.server.ThreadingHTTPServer if http_server else socketserver.ThreadingTCPServer
    srv = cls(("127.0.0.1", 0), handler)
    srv.daemon_threads = True
    srv.block_on_close = False
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    case.addCleanup(srv.server_close)
    case.addCleanup(srv.shutdown)
    return f"127.0.0.1:{srv.server_address[1]}"


class CurlRunners(unittest.TestCase):
    def setUp(self):
        self.addr = serve(self, _Handler, http_server=True)
        self.base = f"http://{self.addr}"

    def test_ignores_proxy_env_and_curlrc(self):
        with tempfile.TemporaryDirectory() as td:
            pathlib.Path(td, ".curlrc").write_text('proxy = "http://127.0.0.1:1"\n')
            bad = {k: "http://127.0.0.1:1" for k in ("http_proxy", "ALL_PROXY", "all_proxy")}
            with patch.dict(os.environ, dict(bad, HOME=td, CURL_HOME=td, XDG_CONFIG_HOME=td)):
                m, body, timed_out = core.run_curl_single(self.base + "/", "direct", 5, capture_body=True)
                rows, _ = core.run_curl_keepalive_series([self.base + "/"], 5)
        self.assertEqual((m["curl_exit"], m["http_code"], body, timed_out), (0, 200, "hello", False))
        self.assertEqual((m["http_version"], m["remote_ip"]), ("1.1", "127.0.0.1"))
        self.assertEqual(rows[0]["curl_exit"], 0)

    def test_no_proxy_env_cannot_bypass_the_proxy(self):
        proxy = serve(self, _RefusingProxy)
        cfg = core._build_proxy_config("shadenet", shadenet_listen=proxy, shadenet_token="t")
        with patch.dict(os.environ, {"NO_PROXY": "*", "no_proxy": "*"}):
            m, _, _ = core.run_curl_single(self.base + "/", "shadenet", 5, proxy_cfg=cfg)
        self.assertEqual((m["http_code"], m["http_connect"]), (0, 502))
        self.assertEqual(m["proxy_error_code"], "node_refused")
        outcome = core.classify_attempt(m["curl_exit"], m["http_code"], m["errormsg"])
        self.assertEqual(outcome[0], "NODE_REFUSED")

    def test_working_proxies(self):
        http_cfg = core._build_proxy_config(
            "shadenet", shadenet_listen=serve(self, _ConnectProxy), shadenet_token="t")
        rows, _ = core.run_curl_keepalive_series(
            [self.base + "/", self.base + "/502"], 5, http_cfg, arm="shadenet")
        self.assertEqual([(r["curl_exit"], r["http_code"], r["num_connects"]) for r in rows],
                         [(0, 200, 1), (0, 502, 0)])
        # The origin sent X-ShadeNet-Error through the tunnel; it must not count.
        self.assertEqual([r["proxy_error_code"] for r in rows], [None, None])
        socks = core._build_proxy_config("tor", tor_socks=serve(self, _Socks5h), tor_circuit_user="u")
        url = f"http://name.invalid:{self.addr.split(':')[1]}/"
        m, body, _ = core.run_curl_single(url, "tor", 5, capture_body=True, proxy_cfg=socks)
        self.assertEqual((m["curl_exit"], body), (0, "hello"), m)

    def test_arm_and_route_must_agree(self):
        with self.assertRaises(ValueError):
            core.run_curl_single(self.base, "tor", 5)
        with self.assertRaises(ValueError):
            core.run_curl_single(self.base, "direct", 5, proxy_cfg='proxy = "http://127.0.0.1:1"\n')

    def test_config_injection_and_local_dns_proxies_refused(self):
        for cfg in ('proxy = "http://127.0.0.1:1"\nurl = "http://x"\n', 'insecure\n',
                    'proxy = "socks5://127.0.0.1:1"\n', 'proxy-user = "a:b"\n'):
            with self.assertRaises(ValueError):
                curlrun.parse_proxy_cfg(cfg)
        with self.assertRaises(ValueError):
            core._build_proxy_config("shadenet", shadenet_listen="127.0.0.1:1", shadenet_token='a\nurl = "b"')
        cfg = core._build_proxy_config("shadenet", shadenet_listen="127.0.0.1:1", shadenet_token='a"\\b')
        self.assertEqual(curlrun.parse_proxy_cfg(cfg).user, 'shadenet:a"\\b')

    def test_validates_peer_and_http_version(self):
        m, _, _ = core.run_curl_single(self.base, "direct", 5, expected_peer_ip="127.0.0.2")
        self.assertEqual(m["validation_errors"], ["peer_mismatch"])
        self.assertEqual((m["curl_exit"], m["curl_exit_raw"]), (core.VALIDATION_EXIT, 0))
        self.assertEqual(core.classify_attempt(m["curl_exit"], 200, m["errormsg"])[0], "TRANSPORT_ERR")
        m, _, _ = core.run_curl_single("http://" + serve(self, _Http10), "direct", 5)
        self.assertEqual(m["validation_errors"], ["http_version"])

    def test_origin_cannot_forge_a_proxy_code(self):
        m, _, _ = core.run_curl_single(self.base + "/502", "direct", 5)
        self.assertIsNone(m["proxy_error_code"])
        self.assertEqual(core.classify_attempt(0, 502, m["errormsg"])[0], "TRANSPORT_ERR")

    def test_fractional_timeout(self):
        m, _, _ = core.run_curl_single(self.base + "/slow", "direct", 0.4)
        self.assertEqual(m["curl_exit"], 28)
        self.assertAlmostEqual(m["time_total"], 0.4, delta=0.3)
        with self.assertRaises(ValueError):
            core.run_curl_single(self.base, "direct", 0)

    def test_series_reuse_is_observed(self):
        rows, _ = core.run_curl_keepalive_series([self.base + p for p in ("/", "/close", "/", "/")], 5)
        self.assertEqual([r["urlnum"] for r in rows], [0, 1, 2, 3])
        self.assertEqual([r["num_connects"] for r in rows], [1, 0, 1, 0])

    def test_absent_metrics_stay_none(self):
        m = curlrun.parse_curl_json("{}")
        for key in curlrun._INTS + curlrun._FLOATS:
            self.assertIsNone(m[key], key)
        m = curlrun.parse_curl_json('{"num_connects":0,"http_code":0,"speed_download":0}')
        self.assertEqual((m["num_connects"], m["http_code"], m["speed_download"]), (0, 0, 0.0))
        missing = curlrun.missing_metrics(28, "x", "timed_out", 1.0)
        self.assertEqual(missing.keys(), m.keys())
        self.assertIsNone(missing["num_connects"])
        self.assertEqual(core.classify_attempt(7, None, "x")[0], "TRANSPORT_ERR")
        for arm in ("direct", "tor", "shadenet"):
            self.assertEqual(core.infer_reuse_mode(arm, None, {}, call_index=1), "unverified")

    def test_queued_header_comes_from_the_proxy_only(self):
        def run(handler, paths):
            cfg = core._build_proxy_config(
                "shadenet", shadenet_listen=serve(self, handler), shadenet_token="t")
            rows, _ = core.run_curl_keepalive_series([self.base + p for p in paths], 5, cfg, arm="shadenet")
            return [(r["queued"], r["x_shadenet_queued"]) for r in rows]

        # The origin sends the same header on every response; a reused tunnel has no CONNECT answer.
        self.assertEqual(run(_QueuedProxy, ["/", "/"]), [(True, 7), (None, None)])
        self.assertEqual(run(_ConnectProxy, ["/"]), [(False, None)])
        m, _, _ = core.run_curl_single(self.base + "/", "direct", 5)
        self.assertIsNone(m["queued"])

    def test_body_hash_and_save(self):
        want = hashlib.sha256(b"hello").hexdigest()
        m, body, _ = core.run_curl_single(self.base + "/", "direct", 5, body_sha256=True)
        self.assertEqual((m["body_sha256"], body), (want, ""))
        self.assertIsNone(core.run_curl_single(self.base + "/", "direct", 5)[0]["body_sha256"])
        with tempfile.TemporaryDirectory() as td:
            out = pathlib.Path(td, "body")
            m, _, _ = core.run_curl_single(self.base + "/", "direct", 5, save_body_path=out)
            self.assertEqual((out.read_bytes(), m["body_sha256"]), (b"hello", want))
            with self.assertRaises(FileExistsError):
                core.run_curl_single(self.base + "/", "direct", 5, save_body_path=out)

    def test_series_keeps_finished_rows_on_watchdog(self):
        urls = [self.base + p for p in ("/", "/", "/slow1", "/slow2")]
        # Shrink the watchdog, not curl's own limit, to force a kill mid-series.
        with patch.object(curlrun, "_WATCHDOG_GRACE_S", -9.0):
            rows, timed_out = core.run_curl_keepalive_series(urls, 10)
        self.assertTrue(timed_out)
        self.assertEqual([r["transfer_state"] for r in rows],
                         ["finished", "finished", "timed_out", "not_attempted"])
        self.assertEqual([r["missing_record"] for r in rows], [False, False, True, True])
        self.assertIsNone(rows[2]["time_total"])
        self.assertEqual([r["urlnum"] for r in rows], [0, 1, 2, 3])


class StructuredErrors(unittest.TestCase):
    def test_text_is_never_a_refusal(self):
        for text in ("403 target_not_allowed", "node x refused: bad", "connection timed out"):
            self.assertEqual(core.classify_attempt(56, 0, text)[:2], ("TRANSPORT_ERR", None))

    def test_codes(self):
        cases = {"node_refused": "NODE_REFUSED", "rpc": "RPC_ERR", "slot_state": "TRANSPORT_ERR"}
        for code, outcome in cases.items():
            self.assertEqual(core.classify_attempt(56, 0, curlrun.CurlError("x", code))[0], outcome)
        self.assertEqual(curlrun.proxy_error_code("HTTP/1.1 502 x\r\nX-ShadeNet-Error: Bad!\r\n\r\n"),
                         "unrecognized")

    def test_log_parser_uses_codes(self):
        def line(**fields):
            return json.dumps({"timestamp": "t", "fields": fields})

        parsed = core.parse_shadenet_log_lines([
            line(message="CONNECT refused", code="node_refused", error="node abc refused: gate:bad-root"),
            line(message="CONNECT refused", code="rpc", error="rpc: 429"),
            line(message="gateway connection refused while warming"),
            line(message="member set fetch failed; trying the next RPC", error="rpc timeout"),
            'INFO CONNECT refused peer=127.0.0.1:1 code="node_refused" error=node abc refused: session-lost',
        ])
        self.assertEqual([r["reason"] for r in parsed["node_refused"]], ["gate:bad-root", "session-lost"])
        self.assertEqual(len(parsed["rpc_errors"]), 1)

    def test_log_parser_reads_queue_events(self):
        parsed = core.parse_shadenet_log_lines([
            json.dumps({"timestamp": "t", "fields": {"message": "budget spent; queued for the next epoch",
                                                     "position": 0, "eta_secs": 41}}),
            json.dumps({"timestamp": "t", "fields": {"message": "queued tunnel opened",
                                                     "target": "a.example:443", "waited_ms": 41250}}),
            "INFO queued tunnel opened target=b.example:443 waited_ms=1500",
            json.dumps({"fields": {"message": "ready"}}),
        ])
        self.assertEqual([(q["target"], q["waited_ms"], q["queued_s"]) for q in parsed["queued_tunnels"]],
                         [("a.example:443", 41250.0, 41.25), ("b.example:443", 1500.0, 1.5)])
        self.assertEqual([q["eta_s"] for q in parsed["queue_waits"]], [41.0])
        self.assertEqual(core.parse_shadenet_log_lines([])["queued_tunnels"], [])

    def test_log_redaction(self):
        key = "k" * 32
        text = (f'{{"rpc":"https://u:pw@rpc.example/v2/{key}?apikey=s3cret","n":1}} '
                f"trying https://a.example/{key},https://b.example/x?token=s3cret. "
                "wss://u:p/w@c.example/ next http://127.0.0.1:8118/ok")
        out = core.redact_log_text(text)
        for secret in (key, "s3cret", "pw", "u:p"):
            self.assertNotIn(secret, out)
        for kept in ("rpc.example/v2/", "a.example", "b.example/x", '","n":1}', "http://127.0.0.1:8118/ok"):
            self.assertIn(kept, out)

    def test_canopy_uses_upstream_field_names(self):
        nodes = core.parse_canopy_gateways({"directory": {"gateways": [
            {"onion": "a", "caps": {"admits": ["staked"], "region": "eu"}},
            {"onion": "b", "caps": {"admits": ["paid"]}},
            {"onion": "c", "admits": ["staked"], "region": "us", "caps": {"region": "eu"}},
            {"onion": "d", "capabilities": {"admit": ["demo"]}},
            {"onion": "e"},
            {"caps": {}},
        ]}})
        self.assertEqual([(n["onion"], n["region"], n["admit"]) for n in nodes],
                         [("a", "eu", ["staked"]), ("c", "us", ["staked"]), ("e", None, [])])

    def test_log_slice_holds_partial_lines(self):
        with tempfile.TemporaryDirectory() as td:
            log = pathlib.Path(td, "log")
            text = json.dumps({"fields": {"message": "admission timing", "kind": "ticket"}}).encode()
            log.write_bytes(text[:20])
            offset, parsed = core.read_log_slice(log, 0)
            self.assertEqual((offset, parsed["admission_timings"]), (0, []))
            log.write_bytes(text)
            self.assertEqual(len(core.read_log_slice(log, 0, final=True)[1]["admission_timings"]), 1)
            log.write_bytes(text + b"\n")
            offset, parsed = core.read_log_slice(log, offset)
            self.assertEqual((offset, len(parsed["admission_timings"])), (len(text) + 1, 1))
            log.write_bytes(b"")
            with self.assertRaises(RuntimeError):
                core.read_log_slice(log, offset)


class Runs(unittest.TestCase):
    def test_immutable_and_hashed(self):
        with tempfile.TemporaryDirectory() as td:
            run = pathlib.Path(td, "run")
            w = core.RunWriter(run)
            self.assertEqual(json.loads(w.state_path.read_text())["state"], "running")
            rpc = "https://a.example/v2/" + "k" * 32 + ",https://b.example/v2/" + "q" * 32
            with patch.dict(os.environ, {"SHADENET_RPC_URL": rpc}):
                w.write_meta({"suite": "x", "run_id": "forged"})
            w.write_event({"a": 1})
            w.close()
            w.close()
            state, meta = (json.loads(p.read_text()) for p in (w.state_path, w.meta_path))
            self.assertEqual((state["state"], state["events"]), ("complete", 1))
            self.assertEqual(state["sha256"]["events.jsonl"], core.sha256_file(w.events_path))
            self.assertEqual(meta["run_id"], w.run_id)
            self.assertEqual(len(meta["source"]["source_sha256"]), 64)
            self.assertNotIn("kkkk", meta["rpc_url"])
            self.assertNotIn("qqqq", meta["rpc_url"])
            self.assertFalse(stat.S_IMODE(w.events_path.stat().st_mode) & 0o222)
            with self.assertRaises(FileExistsError):
                core.RunWriter(run)
            with self.assertRaises(RuntimeError):
                w.write_meta({})

    def test_extra_artifacts_are_hashed_and_the_client_log_stays_private(self):
        with tempfile.TemporaryDirectory() as td:
            w = core.RunWriter(pathlib.Path(td, "run"))
            providers = w.run_dir / "providers.json"
            providers.write_text("{}")
            w.client_log_path.write_text("log")
            extra = w.run_dir / "sub" / "extra.txt"
            extra.parent.mkdir()
            extra.write_text("x")
            w.register_artifact(extra)
            outside = pathlib.Path(td, "outside")
            outside.write_text("x")
            for bad in (outside, w.state_path, w.run_dir / "absent"):
                with self.assertRaises(ValueError):
                    w.register_artifact(bad)
            w.close()
            hashes = json.loads(w.state_path.read_text())["sha256"]
            self.assertEqual(set(hashes), {"events.jsonl", "client.log", "providers.json", "sub/extra.txt"})
            self.assertEqual(hashes["providers.json"], core.sha256_file(providers))
            modes = [stat.S_IMODE(p.stat().st_mode) for p in (providers, extra, w.client_log_path)]
            self.assertEqual(modes, [0o444, 0o444, 0o400])
            with self.assertRaises(RuntimeError):
                w.register_artifact(extra)

    def test_failure_seen_through_exit_stack(self):
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(KeyError), contextlib.ExitStack() as stack:
                w = core.RunWriter(pathlib.Path(td, "run"))
                stack.callback(w.close)
                raise KeyError("x")
            self.assertEqual(json.loads(w.state_path.read_text())["state"], "failed")

    def test_failure_is_recorded(self):
        with tempfile.TemporaryDirectory() as td:
            w = core.RunWriter(pathlib.Path(td, "run"))
            with self.assertRaises(KeyError):
                try:
                    raise KeyError("x")
                finally:
                    w.close()
            state = json.loads(w.state_path.read_text())
            self.assertEqual((state["state"], state["error_type"]), ("failed", "KeyError"))
        self.assertNotEqual(core.utc_run_stamp(), core.utc_run_stamp())


FAKE_CLIENT = """#!{python}
import http.server, json, os, pathlib, sys
if "--version" in sys.argv:
    print(os.environ.get("FAKE_VERSION", "shadenet 0.7.5 (commit 0123456789ab)")); sys.exit()
mode = os.environ.get("FAKE_MODE", "")
if mode == "exit":
    sys.exit(3)
d = pathlib.Path(os.environ["SHADENET_SLOT_STATE_DIR"])
if mode == "stray":
    d = pathlib.Path(os.environ["XDG_STATE_HOME"], "shade-tree", "rln-slots"); d.mkdir(parents=True)
if os.environ.get("FAKE_ARTI"):
    print(json.dumps(dict(fields=dict(message="embedded Arti bootstrap complete"))), flush=True)
nxt = dict(rewind=0, idle=3).get(mode, 4)
name = "777.json" if mode == "other-key" else "12345.json"
(d / name).write_text(json.dumps(dict(version=1, epoch=7, nextSlot=nxt)))
statuses = json.loads(os.environ.get("FAKE_STATUS", '[{{"state":"ready","torReady":true}}]'))
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        ok = self.headers["Authorization"] == "Bearer synthetic"
        self.send_response(200 if ok else 401); self.end_headers()
        self.wfile.write(json.dumps(statuses.pop(0) if len(statuses) > 1 else statuses[0]).encode())
    def log_message(self, *a): pass
host, port = sys.argv[sys.argv.index("--listen") + 1].split(":")
http.server.HTTPServer((host, int(port)), H).serve_forever()
"""


class SlotSafety(unittest.TestCase):
    def setUp(self):
        self.addCleanup(setattr, SlotLease, "failure", None)
        g = patch.object(SlotLease, "guard", slot_state.SlotRunGuard())
        g.start()
        self.addCleanup(g.stop)
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.root = pathlib.Path(td.name).resolve()
        self.slots = self.root / "home/.local/state/shade-tree/rln-slots"
        self.slots.mkdir(parents=True)
        self.isolated = self.root / "isolated"
        self.isolated.mkdir()
        self.env = {"HOME": str(self.root / "home"), "PATH": os.environ["PATH"],
                    "SHADENET_PROXY_TOKEN": "synthetic"}
        self.write(3)
        # Never let clients running on the developer's machine affect these tests.
        p = patch.object(slot_state, "list_processes", return_value=[(1, "init")])
        self.ps = p.start()
        self.addCleanup(p.stop)

    def write(self, next_slot, name=KEY, directory=None):
        d = directory or self.slots
        d.mkdir(parents=True, exist_ok=True)
        (d / f"{name}.json").write_text(json.dumps(dict(version=1, epoch=7, nextSlot=next_slot)))

    def acquire(self, **kw):
        env = dict(self.env, **kw.pop("env", {}))
        kw.setdefault("slot_key", KEY)
        lease = SlotLease.acquire(env, self.isolated, "shadenet", **kw)
        self.addCleanup(lease.release)
        return lease

    def refuse(self, **kw):
        with self.assertRaises(SlotStateError):
            self.acquire(**kw)

    def test_accepts_one_cursor_and_excludes_a_second_run(self):
        lease = self.acquire()
        self.assertEqual(lease.before, {f"{KEY}.json": Cursor(7, 3)})
        self.assertEqual(lease.child_env()["SHADENET_SLOT_STATE_DIR"], str(self.slots))
        self.refuse()
        lease.release()
        self.acquire()

    def test_refuses_ambiguity(self):
        self.refuse(env={"SHADENET_SLOT_STATE_DIR": "/a", "SHADE_TREE_SLOT_STATE_DIR": "/b"})
        self.refuse(env={"SHADENET_SLOT_CURSOR": "/a.json"})
        self.refuse(env={"SHADENET_SLOT_STATE_DIR": "off"})
        self.refuse(env={"XDG_STATE_HOME": "relative"})
        self.refuse(slot_key="999")
        self.write(0, directory=self.isolated / "shade-tree/rln-slots")
        self.refuse()

    def test_refuses_two_directories_with_cursors(self):
        self.write(0, directory=self.root / "xdg/shade-tree/rln-slots")
        self.refuse(env={"XDG_STATE_HOME": str(self.root / "xdg")})

    def test_several_cursors_need_a_key(self):
        self.acquire(slot_key=None, allow_single_cursor=True).release()
        self.write(1, name="777")
        self.refuse(slot_key=None, allow_single_cursor=True)
        self.acquire(slot_key=KEY)

    def test_slot_key_is_required_and_canonical(self):
        for key in (None, "", "0x1", "012345", "12a", KEY + "\n"):
            self.refuse(slot_key=key)
        c = self.client(slot_key=None)
        with self.assertRaisesRegex(SlotStateError, "slot key"):
            c._start_guarded()
        self.assertIsNone(c.proc)
    def test_missing_cursor_needs_first_use(self):
        (self.slots / f"{KEY}.json").unlink()
        self.refuse()
        self.acquire(allow_first_use=True)

    def test_first_use_covers_one_lease(self):
        path = self.slots / f"{KEY}.json"
        path.unlink()
        lease = self.acquire(allow_first_use=True)
        lease.verify()
        lease.release()
        with self.assertRaisesRegex(SlotStateError, "first lease"):
            self.acquire(allow_first_use=True)

    def test_cursors_are_a_floor_for_the_next_lease(self):
        path = self.slots / f"{KEY}.json"
        lease = self.acquire(allow_first_use=True)
        self.write(5)
        lease.verify()
        lease.release()
        self.write(4)
        with self.assertRaisesRegex(SlotStateError, "backwards since"):
            self.acquire(allow_first_use=True)
        path.unlink()
        with self.assertRaisesRegex(SlotStateError, "disappeared since"):
            self.acquire(allow_first_use=True)
        self.refuse(env={"SHADENET_SLOT_STATE_DIR": str(self.root / "home")})  # another directory
        self.write(5)
        self.acquire()

    def test_new_or_foreign_cursor_movement_is_reported(self):
        lease = self.acquire(allow_first_use=True)  # the cursor exists, so nothing may be created
        self.write(1, name="777")
        with self.assertRaisesRegex(SlotStateError, "leaf-named"):
            lease.verify()
        lease.release()
        lease = self.acquire()
        self.write(2, name="777")
        with self.assertRaisesRegex(SlotStateError, "not the cursor of the slot key"):
            lease.verify()

    def test_missing_directory_says_what_to_do(self):
        (self.slots / f"{KEY}.json").unlink()
        self.slots.rmdir()
        with self.assertRaisesRegex(SlotStateError, "mkdir -p -m 0700"):
            self.acquire(allow_first_use=True)
        with self.assertRaisesRegex(SlotStateError, "state is lost"):
            self.acquire()

    def test_client_versions(self):
        for text in ("shadenet 0.7.2", "shadenet 0.7.5 (commit 0123456789ab)", "shade-tree v1.0.0",
                     "shadenet 0.8.0-rc.1"):
            slot_state.check_client_version(text)
        for text in (None, "", "shadenet fake", "shadenet 0.7", "shadenet 0.7.1", "shadenet 0.7.0 (commit x)",
                     "shadenet 0.7.2-rc.1", "error: needs 9.9.9", "curl 8.5.0"):
            with self.assertRaises(SlotStateError, msg=text):
                slot_state.check_client_version(text)

    def test_client_config(self):
        default = self.root / "home/.config/shadenet/config.toml"
        xdg = self.root / "xdg/shadenet/config.toml"
        for p in (default, xdg):
            p.parent.mkdir(parents=True)
        self.assertIsNone(slot_state.check_client_config(self.env))
        default.write_text('# preopen_books = true\nnetwork = "sepolia"\npreopen_books = false # off\n')
        self.assertEqual(slot_state.check_client_config(self.env), default)
        for bad in ("preopen_books = true", '"preopen_books"=true', "  cache_dir = '/x'", 'cache_dir=""',
                    '"cache\\u005fdir" = "/x"', "\ufeffcache_dir = '/x'"):
            default.write_text(f'network = "sepolia"\n{bad}\n' if bad[0] != "\ufeff" else bad, encoding="utf-8")
            with self.assertRaises(SlotStateError, msg=bad):
                slot_state.check_client_config(self.env)
        # The client reads only the most specific file.
        env = dict(self.env, XDG_CONFIG_HOME=str(self.root / "xdg"))
        self.assertIsNone(slot_state.check_client_config(env))
        xdg.write_text("cache_dir = '/x'\n")
        with self.assertRaises(SlotStateError):
            slot_state.check_client_config(env)
        for name in ("SHADENET_CONFIG", "SHADE_TREE_CONFIG"):
            with self.assertRaises(SlotStateError):
                slot_state.check_client_config({name: str(xdg)})
            with self.assertRaisesRegex(SlotStateError, "not found"):
                slot_state.check_client_config({name: str(self.root / "absent")})

    def test_refuses_corrupt_or_linked_cursor(self):
        path = self.slots / f"{KEY}.json"
        for text in ("", "[]", '{"version":2,"epoch":1,"nextSlot":1}',
                     '{"version":1,"epoch":1,"nextSlot":true}',
                     '{"version":1,"epoch":1,"nextSlot":5,"nextSlot":0}'):
            path.write_text(text)
            self.refuse()
            self.assertEqual(path.read_text(), text)
        path.unlink()
        path.symlink_to(self.root / "elsewhere")
        self.refuse()

    def test_refuses_locks_and_running_clients(self):
        lock = self.slots / f"{KEY}.json.lock"
        lock.mkdir()
        self.refuse()
        self.assertTrue(lock.exists())
        lock.rmdir()
        for args in ("/usr/bin/shadenet proxy", "/opt/shade-tree egress", "node --no-warnings /x/shade-tree-client.mjs"):
            self.ps.return_value = [(1, args)]
            self.refuse()
        self.ps.return_value = [(1, "node /app/shadenet-node.mjs"), (2, "vim shadenet proxy.md")]
        self.acquire()

    def test_extra_args(self):
        slot_state.check_extra_args(["--region", "us", "--preopen"])
        for args in (["--identity", "x"], ["--slot-cursor=x"], ["--epoch", "1"], ["--region"], ["x"]):
            with self.assertRaises(SlotStateError):
                slot_state.check_extra_args(args)

    # -- launch, against a fake client only ---------------------------------

    def client(self, mode="", env=None, **kw):
        fake = self.root / "shadenet-fake"
        fake.write_text(FAKE_CLIENT.format(python=sys.executable))
        fake.chmod(0o755)
        p = patch.dict(os.environ, dict(self.env, FAKE_MODE=mode, **(env or {})), clear=True)
        p.start()
        self.addCleanup(p.stop)
        kw = dict(dict(slot_key=KEY, skip_epoch_wait=True, ready_timeout_s=10), **kw)
        c = core.ShadeNetClient(self.root / "client.log", str(fake), **kw)
        self.addCleanup(self._kill, c)
        return c

    @staticmethod
    def _kill(client):
        if client.proc and client.proc.poll() is None:
            client.proc.kill()
            client.proc.wait()

    def test_public_start_uses_guarded_launcher(self):
        c = self.client()
        addr, state = c.start()
        try:
            self.assertTrue(addr.startswith("127.0.0.1:"))
            self.assertIsNotNone(c.proc)
            self.assertNotEqual(state, self.slots)
        finally:
            c.stop()
        # Public start() still refuses missing slot_key
        c2 = self.client(slot_key=None)
        with self.assertRaisesRegex(SlotStateError, "slot key"):
            c2.start()
        self.assertIsNone(c2.proc)

    def test_guarded_launch_keeps_canonical_state(self):
        c = self.client()
        _, state_dir = c._start_guarded()
        proc = c.proc
        self.assertTrue(state_dir.exists())
        self.assertIs(c.tor_ready, True)
        self.assertEqual(stat.S_IMODE(c.log_path.stat().st_mode), 0o600)
        self.refuse()
        c.stop()
        c.stop()
        self.assertIsNotNone(proc.poll())
        self.assertFalse(state_dir.exists())
        self.assertEqual(slot_state.read_cursors(self.slots)[f"{KEY}.json"], Cursor(7, 4))
        self.acquire()

    def refuse_start(self, client, pattern, error=SlotStateError):
        with self.assertRaisesRegex(error, pattern):
            client._start_guarded()
        self.assertIsNone(client.proc)

    def test_existing_log_is_made_private(self):
        c = self.client()
        c.log_path.write_text("old\n")
        c.log_path.chmod(0o644)
        c._start_guarded()
        c.stop()
        self.assertEqual(stat.S_IMODE(c.log_path.stat().st_mode), 0o600)
        self.assertTrue(c.log_path.read_text().startswith("old"))

    def test_warm_state_dir_isolation_and_stray_slot_guard(self):
        import shutil
        warm_dir = self.root / "persistent-arti-cache"
        c = self.client(warm_state_dir=warm_dir)
        _, state_dir = c.start()
        self.assertEqual(state_dir, warm_dir.resolve())
        self.assertTrue(warm_dir.exists())
        c.stop()
        # Persistent warm_state_dir is kept across runs while canonical slots stay pinned and advance
        self.assertTrue(warm_dir.exists())
        self.assertEqual(slot_state.read_cursors(self.slots)[f"{KEY}.json"], Cursor(7, 4))

        # Tor state and cache are separate directories, both private
        for name in ("state", "cache"):
            self.assertEqual(stat.S_IMODE((warm_dir / name).stat().st_mode), 0o700)

        # A pre-existing stray cursor is refused in the current layout and in the pre-split one
        for base in (warm_dir, warm_dir / "state"):
            self.write(1, directory=base / "shade-tree/rln-slots")
            c_bad = self.client(warm_state_dir=warm_dir)
            with self.assertRaisesRegex(SlotStateError, "slot cursors also exist"):
                c_bad.start()
            shutil.rmtree(base / "shade-tree")
            SlotLease.failure = None

        # Client writing a stray cursor into warm_state_dir triggers SlotStateError on stop and keeps it
        c_stray = self.client(mode="stray", warm_state_dir=warm_dir)
        c_stray.start()
        with self.assertRaisesRegex(SlotStateError, "outside the lease"):
            c_stray.stop()
        self.assertTrue((warm_dir / "state/shade-tree/rln-slots").exists())

    def test_arti_marker_needs_a_logged_bootstrap(self):
        warm = self.root / "warm"
        self.assertFalse(core.arti_state_preexisting(None))
        self.assertFalse(core.arti_state_preexisting(warm))
        # Ready, but no bootstrap was logged: the used directory still counts as cold.
        c = self.client(warm_state_dir=warm)
        c.start()
        c.stop()
        self.assertTrue((warm / "state").is_dir())
        self.assertFalse(core.arti_state_preexisting(warm))
        c = self.client(warm_state_dir=warm, env={"FAKE_ARTI": "1"})
        c.start()
        c.stop()
        self.assertTrue(core.arti_state_preexisting(warm))
        marker = core.arti_marker_path(warm)
        self.assertEqual(marker, warm / "state/.arti_bootstrapped_ok")
        self.assertEqual(json.loads(marker.read_text())["binary_sha256"],
                         core.sha256_file(self.root / "shadenet-fake"))
        # A linked marker proves nothing about this directory.
        marker.rename(self.root / "elsewhere")
        marker.symlink_to(self.root / "elsewhere")
        self.assertFalse(core.arti_state_preexisting(warm))

    def prime(self, mode, env=None, **kw):
        self.client(mode, env=env)  # writes the fake binary and sets the environment
        return core.prime_warm_state(self.root / "warm", shadenet_bin=str(self.root / "shadenet-fake"),
                                     slot_key=KEY, skip_epoch_wait=True, **kw)

    def test_prime_warm_state_marks_the_directory_without_spending(self):
        info = self.prime("idle", {"FAKE_ARTI": "1"}, ready_timeout_s=10)
        self.assertFalse(info["tor_state_preexisting"])
        self.assertTrue(core.arti_state_preexisting(self.root / "warm"))
        self.assertEqual(slot_state.read_cursors(self.slots)[f"{KEY}.json"], Cursor(7, 3))
        self.assertTrue(self.prime("idle", {"FAKE_ARTI": "1"}, ready_timeout_s=10)["tor_state_preexisting"])

    def test_prime_warm_state_fails_without_a_bootstrap(self):
        with self.assertRaisesRegex(RuntimeError, "not primed"):
            self.prime("idle", ready_timeout_s=1)
        self.assertFalse(core.arti_state_preexisting(self.root / "warm"))

    def test_prime_warm_state_rejects_a_spent_slot(self):
        with self.assertRaises(SlotStateError):
            self.prime("", {"FAKE_ARTI": "1"}, ready_timeout_s=10)

    def test_launch_gates(self):
        self.refuse_start(self.client(env={"FAKE_VERSION": "shadenet 0.7.1"}), "older than 0.7.2")
        self.refuse_start(self.client(env={"FAKE_VERSION": "?"}), "cannot tell")
        self.refuse_start(self.client(allowed_binary_sha256=["0" * 64]), "allow list")
        config = self.root / "config.toml"
        config.write_text("preopen_books = true\n")
        self.refuse_start(self.client(env={"SHADENET_CONFIG": str(config)}), "preopen_books")
        # None of the refusals touched slot state or used up the first lease.
        self.assertIsNone(SlotLease.guard.directory)
        digest = core.sha256_file(self.root / "shadenet-fake")
        c = self.client(allowed_binary_sha256=[digest.upper()])
        c._start_guarded()
        c.stop()

    def test_waits_for_tor(self):
        c = self.client(env={"FAKE_STATUS": json.dumps(
            [{"state": "ready", "torReady": False}] * 2 + [{"state": "ready", "torReady": True}])})
        c._start_guarded()
        self.assertIs(c.tor_ready, True)
        c.stop()
        c = self.client(env={"FAKE_STATUS": '[{"state":"ready"}]'})  # a client without the field
        c._start_guarded()
        self.assertIsNone(c.tor_ready)
        c.stop()
        c = self.client(env={"FAKE_STATUS": '[{"state":"ready","torReady":false}]'}, ready_timeout_s=1)
        self.refuse_start(c, "torReady is not true", RuntimeError)
        self.assertIs(c.tor_ready, False)
        # Explicit no_warm=True (used by canopy discovery) accepts ready with cold Tor
        c = self.client(env={"FAKE_STATUS": '[{"state":"ready","torReady":false}]'}, ready_timeout_s=1)
        c._start_guarded(no_warm=True)
        self.assertIs(c.tor_ready, False)
        c.stop()

    def test_reported_identity_must_match(self):
        c = self.client(env={"FAKE_STATUS": '[{"state":"degraded","identityCommitment":"777"}]'})
        self.refuse_start(c, "different identity")
        c = self.client(env={"FAKE_STATUS": json.dumps(
            [{"state": "ready", "identityCommitment": KEY}])})
        c._start_guarded()
        c.stop()

    def test_client_on_another_cursor_is_reported(self):
        c = self.client("other-key", allow_first_use=True)
        c._start_guarded()
        with self.assertRaisesRegex(SlotStateError, "another identity"):
            c.stop()
        self.refuse()

    def test_epoch_wait_happens_once_under_the_lease(self):
        self.assertEqual(core.ShadeNetClient(self.root / "l", "/nonexistent").epoch_wait_s, 65.0)
        c = self.client(skip_epoch_wait=False, epoch_wait_s=65.0)
        clock, slept = [0.0], []

        def sleep(seconds):
            self.assertIsNone(c.proc)
            self.assertIsNotNone(c._lease._fd)
            slept.append(seconds)
            clock[0] += seconds

        fake_time = unittest.mock.Mock(monotonic=lambda: clock[0], sleep=sleep)
        with patch.object(slot_state, "time", fake_time):
            for _ in range(2):
                c._start_guarded()
                c.stop()
        self.assertEqual(slept, [65.0])

    def test_epoch_wait_sees_other_clients(self):
        def during(action):
            clock = [0.0]

            def sleep(seconds):
                action()
                clock[0] += seconds

            c = self.client(skip_epoch_wait=False)
            with patch.object(slot_state, "time", unittest.mock.Mock(monotonic=lambda: clock[0], sleep=sleep)):
                self.refuse_start(c, "another")

        during(lambda: self.write(9))
        during(lambda: setattr(self.ps, "return_value", [(1, "shadenet proxy")]))

    def test_epoch_longer_than_the_wait_is_refused(self):
        status = '[{"state":"ready","torReady":true,"epochSeconds":60}]'
        c = self.client(env={"FAKE_STATUS": status}, skip_epoch_wait=False, epoch_wait_s=0.01)
        self.refuse_start(c, "longer than the wait")
        with self.assertRaises(ValueError):
            self.client(skip_epoch_wait=False, epoch_wait_s=float("nan"))._start_guarded()

    @unittest.skipUnless(sys.platform.startswith("linux"), "needs /proc")
    def test_sigterm_stops_the_client_and_verifies_cursors(self):
        self.client()  # writes the fake binary and sets the environment
        script = self.root / "run.py"
        script.write_text(
            "import contextlib, pathlib, sys, time\n"
            "from shadebench import core, slot_state\n"
            "slot_state.list_processes = lambda: [(1, 'init')]\n"
            "core.install_termination_handlers()\n"
            "root = pathlib.Path(sys.argv[1])\n"
            f"c = core.ShadeNetClient(root / 'c.log', str(root / 'shadenet-fake'), slot_key='{KEY}',\n"
            "                        skip_epoch_wait=True, ready_timeout_s=10)\n"
            "with contextlib.ExitStack() as stack:\n"
            "    stack.callback(lambda: print(slot_state.SlotLease.guard.floor, flush=True))\n"
            "    stack.callback(c.stop)\n"
            "    c._start_guarded()\n"
            "    print(c.proc.pid, flush=True)\n"
            "    time.sleep(30)\n")
        env = dict(os.environ, PYTHONPATH=str(REPO))
        for sig in (signal.SIGTERM, signal.SIGHUP):
            p = subprocess.Popen([sys.executable, str(script), str(self.root)], env=env,
                                 stdout=subprocess.PIPE, text=True)
            self.addCleanup(p.stdout.close)
            self.addCleanup(p.kill)
            pid = int(p.stdout.readline())
            p.send_signal(sig)
            self.assertIn("next_slot=4", p.stdout.read())
            self.assertEqual(p.wait(10), 128 + sig)
            self.assertTrue(gone(pid))

    def test_early_exit_cleans_up(self):
        c = self.client("exit")
        with self.assertRaisesRegex(RuntimeError, "exit=3"):
            c._start_guarded()
        self.assertEqual((c.proc, c.state_dir, c._lease, c.log_fh), (None,) * 4)
        self.acquire()

    def test_rewind_is_reported(self):
        c = self.client("rewind")
        c._start_guarded()
        with self.assertRaisesRegex(SlotStateError, "backwards"):
            c.stop()
        self.refuse()  # no further launches in this process

    def test_stray_slot_state_is_kept(self):
        c = self.client("stray")
        _, state_dir = c._start_guarded()
        self.addCleanup(core.shutil.rmtree, state_dir, True)
        with self.assertRaisesRegex(SlotStateError, "outside the lease"):
            c.stop()
        self.assertTrue((state_dir / "state/shade-tree/rln-slots" / f"{KEY}.json").exists())

    def test_client_started_during_launch_is_refused(self):
        c = self.client()
        self.ps.side_effect = [[(1, "init")], [(1, "shadenet proxy")]]
        with self.assertRaisesRegex(SlotStateError, "another ShadeNet client"):
            c._start_guarded()
        self.assertIsNone(c.proc)


class Processes(unittest.TestCase):
    @unittest.skipUnless(sys.platform.startswith("linux"), "PR_SET_PDEATHSIG is Linux only")
    def test_child_dies_with_a_killed_parent(self):
        code = ("import subprocess, time\nfrom shadebench import core\n"
                "p = subprocess.Popen(['sleep', '60'], preexec_fn=core.parent_death_preexec())\n"
                "print(p.pid, flush=True)\ntime.sleep(60)\n")
        parent = subprocess.Popen([sys.executable, "-c", code], cwd=str(REPO),
                                  stdout=subprocess.PIPE, text=True)
        self.addCleanup(parent.stdout.close)
        pid = int(parent.stdout.readline())
        self.assertFalse(gone(pid, 0.2))
        parent.kill()  # SIGKILL: no Python cleanup runs
        parent.wait()
        self.assertTrue(gone(pid))

    def test_tor_ignores_system_torrc(self):
        with tempfile.TemporaryDirectory() as td:
            fake = pathlib.Path(td, "tor")
            fake.write_text(
                f"#!{sys.executable}\nimport json, pathlib, sys, time\na = sys.argv[1:]\n"
                "if '--version' in a: print('Tor fake'); sys.exit()\n"
                "rc = [a[a.index(k) + 1] for k in ('-f', '--defaults-torrc')]\n"
                f"pathlib.Path({str(pathlib.Path(td, 'seen'))!r}).write_text("
                "json.dumps([pathlib.Path(p).read_text() for p in rc]))\n"
                "pathlib.Path(a[a.index('--Log') + 1].split(' ', 2)[2]).write_text('Bootstrapped 100%')\n"
                "time.sleep(60)\n")
            fake.chmod(0o755)
            with patch.dict(os.environ, {"PATH": td + os.pathsep + os.environ["PATH"]}):
                os.environ.pop("TOR_SOCKS", None)
                tor = core.TorManager(ready_timeout_s=10)
                self.addCleanup(tor.stop)
                tor.start()
                tor.stop()
            self.assertEqual(json.loads(pathlib.Path(td, "seen").read_text()), ["", ""])


class SinkCompat(unittest.TestCase):
    def test_upload_and_exit_ip(self):
        srv, base = start_sink_background()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        with tempfile.TemporaryDirectory() as td:
            up = core.make_deterministic_payload(pathlib.Path(td, "u p"), 100_000)
            m, body, _ = core.run_curl_single(base + "/sink", "direct", 5, "POST", up, True)
        self.assertEqual((m["curl_exit"], m["size_upload"]), (0, 100_000))
        self.assertEqual(json.loads(body)["bytes_received"], 100_000)
        self.assertEqual(core.fetch_exit_ip(base, "direct"), "127.0.0.1")

    def test_zero_home_paths_in_provenance_meta_and_summary(self):
        from shadebench.provenance import binary_provenance, strip_local_paths
        from shadebench.report import generate_report
        from shadebench.suites.providers import run_providers

        # Built at run time: the hygiene gate rejects literal home paths in the source tree.
        home = "/" + "home/"
        for raw, want in [
            ("/" + "Users/al/bin/tor", "tor"), ("/" + "root/x/y.log", "y.log"),
            ("file://" + home + "al/f.txt", "f.txt"), ("/mnt" + home + "al/f.txt", "f.txt"),
            ("--bin=" + home + "al/shadenet", "--bin=shadenet"), ("config:" + home + "al/c.toml", "config:c.toml"),
            (home + "al", "~"), (home + "al/", "~"),
            ("https://a.example/x," + home + "al/b", "https://a.example/x,b"),
            ("/usr/bin/curl", "/usr/bin/curl"),
        ]:
            self.assertEqual(strip_local_paths(raw), want, raw)

        with tempfile.TemporaryDirectory() as td:
            fake_bin = pathlib.Path(td) / "shadenet"
            fake_bin.write_text("#!/bin/sh\nexit 0\n")
            fake_bin.chmod(0o755)
            prov = binary_provenance(str(fake_bin))
            self.assertEqual(set(prov), {"name", "sha256"})
            self.assertEqual(prov["name"], "shadenet")
            self.assertIsNotNone(prov["sha256"])

            # strip_local_paths reduces home paths but preserves URL paths
            cleaned = strip_local_paths({
                "local": home + "alice/.local/bin/shadenet",
                "url": "https://sink.example" + home + "bytes/10000",
                "nested": ["err at " + home + "alice/work/file.py"],
            })
            self.assertEqual(cleaned["local"], "shadenet")
            self.assertEqual(cleaned["url"], "https://sink.example" + home + "bytes/10000")
            self.assertEqual(cleaned["nested"], ["err at file.py"])

            # RunWriter meta.json and summary.json contain zero home paths
            run_dir = pathlib.Path(td) / "run_clean"
            w = core.RunWriter(run_dir)
            w.write_meta({
                "suite": "dataplane",
                "arms": ["direct"],
                "shadenet_bin": home + "alice/.cargo/bin/shadenet",
                "note": "loaded " + home + "alice/config.json",
            })
            w.write_event({
                "block": 1, "arm": "direct", "workload": "fresh_10k", "scored": True,
                "repeat": 1, "call_index": 0, "outcome": "OK",
                "curl": {"total_s": 0.1, "ttfb_s": 0.05, "http_code": 200, "num_connects": 1},
                "error": "",
            })
            w.close()
            meta_txt = (run_dir / "meta.json").read_text(encoding="utf-8")
            self.assertNotIn(home, meta_txt)
            meta_doc = json.loads(meta_txt)
            self.assertEqual(meta_doc["shadenet_bin"], "shadenet")
            self.assertEqual(meta_doc["binaries"]["curl"]["name"], "curl")
            generate_report(run_dir, write_files=True, print_terminal=False)
            self.assertNotIn(home, (run_dir / "summary.json").read_text(encoding="utf-8"))

            # Providers meta.json stores basename only for from_pane and zero home paths
            pane_path = pathlib.Path(td) / "pane.json"
            pane_path.write_text(json.dumps({"generated_at": "2026-12-29T00:00:00Z", "providers": [], "nodes": []}))
            prov_run = pathlib.Path(td) / "run_prov"
            run_providers(run_dir=prov_run, from_pane=pane_path, anonymize=True, ephemeral_labels=True, quiet=True)
            prov_meta = json.loads((prov_run / "meta.json").read_text(encoding="utf-8"))
            self.assertEqual(prov_meta["from_pane"], "pane.json")
            self.assertNotIn(home, (prov_run / "meta.json").read_text(encoding="utf-8"))
            generate_report(prov_run, write_files=True, print_terminal=False)
            self.assertNotIn(home, (prov_run / "summary.json").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
