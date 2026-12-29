"""Neutral single-region byte/sink server for shadebench.

Endpoints:
  GET  /healthz     -> 200 JSON {"ok": true, "service": "shadebench-sink", server metadata}
  GET  /ip          -> 200 JSON {"ip": "<caller ip>", "ip_source": ..., server metadata}
  GET  /bytes/<n>   -> 200 deterministic bytes (0..64 MiB) with X-Shadebench-SHA256
  POST /sink        -> drains the body, returns 200 {"ok": true, "bytes_received": n}

Contract:
  * An upload is acknowledged only after its complete, correctly framed body was
    read. bytes_received counts body bytes, excluding chunked framing.
  * Every non-200 response has "ok": false and closes the connection.
  * TLS handshakes run in the per-connection worker, never in the accept loop.
  * Connections beyond SinkLimits.max_connections are closed at once, not queued,
    so overload shows up as a client error instead of as hidden latency.
  * Default timeouts are at least as long as the stock suite's client timeouts
    (45 s connect, 120 s transfer), so the sink does not end a slow attempt first.

Server metadata (server_id, server_address) is self-reported. server_address is the
local end of the accepted socket, which is a private address behind NAT or a proxy.

Environment (for deployments started through the CLI):
  SHADEBENCH_SINK_ID          stable server_id; default is random per process
  SHADEBENCH_TRUSTED_PROXIES  comma-separated IPs/CIDRs whose X-Forwarded-For is
                              believed when trust_proxy is on; default is loopback

Zero external dependencies; HTTP/1.1 keep-alive with TCP_NODELAY so sequential
measurements are never distorted by Nagle's 40 ms delay.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import secrets
import socket
import socketserver
import ssl
import threading
import time
from dataclasses import dataclass
from email.utils import formatdate
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit

MAX_BYTES = 64 * 1024 * 1024  # 64 MiB safety cap
CHUNK_SIZE = 65536
DEFAULT_TRUSTED_PROXIES = ("127.0.0.0/8", "::1/128")

_TOKEN = re.compile(rb"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
_REQUEST_LINE = re.compile(rb"([A-Z]{1,16}) ([\x21-\x7e]+) HTTP/1\.([01])")
_CHUNK_LINE = re.compile(rb"([0-9A-Fa-f]{1,16})[ \t]*(?:;[\t\x20-\x7e]*)?")
_DECIMAL = re.compile(r"[0-9]{1,19}")
_BYTES_PATH = re.compile(r"/bytes/([0-9]{1,19})/?")
_CONTROL = re.compile(rb"[\x00-\x08\x0a-\x1f\x7f]")
_SERVER_ID = re.compile(r"[A-Za-z0-9._-]{1,64}")


@dataclass(frozen=True)
class SinkLimits:
    """Resource bounds. All times are seconds."""

    max_connections: int = 256  # one worker thread each
    listen_backlog: int = 128
    handshake_timeout: float = 45.0  # whole TLS handshake
    header_timeout: float = 30.0  # whole request head, from its first byte
    keepalive_timeout: float = 60.0  # wait for the next request to start
    stall_timeout: float = 120.0  # no progress within a body or response
    transfer_timeout: float = 300.0  # whole upload body, or whole response
    linger_timeout: float = 1.0  # discard input after a rejection
    max_requests: int = 1000  # per connection
    max_line_bytes: int = 8192
    max_head_bytes: int = 32768
    max_header_count: int = 100
    max_chunks: int = 65536
    max_chunk_line_bytes: int = 1024

    def __post_init__(self) -> None:
        for name, value in vars(self).items():
            if not value > 0:
                raise ValueError(f"{name} must be positive")


# ---------------------------------------------------------------------------
# Deterministic payload
# ---------------------------------------------------------------------------

def _make_pattern_block(size: int = CHUNK_SIZE) -> bytes:
    """Deterministic pseudo-random incompressible 64 KiB block."""
    out = bytearray()
    counter = 0
    while len(out) < size:
        out.extend(hashlib.sha256(f"shadebench-sink-{counter}".encode()).digest())
        counter += 1
    return bytes(out[:size])


_PATTERN = _make_pattern_block(CHUNK_SIZE)
_prefix_lock = threading.Lock()
_prefix_states: List = []  # _prefix_states[k] has hashed k whole pattern blocks


def _prepare_digests() -> None:
    """Hash whole-block prefixes once, so no request pays for hashing 64 MiB."""
    with _prefix_lock:
        if _prefix_states:
            return
        state = hashlib.sha256()
        states = [state.copy()]
        for _ in range(MAX_BYTES // CHUNK_SIZE):
            state.update(_PATTERN)
            states.append(state.copy())
        _prefix_states.extend(states)


def expected_sha256(n: int) -> str:
    """SHA-256 hex digest of the exact body that GET /bytes/<n> must return."""
    if not 0 <= n <= MAX_BYTES:
        raise ValueError(f"byte count must be 0..{MAX_BYTES}")
    _prepare_digests()
    state = _prefix_states[n // CHUNK_SIZE].copy()
    state.update(_PATTERN[: n % CHUNK_SIZE])
    return state.hexdigest()


def verify_download(n: int, chunks: Iterable[bytes]) -> bool:
    """True only if chunks concatenate to exactly the GET /bytes/<n> body.

    The expected digest is computed locally, not taken from the server's header.
    """
    want = expected_sha256(n)
    state = hashlib.sha256()
    total = 0
    for chunk in chunks:
        total += len(chunk)
        if total > n:
            return False
        state.update(chunk)
    return total == n and state.hexdigest() == want


# ---------------------------------------------------------------------------
# Connection I/O with absolute deadlines
# ---------------------------------------------------------------------------

class _Reject(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


class _Truncated(_Reject):
    def __init__(self) -> None:
        super().__init__(400, "incomplete request")


class _Stream:
    """Buffered reads and writes that a slow-drip peer cannot extend forever."""

    def __init__(self, sock: socket.socket, stall_timeout: float):
        self.sock = sock
        self.stall_timeout = stall_timeout
        self.buf = bytearray()
        self._scratch = bytearray(CHUNK_SIZE)

    def _arm(self, deadline: float) -> None:
        left = deadline - time.monotonic()
        if left <= 0:
            raise socket.timeout("deadline exceeded")
        self.sock.settimeout(min(left, self.stall_timeout))

    def fill(self, deadline: float) -> bool:
        """Buffer some input. False on EOF."""
        self._arm(deadline)
        data = self.sock.recv(CHUNK_SIZE)
        self.buf += data
        return bool(data)

    def read_line(self, limit: int, deadline: float, too_long: int = 400) -> bytes:
        """Read one CRLF-terminated line, returned without its CRLF."""
        start = 0
        while True:
            end = self.buf.find(b"\n", start)
            if end >= limit or (end < 0 and len(self.buf) >= limit):
                raise _Reject(too_long, "line too long")
            if end >= 0:
                break
            start = len(self.buf)
            if not self.fill(deadline):
                raise _Truncated()
        line = bytes(self.buf[: end + 1])
        del self.buf[: end + 1]
        if not line.endswith(b"\r\n"):
            raise _Reject(400, "line must end with CRLF")
        return line[:-2]

    def discard_exact(self, count: int, deadline: float) -> None:
        """Consume exactly count bytes, or raise. Never reads past them."""
        take = min(count, len(self.buf))
        del self.buf[:take]
        count -= take
        view = memoryview(self._scratch)
        while count:
            self._arm(deadline)
            got = self.sock.recv_into(view[: min(count, CHUNK_SIZE)])
            if not got:
                raise _Truncated()
            count -= got

    def read_crlf(self, deadline: float) -> None:
        while len(self.buf) < 2:
            if not self.fill(deadline):
                raise _Truncated()
        if self.buf[:2] != b"\r\n":
            raise _Reject(400, "chunk data must end with CRLF")
        del self.buf[:2]

    def write(self, data: bytes, deadline: float) -> None:
        view = memoryview(data)
        while view:
            self._arm(deadline)
            view = view[self.sock.send(view) :]


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------

class _Request:
    def __init__(self, method: str, target: str, minor: int, headers: Dict[str, List[str]]):
        self.method = method
        self.minor = minor
        self.headers = headers
        try:
            self.path = urlsplit(target).path
        except ValueError:
            raise _Reject(400, "invalid request target") from None

    def tokens(self, name: str) -> List[str]:
        joined = ",".join(self.headers.get(name, []))
        return [t.strip().lower() for t in joined.split(",") if t.strip()]

    def content_length(self) -> Optional[int]:
        values = self.headers.get("content-length")
        if values is None:
            return None
        if len(values) != 1 or not _DECIMAL.fullmatch(values[0]):
            raise _Reject(400, "invalid Content-Length")
        return int(values[0])


class SinkHandler(BaseHTTPRequestHandler):
    """One connection. Overrides handle(); the stdlib's lenient parser is not used."""

    rejected = False

    def setup(self) -> None:
        self.limits = self.server.limits
        self.stream = _Stream(self.request, self.limits.stall_timeout)

    def finish(self) -> None:
        pass

    def handle(self) -> None:
        for served in range(1, self.limits.max_requests + 1):
            if not self.stream.buf:
                try:
                    if not self.stream.fill(time.monotonic() + self.limits.keepalive_timeout):
                        return
                except socket.timeout:
                    return
            self.keep_alive = False
            self.request_method = ""
            self.responding = False
            try:
                req = self._read_head()
                self.request_method = req.method
                self.keep_alive = (
                    req.minor == 1
                    and "close" not in req.tokens("connection")
                    and served < self.limits.max_requests
                )
                self._dispatch(req)
            except _Reject as exc:
                self._send_error(exc.status, exc.message)
            except socket.timeout:
                if self.responding:
                    return  # response already started; only closing is truthful
                self._send_error(408, "request timed out")
            if not self.keep_alive:
                return

    def _read_head(self) -> _Request:
        lim = self.limits
        deadline = time.monotonic() + lim.header_timeout
        line = self.stream.read_line(lim.max_line_bytes, deadline, too_long=414)
        match = _REQUEST_LINE.fullmatch(line)
        if not match:
            raise _Reject(400, "invalid request line")
        headers = self._read_fields(lim.max_head_bytes - len(line), deadline)
        minor = int(match.group(3))
        if minor == 1 and len(headers.get("host", [])) != 1:
            raise _Reject(400, "exactly one Host header required")
        return _Request(match.group(1).decode(), match.group(2).decode(), minor, headers)

    def _read_fields(self, budget: int, deadline: float) -> Dict[str, List[str]]:
        """Read header or trailer fields up to and including the blank line."""
        lim = self.limits
        fields: Dict[str, List[str]] = {}
        count = 0
        while True:
            line = self.stream.read_line(lim.max_line_bytes, deadline, too_long=431)
            if not line:
                return fields
            count += 1
            budget -= len(line) + 2
            if count > lim.max_header_count or budget < 0:
                raise _Reject(431, "header section too large")
            name, colon, value = line.partition(b":")
            if not colon or not _TOKEN.fullmatch(name) or _CONTROL.search(value):
                raise _Reject(400, "invalid header field")
            fields.setdefault(name.decode().lower(), []).append(
                value.strip(b" \t").decode("latin-1")
            )

    def _dispatch(self, req: _Request) -> None:
        if req.method == "GET":
            if "transfer-encoding" in req.headers or req.content_length():
                raise _Reject(400, "GET must not carry a body")
            self._get(req)
        elif req.method == "POST":
            if req.path != "/sink":
                raise _Reject(404, "not found")
            total = self._drain_upload(req)
            self._send_json(200, {"ok": True, "bytes_received": total})
        else:
            raise _Reject(405, "method not allowed")

    def _get(self, req: _Request) -> None:
        if req.path in ("/", "/healthz"):
            self._send_json(
                200, {"ok": True, "service": "shadebench-sink", **self._server_metadata()}
            )
        elif req.path == "/ip":
            ip, source = self._caller_ip(req)
            self._send_json(200, {"ip": ip, "ip_source": source, **self._server_metadata()})
        elif req.path.startswith("/bytes/"):
            match = _BYTES_PATH.fullmatch(req.path)
            if not match:
                raise _Reject(400, "invalid byte count")
            n = int(match.group(1))
            if n > MAX_BYTES:
                raise _Reject(400, f"byte count must be 0..{MAX_BYTES}")
            self._send_bytes(n)
        else:
            raise _Reject(404, "not found")

    # -- uploads ------------------------------------------------------------

    def _drain_upload(self, req: _Request) -> int:
        """Consume the whole body and return its exact size, or raise."""
        length = req.content_length()
        chunked = "transfer-encoding" in req.headers
        if chunked:
            if length is not None:
                raise _Reject(400, "Content-Length with Transfer-Encoding")
            if req.minor == 0:
                raise _Reject(400, "Transfer-Encoding requires HTTP/1.1")
            if [v.lower() for v in req.headers["transfer-encoding"]] != ["chunked"]:
                raise _Reject(501, "only chunked Transfer-Encoding is supported")
        elif length is None:
            raise _Reject(411, "Content-Length required")
        elif length > MAX_BYTES:
            raise _Reject(413, "payload too large")

        expect = req.tokens("expect")
        if expect and expect != ["100-continue"]:
            raise _Reject(417, "unsupported Expect")
        deadline = time.monotonic() + self.limits.transfer_timeout
        if expect and req.minor == 1 and not self.stream.buf:
            self.stream.write(b"HTTP/1.1 100 Continue\r\n\r\n", deadline)

        if chunked:
            return self._drain_chunked(deadline)
        self.stream.discard_exact(length, deadline)
        return length

    def _drain_chunked(self, deadline: float) -> int:
        lim = self.limits
        total = 0
        for _ in range(lim.max_chunks + 1):  # +1 for the terminating zero chunk
            line = self.stream.read_line(lim.max_chunk_line_bytes, deadline)
            match = _CHUNK_LINE.fullmatch(line)
            if not match:
                raise _Reject(400, "invalid chunk size")
            size = int(match.group(1), 16)
            if size == 0:
                self._read_fields(lim.max_head_bytes, deadline)
                return total
            if size > MAX_BYTES - total:
                raise _Reject(413, "payload too large")
            self.stream.discard_exact(size, deadline)
            self.stream.read_crlf(deadline)
            total += size
        raise _Reject(413, "too many chunks")

    # -- metadata -----------------------------------------------------------

    def _server_metadata(self) -> dict:
        host, port = self.request.getsockname()[:2]
        return {"server_id": self.server.server_id, "server_address": f"{host}:{port}"}

    def _caller_ip(self, req: _Request) -> Tuple[str, str]:
        """Socket peer, unless that peer is a proxy the operator chose to trust.

        X-Forwarded-For is walked from the right, because entries to the left of
        the first untrusted hop are whatever the client wrote.
        """
        peer = self.client_address[0]
        forwarded = req.headers.get("x-forwarded-for")
        if not forwarded or not self.server.is_trusted_proxy(peer):
            return peer, "socket"
        candidate = peer
        for raw in reversed(",".join(forwarded).split(",")):
            try:
                candidate = str(ipaddress.ip_address(raw.strip()))
            except ValueError:
                return peer, "socket"
            if not self.server.is_trusted_proxy(candidate):
                break
        return candidate, "x-forwarded-for"

    # -- responses ----------------------------------------------------------

    def _head(self, status: int, content_type: str, length: int, extra: Sequence[str] = ()) -> bytes:
        lines = [
            f"HTTP/1.1 {status} {HTTPStatus(status).phrase}",
            "Server: shadebench-sink",
            f"Date: {formatdate(usegmt=True)}",
            f"Content-Type: {content_type}",
            f"Content-Length: {length}",
            "Cache-Control: no-store, no-transform",
            f"X-Shadebench-Server-Id: {self.server.server_id}",
            *extra,
        ]
        if not self.keep_alive:
            lines.append("Connection: close")
        return ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")

    def _send_json(self, status: int, payload: dict, extra: Sequence[str] = ()) -> None:
        raw = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
        head = self._head(status, "application/json", len(raw), extra)
        self.responding = True
        self.stream.write(
            head if self.request_method == "HEAD" else head + raw,
            time.monotonic() + self.limits.transfer_timeout,
        )

    def _send_error(self, status: int, message: str) -> None:
        self.keep_alive = False
        self.rejected = True
        extra = ("Allow: GET, POST",) if status == 405 else ()
        self._send_json(status, {"ok": False, "error": message}, extra)

    def _send_bytes(self, n: int) -> None:
        head = self._head(
            200, "application/octet-stream", n, (f"X-Shadebench-SHA256: {expected_sha256(n)}",)
        )
        deadline = time.monotonic() + self.limits.transfer_timeout
        self.responding = True
        first = min(n, CHUNK_SIZE)
        self.stream.write(head + _PATTERN[:first], deadline)
        remaining = n - first
        while remaining:
            step = min(remaining, CHUNK_SIZE)
            self.stream.write(_PATTERN if step == CHUNK_SIZE else _PATTERN[:step], deadline)
            remaining -= step


# ---------------------------------------------------------------------------
# Server
# ---------------------------------------------------------------------------

class SinkServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        address: Tuple[str, int],
        *,
        ssl_context: Optional[ssl.SSLContext] = None,
        trust_proxy: bool = False,
        trusted_proxies: Optional[Sequence[str]] = None,
        server_id: Optional[str] = None,
        limits: Optional[SinkLimits] = None,
    ):
        self.limits = limits or SinkLimits()
        self.ssl_context = ssl_context
        self.server_id = server_id or os.environ.get("SHADEBENCH_SINK_ID") or secrets.token_hex(8)
        if not _SERVER_ID.fullmatch(self.server_id):
            raise ValueError("server_id must be 1-64 characters of [A-Za-z0-9._-]")
        if trusted_proxies is None:
            env = os.environ.get("SHADEBENCH_TRUSTED_PROXIES", "")
            trusted_proxies = [p.strip() for p in env.split(",") if p.strip()]
            trusted_proxies = trusted_proxies or DEFAULT_TRUSTED_PROXIES
        self._trusted = (
            [ipaddress.ip_network(p, strict=False) for p in trusted_proxies] if trust_proxy else []
        )
        self.rejected_connections = 0  # closed because every slot was in use
        self._slots = threading.BoundedSemaphore(self.limits.max_connections)
        self._lock = threading.Lock()
        self._active: Dict[threading.Thread, socket.socket] = {}
        self._closing = False
        self.request_queue_size = self.limits.listen_backlog
        _prepare_digests()
        super().__init__(address, SinkHandler)

    def server_bind(self) -> None:
        # Skip HTTPServer.server_bind: its getfqdn() can block on a DNS lookup.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]

    def is_trusted_proxy(self, ip: str) -> bool:
        address = ipaddress.ip_address(ip)
        return any(address in net for net in self._trusted)

    def process_request(self, request, client_address) -> None:
        """Runs in the accept loop, so it must never wait on a peer."""
        if not self._slots.acquire(blocking=False):
            self.rejected_connections += 1
            request.close()
            return
        worker = threading.Thread(
            target=self._work, args=(request, client_address), daemon=self.daemon_threads
        )
        with self._lock:
            self._active[worker] = request
        try:
            worker.start()
        except BaseException:
            self._release(worker)
            raise

    def _release(self, worker: threading.Thread) -> None:
        with self._lock:
            self._active.pop(worker, None)
        self._slots.release()

    def _work(self, sock: socket.socket, client_address) -> None:
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            if self.ssl_context is not None:
                sock.settimeout(self.limits.handshake_timeout)
                sock = self.ssl_context.wrap_socket(
                    sock, server_side=True, do_handshake_on_connect=False
                )
                with self._lock:
                    if self._closing:
                        return
                    self._active[threading.current_thread()] = sock
                sock.do_handshake()  # the timeout covers the whole handshake
            # Construct in two steps: __init__ serves the whole connection, and
            # the handler's state is still needed if it raises.
            handler = SinkHandler.__new__(SinkHandler)
            try:
                handler.__init__(sock, client_address, self)
            finally:
                self._end_stream(sock, linger=handler.rejected)
        except OSError:
            pass  # peer vanished, timed out, or failed TLS
        except Exception:
            self.handle_error(sock, client_address)
        finally:
            sock.close()
            self._release(threading.current_thread())

    def _end_stream(self, sock: socket.socket, linger: bool) -> None:
        """Send close_notify and FIN; after a rejection, briefly discard input.

        Closing with unread input makes the kernel send RST, which can destroy the
        error response before the client reads it.
        """
        try:
            if isinstance(sock, ssl.SSLSocket):
                sock.settimeout(0)
                try:
                    sock.unwrap()
                except (OSError, ValueError):
                    pass  # close_notify is out; we do not wait for the peer's
            # Raw socket calls: SSLSocket methods would interpret the bytes as TLS.
            socket.socket.shutdown(sock, socket.SHUT_WR)
            deadline = time.monotonic() + self.limits.linger_timeout
            while linger:
                left = deadline - time.monotonic()
                if left <= 0:
                    return
                sock.settimeout(left)
                if not socket.socket.recv(sock, CHUNK_SIZE):
                    return
        except OSError:
            pass  # already disconnected, or the linger period ran out

    def server_close(self) -> None:
        """Close the listener, then cut live connections and reap their workers."""
        super().server_close()
        with self._lock:
            self._closing = True
            active = dict(self._active)
        for sock in active.values():
            try:
                socket.socket.shutdown(sock, socket.SHUT_RDWR)
            except OSError:
                pass
        deadline = time.monotonic() + 2.0
        for worker in active:
            if worker is not threading.current_thread() and worker.is_alive():
                worker.join(max(0.0, deadline - time.monotonic()))


def create_sink_server(
    host: str = "127.0.0.1",
    port: int = 8787,
    certfile: Optional[str] = None,
    keyfile: Optional[str] = None,
    trust_proxy: bool = False,
    trusted_proxies: Optional[Sequence[str]] = None,
    server_id: Optional[str] = None,
    limits: Optional[SinkLimits] = None,
) -> SinkServer:
    ctx = None
    if certfile:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_alpn_protocols(["http/1.1"])
        ctx.load_cert_chain(certfile=certfile, keyfile=keyfile)
    elif keyfile:
        raise ValueError("keyfile given without certfile; refusing to serve plaintext")
    return SinkServer(
        (host, port),
        ssl_context=ctx,
        trust_proxy=trust_proxy,
        trusted_proxies=trusted_proxies,
        server_id=server_id,
        limits=limits,
    )


def start_sink_background(
    host: str = "127.0.0.1",
    port: int = 0,
    trust_proxy: bool = False,
    **kwargs,
) -> Tuple[SinkServer, str]:
    srv = create_sink_server(host=host, port=port, trust_proxy=trust_proxy, **kwargs)
    actual_port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    scheme = "https" if srv.ssl_context else "http"
    return srv, f"{scheme}://{host}:{actual_port}"


def serve_forever(
    host: str = "0.0.0.0",
    port: int = 8787,
    certfile: Optional[str] = None,
    keyfile: Optional[str] = None,
    trust_proxy: bool = False,
) -> None:
    srv = create_sink_server(
        host=host,
        port=port,
        certfile=certfile,
        keyfile=keyfile,
        trust_proxy=trust_proxy,
    )
    scheme = "https" if certfile else "http"
    print(f"shadebench sink listening on {scheme}://{host}:{srv.server_address[1]}", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.shutdown()
        srv.server_close()
