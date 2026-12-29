"""Core infrastructure for shadebench: curl runner, outcome taxonomy, Tor & ShadeNet
process management, PR #532 / 0.7.5 log parsing, and immutable run writers.
"""

from __future__ import annotations

import ctypes
import hashlib
import http.client
import ipaddress
import json
import os
import pathlib
import platform
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlsplit, urlunsplit

from . import SCHEMA_VERSION, STANDARD_CAVEATS, __version__
from .curlrun import (  # noqa: F401  (re-exported for existing callers)
    PROXY_ERROR_CODES,
    VALIDATION_EXIT,
    CurlError,
    parse_proxy_cfg,
    quote,
    run_curl_keepalive_series,
    run_curl_single,
)
from .provenance import binary_provenance, sha256_file, source_provenance, strip_local_paths
from .slot_state import (
    SlotLease,
    SlotStateError,
    check_client_config,
    check_client_version,
    check_extra_args,
    read_cursors,
)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def utc_run_stamp() -> str:
    """Sortable and unique, so two runs started in the same second get different directories."""
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H%M%SZ")
    return f"{stamp}-{uuid.uuid4().hex[:8]}"


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def redact_url(url: Optional[str]) -> Optional[str]:
    """Strip credentials, query tokens, and long path keys from RPC or proxy URLs."""
    if not url:
        return url
    try:
        parts = urlsplit(url)
    except ValueError:
        return "<redacted>"
    netloc = parts.netloc
    if "@" in netloc:
        netloc = "<redacted>@" + netloc.rsplit("@", 1)[1]
    path = parts.path
    # Redact common RPC key path segments (Alchemy/Infura/QuickNode hex/base64 keys >= 20 chars)
    segs = []
    for seg in path.split("/"):
        if len(seg) >= 20 and re.fullmatch(r"[A-Za-z0-9_\-]+", seg):
            segs.append("<redacted>")
        else:
            segs.append(seg)
    clean_path = "/".join(segs)
    query = "<redacted>" if parts.query else ""
    return urlunsplit((parts.scheme, netloc, clean_path, query, ""))


_URL_SCHEME = r"[A-Za-z][A-Za-z0-9+.\-]*://"
_LOG_URL_RE = re.compile(_URL_SCHEME + r"[^\s\"'<>\\]+")
_PLAIN_SEGMENT_RE = re.compile(r"[A-Za-z0-9._\-]{0,19}")


def _redact_log_url(url: str) -> str:
    bare = url.rstrip(".,;:!?)]}")
    try:
        parts = urlsplit(bare)
    except ValueError:
        return "<redacted>"
    netloc = parts.netloc
    if "@" in netloc:
        netloc = "<redacted>@" + netloc.rsplit("@", 1)[1]
    elif "@" in bare:  # a password with a slash in it splits in the wrong place
        return "<redacted>"
    path = "/".join(
        seg if _PLAIN_SEGMENT_RE.fullmatch(seg) else "<redacted>" for seg in parts.path.split("/")
    )
    tail = "?<redacted>" if parts.query or parts.fragment else ""
    return f"{parts.scheme}://{netloc}{path}{tail}{url[len(bare):]}"


def redact_log_text(text: str) -> str:
    """Remove credentials, queries and key-like path segments from every URL in log text.

    Apply this to anything copied out of `client.log` for publication. It only rewrites URLs:
    destinations, onions and timestamps stay, so review what remains before publishing.
    """
    def fix(m: Any) -> str:
        # RPC fallback lists are comma-separated URLs.
        return ",".join(_redact_log_url(u) for u in re.split(",(?=" + _URL_SCHEME + ")", m.group(0)))

    return _LOG_URL_RE.sub(fix, text)


def git_commit_short(repo_dir: pathlib.Path) -> Optional[str]:
    try:
        p = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "--short", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if p.returncode == 0:
            return p.stdout.strip()
    except OSError:
        pass
    return None


def binary_version(cmd: Sequence[str]) -> Optional[str]:
    try:
        p = subprocess.run(list(cmd), capture_output=True, text=True, timeout=5)
        out = (p.stdout or p.stderr or "").strip()
        return out.splitlines()[0] if out else None
    except (OSError, subprocess.SubprocessError):
        return None


def stop_proc(proc: Optional[subprocess.Popen], timeout: float = 10.0) -> None:
    if not proc or proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=timeout)
    except BaseException:  # interrupted: do not leave the child running
        proc.kill()
        proc.wait(timeout=timeout)
        raise


def parent_death_preexec() -> Optional[Callable[[], None]]:
    """A `preexec_fn` that has the kernel send SIGTERM to the child when its parent dies.

    Linux only; None elsewhere. The kernel tracks the thread that spawned the child, so spawn
    from a thread that outlives it (the main thread).
    """
    if not sys.platform.startswith("linux"):
        return None
    prctl = ctypes.CDLL("libc.so.6", use_errno=True).prctl  # loaded before the fork
    parent = os.getpid()

    def preexec() -> None:
        if prctl(1, signal.SIGTERM) != 0:  # PR_SET_PDEATHSIG
            raise OSError(ctypes.get_errno(), "prctl(PR_SET_PDEATHSIG) failed")
        if os.getppid() != parent:  # it died before the call took effect
            os._exit(1)

    return preexec


def install_termination_handlers() -> Dict[int, Any]:
    """Turn SIGTERM and SIGHUP into SystemExit(128 + signal) so cleanup and slot checks run.

    Call once from the main thread before starting any client. Later signals are ignored, since
    they would interrupt the cleanup. An ignored SIGHUP (nohup) stays ignored. Returns the
    previous handlers.
    """
    exiting = False

    def handler(signum: int, frame: Any) -> None:
        nonlocal exiting
        if not exiting:
            exiting = True
            raise SystemExit(128 + signum)

    previous: Dict[int, Any] = {}
    for name in ("SIGTERM", "SIGHUP"):
        signum = getattr(signal, name, None)  # no SIGHUP on Windows
        if signum is None or (name == "SIGHUP" and signal.getsignal(signum) == signal.SIG_IGN):
            continue
        previous[signum] = signal.signal(signum, handler)
    return previous


def make_deterministic_payload(path: pathlib.Path, size_bytes: int) -> pathlib.Path:
    """Write a deterministic incompressible payload file of exact size."""
    block = bytearray()
    c = 0
    while len(block) < 65536:
        block.extend(hashlib.sha256(f"shadebench-up-{c}".encode()).digest())
        c += 1
    chunk = bytes(block[:65536])
    with open(path, "wb") as f:
        rem = size_bytes
        while rem > 0:
            step = min(rem, len(chunk))
            f.write(chunk[:step])
            rem -= step
    return path


# ---------------------------------------------------------------------------
# Outcome classification
# ---------------------------------------------------------------------------

_CAPTCHA_MARKERS = (
    "captcha",
    "hcaptcha",
    "recaptcha",
    "g-recaptcha",
    "cf-turnstile",
    "arkose",
    "verify you are human",
)
_CHALLENGE_MARKERS = (
    "just a moment",
    "cf-browser-verification",
    "challenge-platform",
    "checking your browser",
    "ddos-guard",
    "datadome",
)


def classify_http_block(http_code: int, body_snippet: str = "") -> Optional[str]:
    """Return block_kind if an HTTP response represents an anti-bot or rate block."""
    low = (body_snippet or "").lower()
    if http_code == 429:
        return "rate_limited"
    if any(m in low for m in _CAPTCHA_MARKERS):
        return "captcha"
    if any(m in low for m in _CHALLENGE_MARKERS):
        return "challenge"
    if http_code == 403:
        return "access_denied"
    return None


def classify_attempt(
    curl_exit: int,
    http_code: Optional[int],
    curl_err: str,
    expected_bytes: Optional[int] = None,
    actual_bytes: Optional[int] = None,
    body_snippet: str = "",
    log_slice: Optional[Dict[str, Any]] = None,
    timed_out: bool = False,
    proxy_error_code: Optional[str] = None,
) -> Tuple[str, Optional[str], Optional[str], str]:
    """Classify a single request into the exact shadebench outcome taxonomy.

    Refusals come from structured codes only: the proxy's X-ShadeNet-Error (passed explicitly or
    carried by the runner's `CurlError`), then coded entries in `log_slice`. Error text is
    reported but never interpreted.

    Returns: (outcome, refusal_reason, block_kind, error_detail)
    """
    log_slice = log_slice or {}
    refusals = log_slice.get("node_refused") or []
    rpc_errs = log_slice.get("rpc_errors") or []
    detail = str(curl_err or "")[:200]

    if timed_out or curl_exit == 28:
        return ("TIMEOUT", None, None, detail or "curl timeout")

    if curl_exit != 0 or not http_code:
        code = proxy_error_code or getattr(curl_err, "code", None)
        reason = str(refusals[-1].get("reason") or "unknown") if refusals else None
        if code == "node_refused" or (code is None and refusals):
            reason = reason or "node_refused"
            return ("NODE_REFUSED", reason, None, f"node refused: {reason}")
        if code == "rpc" or (code is None and rpc_errs):
            return ("RPC_ERR", None, None, str(rpc_errs[-1])[:200] if rpc_errs else "proxy error: rpc")
        if code:
            # The local client declined or failed; no node refused anything.
            return ("TRANSPORT_ERR", code, None, f"proxy error: {code}")
        return ("TRANSPORT_ERR", None, None, detail or f"curl exit {curl_exit}")

    block_kind = classify_http_block(http_code, body_snippet)
    if block_kind:
        return ("HTTP_BLOCK", None, block_kind, f"http {http_code} ({block_kind})")

    if http_code < 200 or http_code >= 300:
        return ("TRANSPORT_ERR", None, None, f"http {http_code}")

    if expected_bytes is not None and actual_bytes is not None and actual_bytes != expected_bytes:
        return (
            "TRANSPORT_ERR",
            None,
            None,
            f"wrong body size: expected {expected_bytes}B, got {actual_bytes}B",
        )

    return ("OK", None, None, "")


# ---------------------------------------------------------------------------
# ShadeNet client log parser (0.7.5 + PR #532 c02e381 JSON & text formats)
# ---------------------------------------------------------------------------

# Display form of Error::NodeRefused. Used only for the detail of an event already coded
# node_refused, never to decide that something was a refusal.
_NODE_REFUSED_DETAIL_RE = re.compile(r"node (\S+) refused: ([A-Za-z0-9_:\-]+)")
_TEXT_REFUSED_RE = re.compile(r'\bCONNECT refused\b.*?\bcode="?([a-z_]+)"?(?:\s+error=(.*))?')
_KV_FLOAT_RE = re.compile(r"\b(slot_ms|prove_ms|dial_ms|ack_ms|waited_ms|eta_secs)=([0-9]+(?:\.[0-9]+)?)")
_KV_STR_RE = re.compile(r'\b(kind|gateway|reason|target)=("[^"]*"|\S+)')


# The budget queue. A held request logs a wait, then `queued tunnel opened` if it waited 1 s or
# more. They go to separate lists so that one tunnel is not counted twice.
_QUEUE_EVENTS = {
    "queued tunnel opened": "queued_tunnels",
    "budget spent; queued for the next epoch": "queue_waits",
    "no slot or ticket left for this request; back in the queue": "queue_waits",
}


def _add_queue_event(result: Dict[str, Any], ts: Any, message: str, fields: Dict[str, Any]) -> None:
    kind = _QUEUE_EVENTS[message]
    entry = {"timestamp": ts, "target": fields.get("target")}
    if kind == "queued_tunnels":
        waited = _safe_float(fields.get("waited_ms"))
        entry.update(waited_ms=waited, queued_s=None if waited is None else waited / 1000.0)
    else:
        entry["eta_s"] = _safe_float(fields.get("eta_secs"))
    result[kind].append(entry)


def _safe_float(v: Any) -> Optional[float]:
    if v is None:
        return None
    try:
        return float(v)
    except (ValueError, TypeError):
        return None


def _parse_node_timing_field(raw: Any) -> Optional[Dict[str, Any]]:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        s = raw.strip()
        if s and s != "-" and s.startswith("{"):
            try:
                parsed = json.loads(s)
                if isinstance(parsed, dict):
                    return parsed
            except json.JSONDecodeError:
                return None
    return None


def _add_connect_refusal(result: Dict[str, Any], ts: Any, code: str, error: str) -> None:
    """Record a CONNECT the proxy answered with an error, by its stable code."""
    entry: Dict[str, Any] = {"timestamp": ts, "code": code}
    if code == "node_refused":
        m = _NODE_REFUSED_DETAIL_RE.match(error)
        entry.update(gateway=m.group(1) if m else None, reason=m.group(2) if m else code)
        result["node_refused"].append(entry)
    elif code == "rpc":
        result["rpc_errors"].append(error[:200] or "rpc")
    result["connect_refusals"].append(entry)


def parse_shadenet_log_lines(lines: Sequence[str]) -> Dict[str, Any]:
    """Parse structured JSON or text tracing lines from `shadenet proxy`."""
    result: Dict[str, Any] = {
        "member_set_fetches": [],
        "admission_timings": [],
        "session_books_opened": [],
        "tickets_accepted": [],
        "node_refused": [],
        "rpc_errors": [],
        "connect_refusals": [],
        "queued_tunnels": [],
        "queue_waits": [],
        "client_retries": 0,
        "arti_bootstrapped": False,
    }

    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue

        # Attempt structured JSON parsing first (`--log-format json`)
        obj = None
        if line.startswith("{"):
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                obj = None

        if isinstance(obj, dict):
            fields = obj.get("fields") if isinstance(obj.get("fields"), dict) else obj
            msg = str(fields.get("message") or obj.get("message") or "")
            ts = obj.get("timestamp")

            if msg == "member set fetched":
                result["member_set_fetches"].append(
                    {
                        "timestamp": ts,
                        "ms": _safe_float(fields.get("ms")),
                        "live": fields.get("live"),
                        "root": fields.get("root"),
                        "tag": fields.get("tag"),
                    }
                )
            elif msg == "admission timing":
                result["admission_timings"].append(
                    {
                        "timestamp": ts,
                        "kind": fields.get("kind"),
                        "gateway": fields.get("gateway"),
                        "slot_ms": _safe_float(fields.get("slot_ms")),
                        "prove_ms": _safe_float(fields.get("prove_ms")),
                        "dial_ms": _safe_float(fields.get("dial_ms")),
                        "ack_ms": _safe_float(fields.get("ack_ms")),
                        "node_timing": _parse_node_timing_field(fields.get("node")),
                    }
                )
            elif msg in ("session book opened", "session book pre-opened"):
                result["session_books_opened"].append(
                    {
                        "timestamp": ts,
                        "gateway": fields.get("gateway"),
                        "class": fields.get("class"),
                        "tickets": fields.get("tickets"),
                        "preopened": msg == "session book pre-opened",
                    }
                )
            elif msg == "ticket accepted":
                result["tickets_accepted"].append(
                    {
                        "timestamp": ts,
                        "gateway": fields.get("gateway"),
                        "target": fields.get("target"),
                        "ticket": fields.get("ticket"),
                    }
                )
            elif msg in _QUEUE_EVENTS:
                _add_queue_event(result, ts, msg, fields)
            elif "embedded Arti bootstrap complete" in msg:
                result["arti_bootstrapped"] = True

            if (
                "dial failed; one more try" in msg
                or "same envelope to the next candidate" in msg
            ):
                result["client_retries"] += 1

            if msg == "CONNECT refused" and fields.get("code"):
                _add_connect_refusal(
                    result, ts, str(fields["code"]), str(fields.get("error") or "")
                )
            continue

        # Fallback: plain text log format
        if "embedded Arti bootstrap complete" in line:
            result["arti_bootstrapped"] = True
        if "dial failed; one more try" in line or "same envelope to the next candidate" in line:
            result["client_retries"] += 1
        if "session book opened" in line or "session book pre-opened" in line:
            kv = {k: v.strip('"') for k, v in _KV_STR_RE.findall(line)}
            result["session_books_opened"].append(
                {"gateway": kv.get("gateway"), "preopened": "pre-opened" in line}
            )
        if "ticket accepted" in line:
            kv = {k: v.strip('"') for k, v in _KV_STR_RE.findall(line)}
            result["tickets_accepted"].append(
                {"gateway": kv.get("gateway"), "target": kv.get("target")}
            )
        for text in _QUEUE_EVENTS:
            if text in line:
                kv = {k: v.strip('"') for k, v in _KV_STR_RE.findall(line) + _KV_FLOAT_RE.findall(line)}
                _add_queue_event(result, None, text, kv)
        if "admission timing" in line:
            nums = {k: float(v) for k, v in _KV_FLOAT_RE.findall(line)}
            kv = {k: v.strip('"') for k, v in _KV_STR_RE.findall(line)}
            node_timing = None
            idx = line.find("node={")
            if idx != -1:
                brace_start = idx + 5
                brace_end = line.find("}", brace_start)
                if brace_end != -1:
                    node_timing = _parse_node_timing_field(line[brace_start : brace_end + 1])
            result["admission_timings"].append(
                {
                    "kind": kv.get("kind"),
                    "gateway": kv.get("gateway"),
                    "slot_ms": nums.get("slot_ms"),
                    "prove_ms": nums.get("prove_ms"),
                    "dial_ms": nums.get("dial_ms"),
                    "ack_ms": nums.get("ack_ms"),
                    "node_timing": node_timing,
                }
            )
        else:
            m = _TEXT_REFUSED_RE.search(line)
            if m:
                _add_connect_refusal(result, None, m.group(1), m.group(2) or "")

    return result


def read_log_slice(
    log_path: Optional[pathlib.Path], offset: int, final: bool = False
) -> Tuple[int, Dict[str, Any]]:
    """Parse complete lines appended after byte `offset`; returns the next offset.

    A line still being written is left for the next call instead of being split across two
    slices. Pass `final=True` once the writer has exited to take an unterminated last line.
    """
    if not log_path or not log_path.exists():
        return offset, parse_shadenet_log_lines([])
    with open(log_path, "rb") as f:
        size = f.seek(0, os.SEEK_END)
        if size < offset:
            raise RuntimeError(f"client log shrank below the read offset: {log_path}")
        f.seek(offset)
        data = f.read(size - offset)
    if not final:
        data = data[: data.rfind(b"\n") + 1]
    lines = data.decode("utf-8", errors="replace").split("\n")
    return offset + len(data), parse_shadenet_log_lines(lines)


def infer_reuse_mode(
    arm: str,
    num_connects: Optional[int],
    log_slice: Optional[Dict[str, Any]] = None,
    call_index: int = 0,
) -> str:
    """Verify circuit/session/socket reuse from curl `num_connects` + client logs."""
    if call_index > 0 and num_connects == 0:
        return "keepalive_reuse"
    if arm != "shadenet":
        if num_connects is None:
            return "unverified"
        return "keepalive_reuse" if num_connects == 0 else "new_connection"
    log_slice = log_slice or {}
    timings = log_slice.get("admission_timings") or []
    books = log_slice.get("session_books_opened") or []
    tickets = log_slice.get("tickets_accepted") or []

    # Check PR #532 admission timing first (exact)
    if timings:
        kinds = [t.get("kind") for t in timings]
        if "session" in kinds:
            return "book_open"
        if "ticket" in kinds:
            return "ticket_spend"
        if "tunnel" in kinds:
            return "plain_tunnel"
    # Check 0.7.5 / main session/ticket logs
    if books:
        return "book_open"
    if tickets:
        return "ticket_spend"
    if num_connects == 0:
        return "keepalive_reuse"
    return "unverified"


# ---------------------------------------------------------------------------
# Curl execution
# ---------------------------------------------------------------------------

def _build_proxy_config(
    arm: str,
    shadenet_listen: Optional[str] = None,
    shadenet_token: Optional[str] = None,
    tor_socks: Optional[str] = None,
    tor_circuit_user: Optional[str] = None,
    plain_onion_proxy: Optional[str] = None,
) -> str:
    """Build the proxy lines the curl runners accept, so tokens never appear in argv."""
    user = None
    if arm == "direct":
        return ""
    if arm == "shadenet":
        if not shadenet_listen or not shadenet_token:
            raise ValueError("shadenet arm requires shadenet_listen and shadenet_token")
        url, user = f"http://{shadenet_listen}", f"shadenet:{shadenet_token}"
    elif arm == "tor":
        if not tor_socks:
            raise ValueError("tor arm requires tor_socks")
        url = f"socks5h://{tor_socks}"
        if tor_circuit_user:
            user = f"{tor_circuit_user}:x"
    elif arm == "plain_onion":
        if not plain_onion_proxy:
            raise ValueError("plain_onion arm requires plain_onion_proxy")
        url = plain_onion_proxy
    else:
        raise ValueError(f"unknown arm: {arm}")
    cfg = f"proxy = {quote(url)}\n"
    if user is not None:
        cfg += f"proxy-user = {quote(user)}\n"
    parse_proxy_cfg(cfg)  # reject bad proxies here, not mid-run
    return cfg


def fetch_exit_ip(
    target_base: str,
    arm: str,
    proxy_cfg: str = "",
    timeout_s: float = 30.0,
) -> Optional[str]:
    """Ask the neutral sink `GET /ip` what source IP it sees for this arm."""
    url = target_base.rstrip("/") + "/ip"
    metrics, body, timed_out = run_curl_single(
        url=url,
        arm=arm,
        timeout_s=timeout_s,
        capture_body=True,
        proxy_cfg=proxy_cfg,
        no_keepalive=True,
    )
    if timed_out or metrics["curl_exit"] != 0 or metrics["http_code"] != 200:
        return None
    try:
        data = json.loads(body)
        text = str(data.get("ip") or "") if isinstance(data, dict) else ""
    except json.JSONDecodeError:
        text = body
    try:
        return str(ipaddress.ip_address(text.strip()))
    except ValueError:
        return None


# ---------------------------------------------------------------------------
# Tor & ShadeNet process managers
# ---------------------------------------------------------------------------

def verified_shadenet_tor_impl(version: Optional[str], arti_bootstrapped: bool = False) -> str:
    """Return `arti` when Arti bootstrap was observed or the binary is Rust shadenet (>= 0.7.2)."""
    if arti_bootstrapped:
        return "arti"
    if isinstance(version, str) and version.strip().startswith("shadenet "):
        try:
            check_client_version(version)
            return "arti"
        except SlotStateError:
            pass
    return "unknown"


def verified_tor_impl(version: Optional[str], launched: bool) -> str:
    """Return `c_tor` when local `tor` was launched or TOR_IMPL=c_tor with a `Tor ` version string."""
    declared = os.environ.get("TOR_IMPL", "").strip() == "c_tor"
    if (launched or declared) and isinstance(version, str) and version.startswith("Tor "):
        return "c_tor"
    return "unknown"


def tor_impl_source(tor_impl: str, launched: bool) -> str:
    """How `verified_tor_impl` knew: a daemon we launched, or only the operator's TOR_IMPL."""
    if tor_impl == "unknown":
        return "unknown"
    return "verified" if launched else "operator_declared"


def external_tor_state() -> Tuple[str, str]:
    """(tor_state_mode, tor_state_source) of an external TOR_SOCKS daemon.

    Its state cannot be observed from here, so it is only what the operator declares.
    """
    declared = os.environ.get("TOR_STATE_MODE", "").strip()
    if declared in ("warm", "cold"):
        return declared, "operator_declared"
    return "unknown", "unknown"


ARTI_MARKER_NAME = ".arti_bootstrapped_ok"


def arti_marker_path(root: pathlib.Path) -> pathlib.Path:
    return pathlib.Path(root) / "state" / ARTI_MARKER_NAME


def arti_state_preexisting(root: Optional[pathlib.Path]) -> bool:
    """True only if an earlier launch on this warm root was seen to finish its Arti bootstrap.

    An empty directory, or one left behind by a failed bootstrap, has no marker and is cold.
    """
    if root is None:
        return False
    marker = arti_marker_path(root)
    return marker.is_file() and not marker.is_symlink()


def write_arti_marker(root: pathlib.Path, binary_sha256: Optional[str]) -> pathlib.Path:
    marker = arti_marker_path(root)
    tmp = marker.with_name(marker.name + ".tmp")
    tmp.write_text(
        json.dumps({"timestamp": utc_now_iso(), "binary_sha256": binary_sha256}) + "\n", encoding="utf-8"
    )
    tmp.chmod(0o600)
    tmp.replace(marker)
    return marker


def stray_slot_dirs(root: pathlib.Path) -> List[pathlib.Path]:
    """RLN slot directories inside benchmark state. The first path is the pre-split layout."""
    root = pathlib.Path(root)
    candidates = [base / "shade-tree" / "rln-slots" for base in (root, root / "state")]
    return [p for p in candidates if p.exists()]


class TorManager:
    """Manage a local ephemeral C Tor instance or reuse an explicit TOR_SOCKS."""

    def __init__(self, ready_timeout_s: float = 120.0):
        self.ready_timeout_s = ready_timeout_s
        self.proc: Optional[subprocess.Popen] = None
        self.socks_addr: Optional[str] = None
        self.tmp_dir: Optional[tempfile.TemporaryDirectory] = None
        self.tor_version: Optional[str] = binary_version(["tor", "--version"])
        self.external: bool = False

    def start(self) -> str:
        env_socks = os.environ.get("TOR_SOCKS")
        if env_socks:
            self.socks_addr = env_socks.strip()
            self.external = True
            # Local `tor --version` does not describe an external TOR_SOCKS daemon.
            self.tor_version = os.environ.get("TOR_VERSION", "").strip() or None
            return self.socks_addr

        if not shutil.which("tor"):
            raise RuntimeError("tor not found in PATH and TOR_SOCKS is not set")

        self.tmp_dir = tempfile.TemporaryDirectory(prefix="shadebench-tor-")
        port = free_port()
        self.socks_addr = f"127.0.0.1:{port}"
        try:
            return self._launch()
        except BaseException:
            self.stop()
            raise

    def _launch(self) -> str:
        assert self.tmp_dir is not None and self.socks_addr is not None
        data_dir = pathlib.Path(self.tmp_dir.name) / "data"
        data_dir.mkdir(parents=True, exist_ok=True)
        log_file = pathlib.Path(self.tmp_dir.name) / "tor.log"
        # Without both options tor also reads /etc/tor/torrc and its packaged defaults.
        torrc = pathlib.Path(self.tmp_dir.name) / "torrc"
        torrc.touch()

        self.proc = subprocess.Popen(
            [
                "tor",
                "-f",
                str(torrc),
                "--defaults-torrc",
                str(torrc),
                "--SocksPort",
                self.socks_addr,
                "--DataDirectory",
                str(data_dir),
                "--Log",
                f"notice file {log_file}",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            preexec_fn=parent_death_preexec(),
        )
        deadline = time.monotonic() + self.ready_timeout_s
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                err = log_file.read_text(errors="replace")[-400:] if log_file.exists() else ""
                raise RuntimeError(f"tor exited early ({self.proc.returncode}): {err}")
            if log_file.exists() and "Bootstrapped 100%" in log_file.read_text(errors="replace"):
                return self.socks_addr
            time.sleep(0.5)
        raise RuntimeError(f"tor did not bootstrap within {self.ready_timeout_s}s")

    def stop(self) -> None:
        stop_proc(self.proc)
        self.proc = None
        tmp, self.tmp_dir = self.tmp_dir, None
        if tmp:
            tmp.cleanup()


LIVE_BLOCK_MESSAGE = (
    "Live ShadeNet runs disabled pending persistent identity-state validation and independent review"
)
_ONION_LIST_RE = re.compile(r"[a-z2-7]{56}\.onion(:\d{1,5})?(,[a-z2-7]{56}\.onion(:\d{1,5})?)*")


class ShadeNetClient:
    """Manage `shadenet proxy` with JSON debug logging.

    Tor and cache state are isolated per run, in separate `state` and `cache` directories under one
    root (`warm_state_dir`, or a temporary one). RLN slot state never is: see `slot_state`.

    `slot_key` is the member's public identity commitment in decimal. It is required to launch
    unless `allow_single_cursor` is set. `allow_first_use` is only for an identity that has never
    been used on any machine, and covers only the first launch of the process.

    The first launch of a process waits `epoch_wait_s` first, which must exceed the network's
    epoch (60 s on Sepolia). `skip_epoch_wait` is for tests. `allowed_binary_sha256` restricts
    which client binaries may run.

    Using the same staked identity on another machine cannot be detected here and gets the member
    slashed. Keeping it on one machine is up to the operator.
    """

    # Byte offset of this launch's first log line; None while nothing was launched.
    _log_offset: Optional[int] = None
    # Whether this launch logged a completed Arti bootstrap.
    arti_bootstrapped: bool = False

    def __init__(
        self,
        log_path: pathlib.Path,
        shadenet_bin: Optional[str] = None,
        token_file: Optional[pathlib.Path] = None,
        ready_timeout_s: float = 300.0,
        warm_state_dir: Optional[pathlib.Path] = None,
        *,
        slot_key: Optional[str] = None,
        allow_first_use: bool = False,
        allow_single_cursor: bool = False,
        epoch_wait_s: float = 65.0,
        skip_epoch_wait: bool = False,
        allowed_binary_sha256: Optional[Sequence[str]] = None,
        non_spending: bool = False,
    ):
        self.log_path = log_path
        self.shadenet_bin = shadenet_bin or os.environ.get("SHADENET_BIN", "shadenet")
        default_tok = os.environ.get("SHADENET_PROXY_TOKEN_FILE", "~/.config/shadenet/proxy-token")
        self.token_file = token_file or pathlib.Path(default_tok).expanduser()
        self.ready_timeout_s = ready_timeout_s
        self.warm_state_dir = warm_state_dir
        self.slot_key = slot_key
        self.allow_first_use = allow_first_use
        self.allow_single_cursor = allow_single_cursor
        self.epoch_wait_s = epoch_wait_s
        self.skip_epoch_wait = skip_epoch_wait
        self.allowed_binary_sha256 = allowed_binary_sha256
        self.non_spending = non_spending

        self.proc: Optional[subprocess.Popen] = None
        self.listen_addr: Optional[str] = None
        self.state_dir: Optional[pathlib.Path] = None
        self.log_fh = None
        self.ready_ms: Optional[float] = None
        self.tor_ready: Optional[bool] = None
        self._lease: Optional[SlotLease] = None
        self.version: Optional[str] = binary_version([self.shadenet_bin, "--version"])

    def proxy_token(self) -> str:
        env_tok = os.environ.get("SHADENET_PROXY_TOKEN")
        if env_tok:
            return env_tok.strip()
        if not self.token_file.exists():
            raise RuntimeError(f"proxy token file not found: {self.token_file}")
        return self.token_file.read_text(encoding="utf-8").strip()

    def start(
        self,
        onion: Optional[str] = None,
        extra_args: Sequence[str] = (),
        no_warm: bool = False,
    ) -> Tuple[str, pathlib.Path]:
        """Launch under the RLN slot lease and wait for `ready`. Returns (listen_addr, state_dir)."""
        return self._start_guarded(onion=onion, extra_args=extra_args, no_warm=no_warm)

    def _start_guarded(
        self,
        onion: Optional[str] = None,
        extra_args: Sequence[str] = (),
        no_warm: bool = False,
    ) -> Tuple[str, pathlib.Path]:
        """Launch under a slot lease and wait for `ready`. Returns (listen_addr, state_dir).

        Needs `slot_key` (or `allow_single_cursor`), a client of at least v0.7.2 and a client
        config that neither pre-opens books nor moves the cache. Call it from the main thread.

        When the client reports `torReady`, that must be true as well. With a pinned `onion` and
        `no_warm`, v0.7.5 only starts Tor on the first tunnel, so that combination times out.
        """
        if self.proc or self._lease or self.state_dir:
            raise RuntimeError("client already started or not cleanly stopped")
        check_extra_args(extra_args)
        if onion is not None and not _ONION_LIST_RE.fullmatch(onion):
            raise ValueError("onion must be a v3 .onion address")
        check_client_version(self.version)
        if self.allowed_binary_sha256 is not None:
            digest = binary_provenance(self.shadenet_bin)["sha256"]
            if digest is None or digest not in [d.lower() for d in self.allowed_binary_sha256]:
                raise SlotStateError(f"ShadeNet client binary is not on the allow list (sha256 {digest})")
        check_client_config(os.environ)
        token = self.proxy_token()
        try:
            return self._launch(token, onion, extra_args, no_warm)
        except BaseException as exc:
            try:
                self.stop()
            except Exception as cleanup:
                if isinstance(exc, Exception):
                    raise SlotStateError(f"{exc}; cleanup also failed: {cleanup}") from exc
            raise

    def _launch(
        self, token: str, onion: Optional[str], extra_args: Sequence[str], no_warm: bool
    ) -> Tuple[str, pathlib.Path]:
        if self.warm_state_dir is not None:
            self.warm_state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            state_dir = self.warm_state_dir.resolve()
        else:
            # mkdtemp is 0700; Arti refuses group- or world-writable state directories.
            state_dir = pathlib.Path(tempfile.mkdtemp(prefix="shadebench-arti-")).resolve()
        self.state_dir = state_dir
        # The lease checks the root itself; the client's XDG_STATE_HOME is one level below it.
        nested = state_dir / "state" / "shade-tree" / "rln-slots"
        if read_cursors(nested):
            raise SlotStateError(f"slot cursors also exist in {nested}; cannot tell which is current")
        self._lease = SlotLease.acquire(
            os.environ, state_dir, self.shadenet_bin, self.slot_key, self.allow_first_use,
            self.allow_single_cursor, non_spending=self.non_spending,
        )
        if self._lease.directory in state_dir.parents:
            raise SlotStateError("benchmark state is inside the canonical slot directory")
        xdg = {"XDG_STATE_HOME": state_dir / "state", "XDG_CACHE_HOME": state_dir / "cache"}
        for path in xdg.values():
            if path.is_symlink():  # could lead anywhere, including the slot directory
                raise SlotStateError(f"benchmark state directory is a symlink: {path}")
            path.mkdir(mode=0o700, exist_ok=True)
            path.chmod(0o700)
        if not self.skip_epoch_wait:
            self._lease.wait_epoch(self.epoch_wait_s)
        self.listen_addr = f"127.0.0.1:{free_port()}"

        env = dict(os.environ)
        for name in ("SHADENET_PREOPEN", "SHADE_TREE_PREOPEN"):
            env.pop(name, None)  # would spend a proof before the first measured request
        env.update(self._lease.child_env())
        env.update({name: str(path) for name, path in xdg.items()})

        cmd = [self.shadenet_bin, "proxy", "--listen", self.listen_addr,
               "--log-level", "debug", "--log-format", "json"]
        if not os.environ.get("SHADENET_PROXY_TOKEN"):
            cmd.extend(["--token-file", str(self.token_file)])
        if no_warm:
            cmd.append("--no-warm")
        if onion:
            cmd.extend(["--onion", onion])
        cmd.extend(extra_args)

        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        # The log names destinations and RPC URLs, so only the owner may read it.
        fd = os.open(self.log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        self.log_fh = os.fdopen(fd, "ab", buffering=0)
        os.chmod(self.log_path, 0o600)
        self.arti_bootstrapped = False
        self._log_offset = self.log_path.stat().st_size
        started = time.monotonic()
        self.proc = subprocess.Popen(
            cmd, stdin=subprocess.DEVNULL, stdout=self.log_fh, stderr=self.log_fh, env=env,
            preexec_fn=parent_death_preexec(),
        )
        deadline = started + self.ready_timeout_s
        last_state = "no answer"
        while time.monotonic() < deadline and self.proc.poll() is None:
            try:
                status = self._status(token, max(0.1, min(15.0, deadline - time.monotonic())))
                self._lease.check_status(status, epoch_waited=not self.skip_epoch_wait)
                self.tor_ready = status.get("torReady")
                last_state = str(status.get("state"))
                if last_state == "ready" and not no_warm and "torReady" in status and self.tor_ready is not True:
                    last_state = "ready but torReady is not true"
                elif last_state == "ready":
                    self.ready_ms = round((time.monotonic() - started) * 1000.0, 1)
                    # Catches a stock client that started after the preflight scan.
                    self._lease.check_concurrency(ignore=[self.proc.pid])
                    self.note_arti_bootstrap()
                    return self.listen_addr, state_dir
            except (OSError, ValueError, http.client.HTTPException) as exc:
                last_state = type(exc).__name__
            time.sleep(0.2)
        raise RuntimeError(f"shadenet not ready (exit={self.proc.poll()}, last={last_state})")

    def _status(self, token: str, timeout_s: float) -> Dict[str, Any]:
        """http.client ignores proxy environment variables and never follows redirects."""
        conn = http.client.HTTPConnection(str(self.listen_addr), timeout=timeout_s)
        try:
            conn.request("GET", "/_shadenet/status", headers={"Authorization": f"Bearer {token}"})
            resp = conn.getresponse()
            body = resp.read(1 << 20)
        finally:
            conn.close()
        doc = json.loads(body) if resp.status == 200 else None
        if not isinstance(doc, dict):
            raise ValueError("unexpected status response")
        return doc

    def note_arti_bootstrap(self, final: bool = False) -> bool:
        """Whether this launch logged a completed Arti bootstrap. If so, mark a warm root as primed.

        `stop()` checks once more, because the client can report ready just before it logs this.
        """
        if self._log_offset is None or self.arti_bootstrapped:
            return self.arti_bootstrapped
        self._log_offset, parsed = read_log_slice(self.log_path, self._log_offset, final=final)
        if parsed["arti_bootstrapped"]:
            if self.warm_state_dir is not None and self.state_dir is not None:
                write_arti_marker(self.state_dir, binary_provenance(self.shadenet_bin)["sha256"])
            self.arti_bootstrapped = True
        return self.arti_bootstrapped

    def stop(self) -> None:
        """Stop the client, then check slot state. Safe to call repeatedly.

        Raises SlotStateError if slot state looks wrong; the run must not continue. If the process
        cannot be stopped, the lease and state directory are kept so nothing else can start.
        """
        stop_proc(self.proc)
        self.proc = None
        errors: List[Exception] = []
        fh, self.log_fh = self.log_fh, None
        if fh:
            try:
                fh.close()
            except OSError as exc:
                errors.append(exc)
        try:
            self.note_arti_bootstrap(final=True)
        except (OSError, RuntimeError) as exc:  # no marker: the next launch counts as cold
            errors.append(exc)
        self._log_offset = None
        lease, self._lease = self._lease, None
        if lease:
            try:
                lease.verify()
            except SlotStateError as exc:
                errors.insert(0, exc)
            finally:
                lease.release()
        state_dir, self.state_dir = self.state_dir, None
        if state_dir:
            stray = stray_slot_dirs(state_dir)
            if stray:
                # The client ignored the pinned directory. These cursors may be the only record.
                errors.insert(0, SlotStateError(f"client wrote slot state outside the lease, kept: {stray[0]}"))
            elif self.warm_state_dir is None:
                try:
                    shutil.rmtree(state_dir)
                except OSError as exc:
                    errors.append(exc)
        if errors:
            if isinstance(errors[0], SlotStateError):
                SlotLease.failure = str(errors[0])
            raise errors[0]


def prime_warm_state(
    warm_state_dir: pathlib.Path,
    log_path: Optional[pathlib.Path] = None,
    shadenet_bin: Optional[str] = None,
    ready_timeout_s: float = 300.0,
    **client_options: Any,
) -> Dict[str, Any]:
    """Bootstrap Arti once into `warm_state_dir`, so that a later run on it starts warm.

    Only the client's local status endpoint is polled. No request goes through the proxy, so no RLN
    slot should be spent; a cursor that moved anyway is an error. The slot lease, its epoch wait
    and every cursor check still apply. `client_options` are those of `ShadeNetClient`.
    """
    root = pathlib.Path(warm_state_dir).expanduser()
    client = ShadeNetClient(
        log_path=log_path or root / "prime-client.log",
        shadenet_bin=shadenet_bin,
        ready_timeout_s=ready_timeout_s,
        warm_state_dir=root,
        **dict(client_options, non_spending=True),
    )
    preexisting = arti_state_preexisting(root)
    before: Dict[str, Any] = {}
    try:
        client.start(onion=None, no_warm=False)
        assert client._lease is not None
        before = client._lease.before
        deadline = time.monotonic() + ready_timeout_s
        while not client.note_arti_bootstrap() and time.monotonic() < deadline:
            if client.proc is None or client.proc.poll() is not None:
                break
            time.sleep(0.2)
    finally:
        client.stop()
    if SlotLease.guard.floor != before:
        raise SlotStateError("an RLN slot cursor moved while priming; priming must not spend slots")
    if not client.arti_bootstrapped:
        raise RuntimeError("no completed Arti bootstrap was logged; the directory is not primed")
    return {
        "warm_state_dir": str(root),
        "marker": str(arti_marker_path(root)),
        "tor_state_preexisting": preexisting,
        "ready_ms": client.ready_ms,
        "shadenet_version": client.version,
    }


def parse_canopy_gateways(doc: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Nodes in a cached canopy that admit staked members (or do not say): {onion, version, region,
    admit}. Upstream writes `caps.admits` and `caps.region`; the other spellings are older."""
    nodes = []
    for g in doc.get("directory", doc).get("gateways") or []:
        onion = g.get("onion")
        if not onion:
            continue
        caps = g.get("caps") or g.get("capabilities") or {}
        admit = g.get("admits") or caps.get("admits") or g.get("admit") or caps.get("admit") or []
        if admit and "staked" not in admit:
            continue
        version = g.get("version") or g.get("nodeVersion") or caps.get("version") or g.get("proto")
        region = g.get("region") or caps.get("region")
        nodes.append({
            "onion": onion,
            "version": str(version) if version else None,
            "region": str(region) if region else None,
            "admit": list(admit) if isinstance(admit, list) else [],
        })
    return nodes


def discover_canopy_nodes(
    log_path: pathlib.Path,
    shadenet_bin: Optional[str] = None,
    ready_timeout_s: float = 300.0,
    **client_options: Any,
) -> List[Dict[str, Any]]:
    """Fetch the signed canopy directory via the stock ShadeNet client.

    `client_options` are the keyword-only options of `ShadeNetClient` (`slot_key`, ...).
    Returns a sorted list of node dicts: {onion, version, region, admit}.
    """
    opts = dict(client_options)
    opts.setdefault("non_spending", True)
    client = ShadeNetClient(
        log_path=log_path,
        shadenet_bin=shadenet_bin,
        ready_timeout_s=ready_timeout_s,
        **opts,
    )
    nodes: Dict[str, Dict[str, Any]] = {}
    try:
        _, state_dir = client.start(onion=None, no_warm=True)
        for cf in pathlib.Path(state_dir, "cache", "shadenet").glob("canopy-*.json"):
            for node in parse_canopy_gateways(json.loads(cf.read_text(encoding="utf-8"))):
                nodes[node["onion"]] = node
    finally:
        client.stop()
    if not nodes:
        raise RuntimeError("ShadeNet client became ready but cached no canopy gateways")
    return [nodes[k] for k in sorted(nodes)]


# ---------------------------------------------------------------------------
# Immutable Run Directory Writer
# ---------------------------------------------------------------------------

def _write_json(path: pathlib.Path, doc: Dict[str, Any]) -> None:
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)


class RunWriter:
    """Thread-safe writer for one new run directory.

    The directory must not exist yet. `state.json` says `running` until `close()`, which records
    `complete` or `failed` with file hashes and makes the raw files read-only (`client.log` for
    the owner only). A run that was killed therefore stays `running`.

    Hashed files are meta.json, events.jsonl, client.log, providers.json and anything passed to
    `register_artifact`.
    """

    def __init__(self, run_dir: pathlib.Path):
        self.run_dir = run_dir
        self.run_dir.mkdir(parents=True, exist_ok=False)
        self.run_id = str(uuid.uuid4())
        self.meta_path = self.run_dir / "meta.json"
        self.events_path = self.run_dir / "events.jsonl"
        self.client_log_path = self.run_dir / "client.log"
        self.state_path = self.run_dir / "state.json"
        self._artifacts = [
            self.meta_path, self.events_path, self.client_log_path, self.run_dir / "providers.json",
        ]
        self._lock = threading.Lock()
        self._events = 0
        self._outer_exc = sys.exc_info()[1]
        self._state: Dict[str, Any] = {
            "run_id": self.run_id, "state": "running", "started_at": utc_now_iso(),
        }
        self._source = source_provenance()
        self._events_fh = open(self.events_path, "x", encoding="utf-8")
        _write_json(self.state_path, self._state)

    def write_meta(self, meta: Dict[str, Any]) -> None:
        rpc = os.environ.get("SHADENET_RPC_URL")
        base = {
            "schema_version": SCHEMA_VERSION,
            "shadebench_version": __version__,
            "git_commit": self._source["git_commit"],
            "created_at": self._state["started_at"],
            "host": {
                "os": platform.system(),
                "release": platform.release(),
                "arch": platform.machine(),
                "python": platform.python_version(),
                "curl": binary_version(["curl", "--version"]),
                "tor": binary_version(["tor", "--version"]),
            },
            "binaries": {
                "curl": binary_provenance("curl"),
                "tor": binary_provenance("tor"),
                "shadenet": binary_provenance(
                    str(meta.get("shadenet_bin") or os.environ.get("SHADENET_BIN", "shadenet"))
                ),
            },
            # A comma-separated fallback list; redact each entry.
            "rpc_url": ",".join(str(redact_url(u.strip())) for u in rpc.split(",")) if rpc else None,
            "caveats": list(STANDARD_CAVEATS),
        }
        base.update(meta)
        base.update(run_id=self.run_id, source=self._source)
        if base.get("shadenet_bin"):
            base["shadenet_bin"] = os.path.basename(str(base["shadenet_bin"]))
        base = strip_local_paths(base)
        with self._lock:
            if self._events_fh.closed:
                raise RuntimeError("run is closed")
            _write_json(self.meta_path, base)

    def register_artifact(self, path: pathlib.Path) -> None:
        """Have `close()` hash and seal another regular file inside the run directory."""
        path = pathlib.Path(path)
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"not a regular file: {path}")
        path = self.run_dir / path.resolve().relative_to(self.run_dir.resolve())
        if path == self.state_path:
            raise ValueError("state.json holds the hashes and cannot be hashed itself")
        with self._lock:
            if self._events_fh.closed:
                raise RuntimeError("run is closed")
            if path not in self._artifacts:
                self._artifacts.append(path)

    def write_event(self, event: Dict[str, Any]) -> None:
        if "timestamp" not in event:
            event["timestamp"] = utc_now_iso()
        line = json.dumps(strip_local_paths(event), separators=(",", ":"), sort_keys=False) + "\n"
        with self._lock:
            self._events_fh.write(line)
            self._events_fh.flush()
            self._events += 1

    def close(self, state: Optional[str] = None) -> None:
        """Finalize once. Without `state`, an exception being handled means `failed`."""
        exc = sys.exc_info()[1]
        with self._lock:
            if self._events_fh.closed:
                return
            self._events_fh.close()
            failed = exc is not None and exc is not self._outer_exc
            raw = [p for p in self._artifacts if p.exists()]
            self._state.update(
                state=state or ("failed" if failed else "complete"),
                finished_at=utc_now_iso(),
                events=self._events,
                sha256={p.relative_to(self.run_dir).as_posix(): sha256_file(p) for p in raw},
            )
            if failed:
                self._state["error_type"] = type(exc).__name__
            _write_json(self.state_path, self._state)
            for p in (*raw, self.state_path):
                p.chmod(0o400 if p == self.client_log_path else 0o444)
