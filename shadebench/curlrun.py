"""Deterministic curl execution shared by the single and keep-alive runners.

Routing comes only from the arguments: curlrc is disabled, the environment is rebuilt from
scratch and every transfer states its proxy (or explicitly none). All options, including proxy
credentials, travel on stdin so nothing sensitive reaches argv.

Each transfer tags its own write-out record with its index and sends it to stderr, which curl
does not buffer, so records of finished transfers survive a watchdog kill.
"""

from __future__ import annotations

import ipaddress
import json
import math
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import time
from typing import Any, Dict, List, NamedTuple, Optional, Sequence, Tuple
from urllib.parse import urlsplit

from .provenance import sha256_file

# curl_exit when curl succeeded but the transfer failed our own checks. Never a real curl code;
# the original stays in `curl_exit_raw`.
VALIDATION_EXIT = -1
_WATCHDOG_GRACE_S = 2.0
_RECORD_RE = re.compile(r"^@sb(\d+) (\{.*\})$")
_CODE_RE = re.compile(r"[a-z][a-z_]{0,63}")
_PROXY_SCHEMES = ("http", "https", "socks5h")

# Codes the ShadeNet proxy documents for X-ShadeNet-Error (docs/ERRORS.md).
PROXY_ERROR_CODES = frozenset(
    "config not_admitted not_finalized budget_exhausted port_not_allowed no_eligible_node "
    "node_refused transport canopy rpc artifact slot_state prove internal busy "
    "target_not_allowed proxy_auth_required bad_request".split()
)

_TIMES = (
    "time_namelookup",
    "time_connect",
    "time_appconnect",
    "time_pretransfer",
    "time_starttransfer",
    "time_total",
)
_INTS = ("http_code", "http_connect", "num_connects", "size_download", "size_upload")
_FLOATS = _TIMES + ("speed_download", "speed_upload")


class CurlError(str):
    """Error text plus the structured proxy error code, if the proxy sent one.

    Still a plain string for callers that only log it. `code` lets `classify_attempt` use the
    structured value without parsing the text.
    """

    code: Optional[str]

    def __new__(cls, text: str = "", code: Optional[str] = None) -> "CurlError":
        obj = super().__new__(cls, text)
        obj.code = code
        return obj


class Proxy(NamedTuple):
    url: str
    user: Optional[str]


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

def quote(value: str) -> str:
    """Quote a curl config value. Control characters could start a new option, so refuse them."""
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError("control character in curl option value")
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def parse_proxy_cfg(cfg: str) -> Optional[Proxy]:
    """Read the output of `_build_proxy_config`; reject any option that is not a proxy setting."""
    found: Dict[str, str] = {}
    for line in cfg.splitlines():
        if not line.strip():
            continue
        m = re.fullmatch(r'\s*(proxy|proxy-user)\s*=\s*"((?:[^"\\]|\\["\\])*)"\s*', line)
        if not m or m.group(1) in found:
            raise ValueError("unsupported or duplicate option in proxy config")
        found[m.group(1)] = re.sub(r"\\(.)", r"\1", m.group(2))
    if not found:
        return None
    if "proxy" not in found:
        raise ValueError("proxy credentials without a proxy")
    parts = urlsplit(found["proxy"])
    if parts.scheme not in _PROXY_SCHEMES or not parts.hostname or not parts.port:
        # socks5:// and socks4:// resolve names locally, which would measure (and leak) local DNS.
        raise ValueError("proxy must be http://, https:// or socks5h:// with host and port")
    return Proxy(found["proxy"], found.get("proxy-user"))


def _check_route(arm: Optional[str], proxy: Optional[Proxy]) -> None:
    if arm is None:
        return
    if arm == "direct" and proxy:
        raise ValueError("direct arm must not have a proxy")
    if arm != "direct" and not proxy:
        raise ValueError(f"{arm} arm requires a proxy; refusing to fall back to direct")


def curl_env() -> Dict[str, str]:
    """No *_proxy, CURL_HOME, SSL*, LD_PRELOAD (torsocks) or locale from the caller."""
    return {"PATH": os.environ.get("PATH", os.defpath), "LC_ALL": "C"}


def _transfer_config(
    index: int,
    url: str,
    proxy: Optional[Proxy],
    timeout_s: float,
    tmp: pathlib.Path,
    extra: Sequence[str] = (),
    body: Optional[pathlib.Path] = None,
    connect_timeout_s: Optional[float] = None,
) -> str:
    if urlsplit(url).scheme not in ("http", "https"):
        raise ValueError("target must be an http:// or https:// URL")
    conn_to = min(timeout_s, 45.0) if connect_timeout_s is None else min(timeout_s, connect_timeout_s)
    lines = [
        "silent",
        "show-error",
        "globoff",
        "http1.1",
        'proto = "=http,https"',
        "retry = 0",
        f"max-time = {timeout_s:.3f}",
        f"connect-timeout = {conn_to:.3f}",
        f'write-out = "%{{stderr}}@sb{index} %{{json}}\\n"',
        f"dump-header = {quote(str(tmp / f'headers-{index}'))}",
        f"output = {quote(str(body) if body else os.devnull)}",
    ]
    if proxy:
        lines += ['noproxy = ""', f"proxy = {quote(proxy.url)}"]
        if proxy.user is not None:
            lines.append(f"proxy-user = {quote(proxy.user)}")
        if proxy.url.startswith("http"):
            # Always CONNECT, so an http:// target is not rewritten into a proxy GET.
            lines.append("proxytunnel")
    else:
        lines.append('noproxy = "*"')
    lines += extra
    lines.append(f"url = {quote(url)}")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Records
# ---------------------------------------------------------------------------

def missing_metrics(exit_code: int, error: str, state: str, wall_s: float) -> Dict[str, Any]:
    """A transfer curl never reported. Unobserved metrics are None, never zero."""
    out: Dict[str, Any] = dict.fromkeys(_FLOATS + _INTS)
    out.update(
        http_version=None, curl_version=None, remote_ip=None, remote_port=None,
        curl_exit=exit_code, curl_exit_raw=exit_code,
        errormsg=CurlError(error), proxy_error_code=None, validation_errors=[],
        queued=None, x_shadenet_queued=None, body_sha256=None,
        missing_record=True, transfer_state=state, wall_s=wall_s,
    )
    return out


def parse_curl_json(line: str, returncode: int = 0) -> Dict[str, Any]:
    """Parse one `%{json}` record. Absent metrics stay None."""
    d = json.loads(line)
    if not isinstance(d, dict):
        raise ValueError("curl record is not an object")
    out: Dict[str, Any] = {k: None if d.get(k) is None else float(d[k]) for k in _FLOATS}
    out.update({k: None if d.get(k) is None else int(d[k]) for k in _INTS})
    # exitcode and errormsg are absent before curl 7.75.
    exit_code = int(returncode if d.get("exitcode") is None else d["exitcode"])
    out.update(
        http_version=str(d["http_version"]) if d.get("http_version") else None,
        curl_version=(str(d.get("curl_version") or "").split(" ")[0] or None),
        remote_ip=d.get("remote_ip") or None,
        remote_port=int(d["remote_port"]) if d.get("remote_port") else None,
        curl_exit=exit_code, curl_exit_raw=exit_code,
        errormsg=CurlError(str(d.get("errormsg") or "")[:240]),
        proxy_error_code=None, validation_errors=[],
        queued=None, x_shadenet_queued=None, body_sha256=None,
        missing_record=False, transfer_state="finished", wall_s=None,
    )
    return out


def proxy_error_code(headers: str) -> Optional[str]:
    """X-ShadeNet-Error from the last response head in a curl header dump.

    Call this only when CONNECT failed: the last head is then the proxy's own answer. After a
    successful CONNECT the origin controls the headers and could forge the name.
    """
    heads = [h for h in re.split(r"\r?\n\r?\n", headers) if h.strip()]
    values = re.findall(r"(?im)^x-shadenet-error:[ \t]*(.*?)[ \t]*\r?$", heads[-1]) if heads else []
    if not values:
        return None
    if len(values) == 1 and _CODE_RE.fullmatch(values[0]) and values[0] in PROXY_ERROR_CODES:
        return values[0]
    return "unrecognized"


def proxy_queued(headers: str) -> Tuple[Optional[bool], Optional[int]]:
    """(queued, whole seconds) from X-ShadeNet-Queued on the proxy's CONNECT answer.

    Call this only for a transfer that opened its own tunnel: the first head is then the proxy's.
    Later heads belong to the origin, which could forge the name. The proxy rounds down, so a
    short wait is (True, 0). (None, None) means there was no CONNECT answer to read.
    """
    head = re.split(r"\r?\n\r?\n", headers, maxsplit=1)[0]
    if not re.match(r"HTTP/\S+ 2\d\d\b", head):
        return None, None
    m = re.search(r"(?im)^x-shadenet-queued:[ \t]*(.*?)[ \t]*\r?$", head)
    if not m:
        return False, None
    return True, int(m.group(1)) if re.fullmatch(r"[0-9]{1,9}", m.group(1)) else None


def _ip(text: Optional[str]):
    try:
        return ipaddress.ip_address((text or "").strip("[]"))
    except ValueError:
        return None


def _validate(m: Dict[str, Any], url: str, proxy: Optional[Proxy], expected_peer: Optional[str]) -> List[str]:
    errors = []
    parts = urlsplit(proxy.url if proxy else url)
    peer = _ip(m["remote_ip"])
    want = _ip(expected_peer) if expected_peer else _ip(parts.hostname)
    if expected_peer and want is None:
        raise ValueError("expected_peer_ip is not an IP address")
    if peer is None:
        errors.append("peer_missing")
    elif want is not None and peer != want:
        errors.append("peer_mismatch")
    elif want is None and parts.hostname == "localhost" and not peer.is_loopback:
        errors.append("peer_mismatch")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    if m["remote_port"] is not None and m["remote_port"] != port:
        errors.append("peer_port_mismatch")
    if m["http_version"] != "1.1":
        errors.append("http_version")
    if not 200 <= (m["http_code"] or 0) <= 599:
        errors.append("http_code")
    if proxy and proxy.url.startswith("http") and m["num_connects"] != 0 and not 200 <= (m["http_connect"] or 0) < 300:
        errors.append("connect_status")
    return errors


def _finish(
    m: Dict[str, Any], index: int, url: str, proxy: Optional[Proxy],
    expected_peer: Optional[str], tmp: pathlib.Path, wall_s: float,
) -> Dict[str, Any]:
    m["urlnum"] = index
    m["wall_s"] = wall_s
    connect = m["http_connect"] or 0
    heads = ""
    if connect:
        try:
            with open(tmp / f"headers-{index}", "rb") as f:
                heads = f.read(65536).decode("latin-1")
        except OSError:
            pass
    if 200 <= connect < 300 and m["num_connects"] and proxy and proxy.url.startswith("http"):
        m["queued"], m["x_shadenet_queued"] = proxy_queued(heads)
    if connect >= 300:
        code = proxy_error_code(heads)
        m["proxy_error_code"] = code
        m["errormsg"] = CurlError(m["errormsg"], code)
    if m["curl_exit"] == 0:
        errors = _validate(m, url, proxy, expected_peer)
        if errors:
            m["validation_errors"] = errors
            m["curl_exit"] = VALIDATION_EXIT
            m["errormsg"] = CurlError("transfer validation failed: " + ",".join(errors))
    return m


# ---------------------------------------------------------------------------
# Runners
# ---------------------------------------------------------------------------

def _execute(
    config: str, tmp: pathlib.Path, watchdog_s: float
) -> Tuple[Dict[int, Optional[str]], int, str, bool, float]:
    """Run curl once. Returns (records by index, returncode, error text, killed, wall seconds)."""
    curl = shutil.which("curl")
    if not curl:
        raise RuntimeError("curl not found in PATH")
    killed = False
    started = time.monotonic()
    with open(tmp / "stderr", "w+b") as err:
        try:
            code = subprocess.run(
                [curl, "-q", "--config", "-"],  # -q only works as the first argument
                input=config.encode("utf-8"), stdout=subprocess.DEVNULL, stderr=err,
                timeout=watchdog_s, env=curl_env(), cwd=str(tmp),
            ).returncode
        except subprocess.TimeoutExpired:
            code, killed = 28, True
        wall = time.monotonic() - started
        err.seek(0)
        text = err.read().decode("utf-8", errors="replace")
    records: Dict[int, Optional[str]] = {}
    other = []
    for line in text.splitlines():
        m = _RECORD_RE.match(line)
        if m:
            i = int(m.group(1))
            records[i] = None if i in records else m.group(2)  # a duplicate is ambiguous
        elif line.strip() and not line.startswith("@sb"):
            other.append(line.strip())
    return records, code, " ".join(other)[:240], killed, wall


def _collect(
    urls: Sequence[str], result: Tuple[Dict[int, Optional[str]], int, str, bool, float],
    proxy: Optional[Proxy], expected_peer: Optional[str], tmp: pathlib.Path,
) -> List[Dict[str, Any]]:
    records, code, error, killed, wall = result
    rows = []
    in_flight = killed
    for i, url in enumerate(urls):
        row = None
        if records.get(i):
            try:
                row = parse_curl_json(records[i], code)
            except (ValueError, TypeError, KeyError):
                row = None
        if row is None:
            # curl runs transfers in order, so only the first gap was running at the kill.
            state = "timed_out" if in_flight else "not_attempted" if killed else "no_record"
            in_flight = False
            text = "watchdog timeout" if killed else error or "no curl record"
            row = missing_metrics(28 if killed else code or VALIDATION_EXIT, text, state, wall)
            row["urlnum"] = i
        else:
            row = _finish(row, i, url, proxy, expected_peer, tmp, wall)
        rows.append(row)
    return rows


def _check_timeout(timeout_s: float) -> float:
    timeout_s = float(timeout_s)
    # curl reads 0 as "no limit".
    if not math.isfinite(timeout_s) or timeout_s < 0.001:
        raise ValueError("timeout must be a positive number of seconds")
    return timeout_s


def run_curl_single(
    url: str,
    arm: str,
    timeout_s: float = 60.0,
    method: str = "GET",
    upload_file: Optional[pathlib.Path] = None,
    capture_body: bool = False,
    proxy_cfg: str = "",
    no_keepalive: bool = True,
    *,
    expected_peer_ip: Optional[str] = None,
    save_body_path: Optional[pathlib.Path] = None,
    body_sha256: bool = False,
) -> Tuple[Dict[str, Any], str, bool]:
    """Execute one curl request, no retries. Returns (metrics, body_snippet, watchdog_fired).

    Every call is its own process and so its own connection. `no_keepalive` only turns off TCP
    keep-alive probes.

    `body_sha256` hashes the received body into metrics["body_sha256"] after curl has exited, so
    it never affects timings. `save_body_path` also keeps the body there; the file must not exist.
    Check `curl_exit` too: after a failed transfer the hash covers only what arrived.
    """
    timeout_s = _check_timeout(timeout_s)
    proxy = parse_proxy_cfg(proxy_cfg)
    _check_route(arm, proxy)
    extra = ["no-keepalive"] if no_keepalive else []
    if method == "POST" and upload_file is not None:
        extra += [
            'request = "POST"',
            'header = "Content-Type: application/octet-stream"',
            'header = "Expect:"',
            f"data-binary = {quote('@' + str(pathlib.Path(upload_file).resolve()))}",
        ]
    elif method != "GET" or upload_file is not None:
        raise ValueError("only GET, or POST with upload_file, is supported")
    if save_body_path is not None and os.path.lexists(save_body_path):
        raise FileExistsError(f"refusing to overwrite {save_body_path}")
    keep = save_body_path is not None or body_sha256
    with tempfile.TemporaryDirectory(prefix="shadebench-curl-") as td:
        tmp = pathlib.Path(td)
        body_path = tmp / "body" if capture_body or keep else None
        conn_to = timeout_s if arm == "shadenet" else None
        config = _transfer_config(0, url, proxy, timeout_s, tmp, extra, body_path, connect_timeout_s=conn_to)
        result = _execute(config, tmp, timeout_s + _WATCHDOG_GRACE_S)
        row = _collect([url], result, proxy, expected_peer_ip, tmp)[0]
        body = ""
        if keep and body_path and row["curl_exit_raw"] == 0:
            body_path.touch()  # curl may create no file for an empty body
        if body_path and body_path.exists():
            if capture_body:
                with open(body_path, "rb") as f:
                    body = f.read(4096).decode("utf-8", errors="replace")
            if keep:
                row["body_sha256"] = sha256_file(body_path)
            if save_body_path is not None:
                shutil.move(str(body_path), str(save_body_path))
        return row, body, result[3]


def run_curl_keepalive_series(
    urls: Sequence[str],
    timeout_s: float = 90.0,
    proxy_cfg: str = "",
    *,
    arm: Optional[str] = None,
    expected_peer_ip: Optional[str] = None,
) -> Tuple[List[Dict[str, Any]], bool]:
    """Run sequential GETs in one curl process. Returns (one row per URL in order, watchdog_fired).

    `timeout_s` bounds the whole series. When it runs out, finished rows are kept and the rest
    have `missing_record=True` with `transfer_state` `timed_out` (was running) or `not_attempted`.
    Reuse is whatever `num_connects` says; it is never assumed.
    """
    timeout_s = _check_timeout(timeout_s)
    proxy = parse_proxy_cfg(proxy_cfg)
    _check_route(arm, proxy)
    if not urls:
        return [], False
    with tempfile.TemporaryDirectory(prefix="shadebench-curl-") as td:
        tmp = pathlib.Path(td)
        conn_to = timeout_s if arm == "shadenet" else None
        # `next` resets options but keeps the connection pool.
        config = "next\n".join(
            _transfer_config(i, u, proxy, timeout_s, tmp, connect_timeout_s=conn_to) for i, u in enumerate(urls)
        )
        result = _execute(config, tmp, timeout_s + _WATCHDOG_GRACE_S)
        return _collect(urls, result, proxy, expected_peer_ip, tmp), result[3]
