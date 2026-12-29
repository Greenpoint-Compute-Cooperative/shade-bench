"""shadebench doctor: verify local prerequisites before running a benchmark."""

from __future__ import annotations

import json
import os
import pathlib
import platform
import shutil
import socket
import subprocess
import sys
from typing import Any, Dict, List, Optional, Tuple

from ..core import binary_version, redact_url, run_curl_single
from ..slot_state import SlotStateError, check_client_version


def _check_tcp(hostport: str, timeout: float = 3.0) -> Tuple[bool, str]:
    try:
        host, port_s = hostport.rsplit(":", 1)
        port = int(port_s)
    except ValueError:
        return False, f"invalid host:port ({hostport})"
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True, f"reachable ({hostport})"
    except OSError as exc:
        return False, f"cannot connect to {hostport}: {exc}"


def _check_curl_json() -> Tuple[bool, str]:
    ver = binary_version(["curl", "--version"])
    if not ver:
        return False, "curl not found in PATH"
    # Verify %{json} write-out support (curl >= 7.70)
    p = subprocess.run(
        ["curl", "--help", "all"],
        capture_output=True,
        text=True,
        timeout=5,
    )
    if "%{json}" in (p.stdout or "") or "curl 8." in ver or "curl 7.8" in ver or "curl 7.7" in ver:
        return True, ver
    return False, f"{ver} (curl >= 7.70 required for -w %{{json}})"


def run_doctor(
    target: Optional[str] = None,
    shadenet_bin: Optional[str] = None,
    json_out: bool = False,
) -> int:
    checks: List[Dict[str, Any]] = []

    def add(name: str, status: str, detail: str, required: bool = True) -> None:
        checks.append(
            {"check": name, "status": status, "detail": detail, "required": required}
        )

    # 1. Python
    py_ver = platform.python_version()
    py_ok = sys.version_info >= (3, 9)
    add("python3", "PASS" if py_ok else "FAIL", f"{py_ver} (need >= 3.9)")

    # 2. curl
    curl_ok, curl_detail = _check_curl_json()
    add("curl", "PASS" if curl_ok else "FAIL", curl_detail)

    # 3. Tor
    tor_socks = os.environ.get("TOR_SOCKS")
    if tor_socks:
        ok, detail = _check_tcp(tor_socks.strip())
        add("tor (TOR_SOCKS)", "PASS" if ok else "FAIL", detail)
    else:
        tor_path = shutil.which("tor")
        if tor_path:
            ver = binary_version(["tor", "--version"]) or tor_path
            add("tor", "PASS", ver)
        else:
            add("tor", "WARN", "tor not in PATH and TOR_SOCKS not set (needed for tor arm)", required=False)

    # 4. shadenet binary
    s_bin = shadenet_bin or os.environ.get("SHADENET_BIN", "shadenet")
    resolved = shutil.which(s_bin) if not os.path.sep in s_bin else (s_bin if os.path.exists(s_bin) else None)
    if resolved:
        ver = binary_version([resolved, "--version"]) or resolved
        p = subprocess.run([resolved, "proxy", "--help"], capture_output=True, text=True, timeout=5)
        has_json_log = "--log-format" in (p.stdout or "")
        try:
            check_client_version(ver)
            add("shadenet", "PASS", f"{ver} (json logs: {'yes' if has_json_log else 'no'})")
        except SlotStateError as exc:
            add("shadenet", "FAIL", f"{ver} ({exc})")
    else:
        add(
            "shadenet",
            "WARN",
            f"{s_bin} not found (set SHADENET_BIN or install shadenet for shadenet arm)",
            required=False,
        )

    # 5. Identity & proxy token
    ident = pathlib.Path(
        os.environ.get("SHADENET_IDENTITY", "~/.config/shadenet/identity.json")
    ).expanduser()
    if ident.exists():
        add("shadenet identity", "PASS", f"present ({ident})", required=False)
    else:
        add(
            "shadenet identity",
            "WARN",
            f"missing ({ident}); set SHADENET_IDENTITY or run `shadenet init`",
            required=False,
        )

    if os.environ.get("SHADENET_PROXY_TOKEN"):
        add("shadenet proxy token", "PASS", "set via SHADENET_PROXY_TOKEN env", required=False)
    else:
        tok = pathlib.Path(
            os.environ.get("SHADENET_PROXY_TOKEN_FILE", "~/.config/shadenet/proxy-token")
        ).expanduser()
        if tok.exists():
            add("shadenet proxy token", "PASS", f"present ({tok})", required=False)
        else:
            add(
                "shadenet proxy token",
                "WARN",
                f"missing ({tok}); set SHADENET_PROXY_TOKEN_FILE",
                required=False,
            )

    rpc = os.environ.get("SHADENET_RPC_URL")
    if rpc:
        add("shadenet rpc", "PASS", f"configured ({redact_url(rpc)})", required=False)
    else:
        add("shadenet rpc", "INFO", "using bundled default Sepolia RPC", required=False)

    # 6. Neutral target reachability
    if target:
        base = target.rstrip("/")
        m_get, _, to_get = run_curl_single(f"{base}/bytes/1024", arm="direct", timeout_s=15.0)
        if not to_get and m_get["curl_exit"] == 0 and m_get["http_code"] == 200 and m_get["size_download"] == 1024:
            add(
                "target GET /bytes/1024",
                "PASS",
                f"200 OK (1024B, {m_get['time_total']*1000:.1f}ms, remote_ip={m_get['remote_ip']})",
            )
        else:
            add(
                "target GET /bytes/1024",
                "FAIL",
                f"code={m_get['http_code']} exit={m_get['curl_exit']} bytes={m_get['size_download']} err={m_get['errormsg']}",
            )

        m_ip, body_ip, to_ip = run_curl_single(
            f"{base}/ip", arm="direct", timeout_s=15.0, capture_body=True
        )
        if not to_ip and m_ip["curl_exit"] == 0 and m_ip["http_code"] == 200:
            add("target GET /ip", "PASS", f"200 OK ({body_ip.strip()[:60]})", required=False)
        else:
            add("target GET /ip", "WARN", f"unavailable (code={m_ip['http_code']})", required=False)

        # POST /sink test
        import tempfile

        with tempfile.NamedTemporaryFile(delete=True) as tf:
            tf.write(b"0" * 4096)
            tf.flush()
            m_up, body_up, to_up = run_curl_single(
                f"{base}/sink",
                arm="direct",
                timeout_s=15.0,
                method="POST",
                upload_file=pathlib.Path(tf.name),
                capture_body=True,
            )
        if not to_up and m_up["curl_exit"] == 0 and m_up["http_code"] == 200:
            add("target POST /sink", "PASS", f"200 OK ({body_up.strip()[:60]})")
        else:
            add(
                "target POST /sink",
                "FAIL",
                f"code={m_up['http_code']} exit={m_up['curl_exit']} err={m_up['errormsg']}",
            )

    if json_out:
        print(json.dumps({"checks": checks}, indent=2))
    else:
        print("shadebench doctor")
        print("-" * 72)
        for c in checks:
            print(f"[{c['status']:4s}] {c['check']:<24s} {c['detail']}")

    hard_fail = any(c["status"] == "FAIL" and c["required"] for c in checks)
    return 1 if hard_fail else 0
