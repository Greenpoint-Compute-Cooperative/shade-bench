"""Deterministic terminal, JSON, and static HTML report generator for shadebench.

Strict invariants:
- Reads ONLY saved artifacts (`meta.json`, `events.jsonl`, `providers.json`) inside
  a run directory. Never talks to the network.
- Never invents arbitrary pass/fail verdicts and never folds non-OK outcomes or
  OBSERVATION log-window records into latency/throughput percentiles.
- Reports explicit funnel counts (selected, bootstrapped, attempted, completed,
  failed, missing), modes (reuse_mode vs admission_mode), verified reuse only,
  paired differences by (block, repeat) with n, small-sample warnings, and
  explicit timing/goodput labels.
- Displays p99, TTFB, TLS, and client retry counts only when supported by the
  observed sample size and telemetry.
- Suppresses unsupported protocol isolation claims and unverified topology,
  schedule, version, or egress claims.
"""

from __future__ import annotations

import html
import json
import math
import pathlib
from collections import defaultdict
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import OUTCOMES, STANDARD_CAVEATS
from .provenance import sha256_file, strip_local_paths
from .stats import (
    ADMISSION_MODES,
    MIN_N_P95,
    MIN_N_P99,
    MIN_N_SMALL_SAMPLE,
    MISSING_OUTCOME,
    OBSERVATION_OUTCOME,
    _has_retries,
    _is_ambiguous,
    fleet_aggregate,
    outcome_counts,
    paired_differences,
    paired_fleet_differences,
    retry_summary,
    stratify_by_admission_mode,
    summarize_values,
)
from .suites.dataplane import MIN_TRANSFER_BYTES, MIN_TRANSFER_WINDOW_S

# (workload_key, title, description, kind, timing_label, throughput_label)
WORKLOAD_SPECS: List[Tuple[str, str, str, str, str, Optional[str]]] = [
    (
        "warmup",
        "Warm-up (unscored)",
        "First request per block (unscored)",
        "s",
        "curl total_s",
        None,
    ),
    (
        "fresh_10k",
        "Fresh 10 KB GET",
        "New connection per attempt (curl total_s)",
        "s",
        "curl total_s",
        None,
    ),
    (
        "keepalive_10k_first",
        "Keep-alive 10 KB (call 1)",
        "First call of keep-alive series (curl total_s)",
        "s",
        "curl total_s",
        None,
    ),
    (
        "keepalive_10k_reuse",
        "Keep-alive 10 KB (verified reuse)",
        "Subsequent calls with confirmed socket reuse (num_connects=0, reuse_mode=keepalive_reuse)",
        "s",
        "curl total_s",
        None,
    ),
    (
        "keepalive_10k_reconnect",
        "Keep-alive 10 KB (reconnected)",
        "Subsequent keep-alive calls that opened a new connection (num_connects>0)",
        "s",
        "curl total_s",
        None,
    ),
    (
        "keepalive_10k_unknown",
        "Keep-alive 10 KB (reuse unverified)",
        "Subsequent keep-alive calls with unverified reuse state or missing record",
        "s",
        "curl total_s",
        None,
    ),
    (
        "dl_100k",
        "Download 100 KB",
        "End-to-end download goodput over curl total_s",
        "dl",
        "curl total_s",
        "Download goodput (Mbit/s, payload/curl_total_s)",
    ),
    (
        "dl_1m",
        "Download 1 MB",
        "End-to-end download goodput over curl total_s",
        "dl",
        "curl total_s",
        "Download goodput (Mbit/s, payload/curl_total_s)",
    ),
    (
        "dl_10m",
        "Download 10 MB",
        "End-to-end download goodput over curl total_s",
        "dl",
        "curl total_s",
        "Download goodput (Mbit/s, payload/curl_total_s)",
    ),
    (
        "ul_450k",
        "Upload 450 KB POST",
        "End-to-end upload goodput over curl total_s",
        "ul",
        "curl total_s",
        "Upload goodput (Mbit/s, payload/curl_total_s)",
    ),
    (
        "ul_1m",
        "Upload 1 MB POST",
        "End-to-end upload goodput over curl total_s",
        "ul",
        "curl total_s",
        "Upload goodput (Mbit/s, payload/curl_total_s)",
    ),
    (
        "fanout_4x100k",
        "Parallel 4x 100 KB fan-out",
        "4 concurrent 100 KB GETs; round wall time and aggregate goodput over round wall",
        "fanout",
        "round_wall_s",
        "Aggregate fan-out goodput (Mbit/s, completed_bytes/round_wall_s)",
    ),
]

# Backward-compatible tuple view (key, title, desc, kind)
WORKLOAD_ORDER = [(k, t, d, kind) for k, t, d, kind, _, _ in WORKLOAD_SPECS]

# Neutral arm labels: never assume unverified Tor hop count or client implementation.
ARM_LABELS = {
    "direct": "Direct",
    "tor": "Tor",
    "plain_onion": "Plain onion",
    "shadenet": "ShadeNet",
}

_KNOWN_ADMISSION_MODES = tuple(m for m in ADMISSION_MODES if m != "unknown")

# True of every pinned run by design, so it limits what a claim covers instead of voiding it.
_SCOPE_NOTES = ("pinned_no_failover",)

_NON_SCORED_WORKLOADS = frozenset(
    {"client_bootstrap", "admission_window", "fanout_4x100k_stream"}
)


def _load_events(path: pathlib.Path) -> List[Dict[str, Any]]:
    if not path.exists():
        return []
    out: List[Dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if s:
            out.append(json.loads(s))
    return out


def _finite_nonneg(val: Any) -> Optional[float]:
    if val is None or isinstance(val, bool):
        return None
    try:
        fval = float(val)
    except (TypeError, ValueError):
        return None
    if math.isnan(fval) or math.isinf(fval) or fval < 0:
        return None
    return fval


MIN_PROTOCOL_ISOLATION_PAIRS = 20


def _queued(ev):
    return bool(ev.get('queued_window') or ev.get('queued_tunnel_count') or ev.get('queued_s'))


def _quality(events):
    scored = [e for e in events if e.get('scored', True) and e.get('outcome') != 'OBSERVATION']
    downloads = [e for e in scored if not str(e.get('workload')).startswith('ul_')]
    return dict(queued_attempts=sum(_queued(e) for e in scored),
                queued_s=sum(_finite_nonneg(e.get('queued_s')) or 0 for e in scored),
                content_verified=sum(e.get('content_verified') is True for e in downloads),
                length_only=sum(e.get('outcome') == 'OK' and not e.get('content_verified') for e in downloads),
                warmup_failed=sum(bool(e.get('warmup_failed')) for e in events))


def _notices(summary):
    integrity = summary.get('integrity', {})
    if integrity.get('verified') is False:
        yield 'WARNING: Run integrity unverified: ' + '; '.join(integrity['warnings'])
    q = summary.get('quality')
    if q:
        yield (f"Downloads: content_verified={q['content_verified']}, length_only={q['length_only']}. "
               f"Budget queued attempts excluded from network timings: {q['queued_attempts']} "
               f"(known wait: {q['queued_s']:.3f}s). Arm blocks with failed warmup "
               f"(scored slots recorded as MISSING): {q['warmup_failed']}.")


def _snapshot_title(snap):
    return ('Private Unmasked Provider Snapshot' if snap.get('anonymized') is False
            else 'Whitelisted Anonymized Snapshot')


def _extract_total_s(ev: Dict[str, Any]) -> Optional[float]:
    if _queued(ev):
        return None
    curl = ev.get("curl") or {}
    val = _finite_nonneg(curl.get("total_s"))
    if val is not None:
        return val
    return _finite_nonneg(ev.get("round_wall_s"))


def _extract_ttfb_s(ev: Dict[str, Any]) -> Optional[float]:
    if _queued(ev):
        return None
    # Fanout rounds measure aggregate round wall time, not a single HTTP TTFB.
    if ev.get("timing_unit") == "round" or ev.get("workload") == "fanout_4x100k":
        return None
    curl = ev.get("curl") or {}
    val = _finite_nonneg(curl.get("ttfb_s"))
    if val is None:
        return None
    # Guard against synthetic 0.0 placeholders when no HTTP response occurred.
    if val == 0.0 and not curl.get("http_code"):
        return None
    return val


def _transfer_excluded_reason(ev: Dict[str, Any]) -> Optional[str]:
    """Why an OK download has no usable post-TTFB transfer rate, or None if it has one.

    The floors are applied again here so that runs recorded before they existed follow them too.
    """
    if ev.get("transfer_excluded_reason"):
        return str(ev["transfer_excluded_reason"])
    size = _finite_nonneg(ev.get("payload_bytes_down"))
    if size is not None and size < MIN_TRANSFER_BYTES:
        return "below_min_bytes"
    window = _finite_nonneg(ev.get("transfer_s"))
    if window is None or not _finite_nonneg(ev.get("transfer_down_mbps")):
        return "not_recorded"
    return "below_min_window" if window < MIN_TRANSFER_WINDOW_S else None


def _extract_transfer(ev: Dict[str, Any], field: str) -> Optional[float]:
    if _queued(ev) or _transfer_excluded_reason(ev):
        return None
    return _finite_nonneg(ev.get(field))


def _extract_tls_s(ev: Dict[str, Any]) -> Optional[float]:
    if _queued(ev):
        return None
    if ev.get("timing_unit") == "round" or ev.get("workload") == "fanout_4x100k":
        return None
    curl = ev.get("curl") or {}
    val = _finite_nonneg(curl.get("tls_s"))
    if val is None or val <= 0.0:
        return None
    return val


def _is_verified_keepalive_reuse(ev: Dict[str, Any]) -> bool:
    if ev.get("outcome") != "OK":
        return False
    if ev.get("reuse_mode") != "keepalive_reuse":
        return False
    curl = ev.get("curl") or {}
    http_code = curl.get("http_code")
    if http_code is not None and http_code != 200:
        return False
    num_connects = curl.get("num_connects")
    return type(num_connects) is int and num_connects == 0


def _effective_workload(ev: Dict[str, Any]) -> str:
    """Enforce verified-reuse-only semantics on `keepalive_10k_reuse`."""
    wl = str(ev.get("workload") or "")
    if wl != "keepalive_10k_reuse":
        return wl
    if _is_verified_keepalive_reuse(ev):
        return "keepalive_10k_reuse"
    curl = ev.get("curl") or {}
    nc = curl.get("num_connects")
    if (isinstance(nc, int) and not isinstance(nc, bool) and nc > 0) or ev.get(
        "reuse_mode"
    ) in ("new_connection", "reconnect"):
        return "keepalive_10k_reconnect"
    return "keepalive_10k_unknown"


def _effective_admission_mode(ev: Dict[str, Any]) -> str:
    """Read `admission_mode` cleanly, keeping socket reuse independent.

    Falls back to legacy `reuse_mode` only when `admission_mode` is absent and
    the legacy event recorded an explicit ShadeNet admission tag.
    """
    am = ev.get("admission_mode")
    if am is not None:
        mapping = {"session": "book_open", "ticket": "ticket_spend", "tunnel": "plain_tunnel"}
        return mapping.get(str(am), str(am))
    if ev.get("arm") != "shadenet":
        return "not_applicable"
    rm = ev.get("reuse_mode")
    if rm in _KNOWN_ADMISSION_MODES:
        return str(rm)
    return "unknown"


def _fmt_num(val: Optional[float], unit: str = "", digits: int = 2) -> str:
    if val is None:
        return "-"
    s = f"{val:.{digits}f}"
    return f"{s} {unit}".strip()


def _fmt_ms(sec_val: Optional[float]) -> str:
    if sec_val is None:
        return "-"
    ms = sec_val * 1000.0
    if abs(ms) < 1000.0:
        return f"{ms:.0f} ms"
    return f"{sec_val:.2f} s"


def _fmt_signed_ms(ms_val: Optional[float]) -> str:
    if ms_val is None:
        return "-"
    return f"{ms_val:+.1f} ms"


def _fmt_outcomes_short(oc: Dict[str, Any]) -> str:
    tot = oc.get("total", 0)
    ok = oc.get("completed", oc.get("ok", 0))
    att = oc.get("attempted", tot)
    miss = oc.get("missing", 0)
    if tot == 0:
        return "0/0"
    parts = [f"{ok}/{att} att" if miss else f"{ok}/{tot} OK"]
    if miss:
        parts.append(f"{miss} MISSING")
    counts = oc.get("counts") or {}
    for k in OUTCOMES:
        if k != "OK" and counts.get(k, 0) > 0:
            parts.append(f"{counts[k]} {k}")
    return ", ".join(parts)


def _fmt_retries_short(ret: Dict[str, Any]) -> str:
    if not ret or not ret.get("supported"):
        return "-"
    tot = ret.get("total_retries", 0)
    ev_r = ret.get("events_with_retries", 0)
    tel = ret.get("events_with_telemetry", 0)
    if tot == 0:
        return f"0 ({tel} obs)"
    return f"{tot} ({ev_r}/{tel} ev)"


def _has_known_admission(by_mode: Dict[str, Any]) -> bool:
    return any((by_mode.get(m) or {}).get("n", 0) > 0 for m in _KNOWN_ADMISSION_MODES)


def _fmt_mode_flags(mst: Dict[str, Any]) -> str:
    flags = [f"{k}={mst[k + '_events']}" for k in ("retry", "ambiguous") if mst.get(k + "_events")]
    return f" ({', '.join(flags)})" if flags else ""


def _count_field(events: Sequence[Dict[str, Any]], key: str) -> Dict[str, int]:
    counts: Dict[str, int] = defaultdict(int)
    for e in events:
        if e.get("outcome") == OBSERVATION_OUTCOME:
            continue
        v = e.get(key)
        if key == 'reuse_mode' and v == 'keepalive_reuse' and not _is_verified_keepalive_reuse(e):
            v = 'unknown'
        if v is not None:
            counts[str(v)] += 1
    return dict(sorted(counts.items()))


def _count_admission_modes(events: Sequence[Dict[str, Any]]) -> Dict[str, int]:
    counts: Dict[str, int] = defaultdict(int)
    for e in events:
        if e.get("outcome") == OBSERVATION_OUTCOME:
            continue
        counts[_effective_admission_mode(e)] += 1
    return dict(sorted(counts.items()))


def _summarize_schedule(
    meta: Dict[str, Any], events: Sequence[Dict[str, Any]]
) -> Dict[str, Any]:
    non_obs = [
        e
        for e in events
        if e.get("outcome") != OBSERVATION_OUTCOME
        and e.get("workload") != "client_bootstrap"
    ]
    schedules = sorted({str(e["schedule"]) for e in non_obs if e.get("schedule")})
    if not schedules and meta.get("schedule"):
        schedules = [str(meta["schedule"])]
    skews = [
        f
        for e in non_obs
        if (f := _finite_nonneg(e.get("start_skew_s"))) is not None
    ]
    return {
        "schedules_observed": schedules,
        "schedule": schedules[0] if len(schedules) == 1 else ("mixed" if len(schedules) > 1 else "unverified"),
        "start_skew_s": summarize_values(skews, digits=4) if skews else None,
    }


def _summarize_observed_metadata(
    meta: Dict[str, Any], events: Sequence[Dict[str, Any]]
) -> Dict[str, Any]:
    non_obs = [
        e
        for e in events
        if e.get("outcome") != OBSERVATION_OUTCOME
        and e.get("workload") != "client_bootstrap"
    ]
    node_ver_obs = sorted({str(e["node_version"]) for e in non_obs if e.get("node_version")})
    dir_versions = sorted(
        {
            str(n.get("directory_version") or n.get("version"))
            for n in (meta.get("nodes") or [])
            if isinstance(n, dict) and (n.get("directory_version") or n.get("version"))
        }
    )
    dest_ips = sorted({str(e["destination_ip"]) for e in non_obs if e.get("destination_ip")})
    exit_ips_by_arm: Dict[str, List[str]] = defaultdict(list)
    for arm_name, ip_val in (meta.get("observed_exit_ips") or {}).items():
        if ip_val:
            exit_ips_by_arm[str(arm_name)].append(str(ip_val))
    for e in non_obs:
        if e.get("exit_ip") and e.get("arm"):
            ip_s = str(e["exit_ip"])
            arm_s = str(e["arm"])
            if ip_s not in exit_ips_by_arm[arm_s]:
                exit_ips_by_arm[arm_s].append(ip_s)
    return {
        "observed_node_versions": node_ver_obs,
        "directory_versions_metadata_only": dir_versions,
        "observed_destination_ips": dest_ips,
        "observed_exit_ips_by_arm": {k: sorted(set(v)) for k, v in sorted(exit_ips_by_arm.items())},
    }


def _summarize_admission_phases(events: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """Summarize client/node admission timings while separating correlated vs uncorrelated log windows."""
    corr_client: Dict[str, Dict[str, List[float]]] = defaultdict(lambda: defaultdict(list))
    corr_node: Dict[str, Dict[str, List[float]]] = defaultdict(lambda: defaultdict(list))
    uncorr_client: Dict[str, Dict[str, List[float]]] = defaultdict(lambda: defaultdict(list))
    uncorr_node: Dict[str, Dict[str, List[float]]] = defaultdict(lambda: defaultdict(list))
    timing_scopes: Dict[str, int] = defaultdict(int)

    for ev in events:
        if ev.get("arm") != "shadenet":
            continue
        scope = ev.get("timing_scope")
        if scope:
            timing_scopes[str(scope)] += 1
        corr_flag = ev.get("timing_correlation")
        is_uncorr_scope = (
            corr_flag == "unverified"
            or scope in ("series_window", "round_window", "bootstrap_window", "shutdown_window", "uncorrelated")
            or ev.get("outcome") == OBSERVATION_OUTCOME
        )

        # Correlated per-request timings (only on OK events when explicitly correlated)
        ap = ev.get("admission_phases")
        nt = ev.get("node_timing")
        if ev.get("outcome") == "OK" and not is_uncorr_scope:
            if isinstance(ap, dict):
                kind = str(ap.get("kind") or _effective_admission_mode(ev) or "unknown")
                for k in ("slot_ms", "prove_ms", "dial_ms", "ack_ms"):
                    val = _finite_nonneg(ap.get(k))
                    if val is not None:
                        corr_client[kind][k].append(val)
            if isinstance(nt, dict):
                path = str(nt.get("path") or "unknown")
                for k, v in nt.items():
                    if k != "path":
                        val = _finite_nonneg(v)
                        if val is not None:
                            corr_node[path][k].append(val)

        # Log-window observations (uncorrelated to individual HTTP requests)
        timings_list = ev.get("admission_timings")
        if isinstance(timings_list, list) and timings_list and (is_uncorr_scope or ap is None):
            for t in timings_list:
                if not isinstance(t, dict):
                    continue
                kind = str(t.get("kind") or "unknown")
                for k in ("slot_ms", "prove_ms", "dial_ms", "ack_ms"):
                    val = _finite_nonneg(t.get(k))
                    if val is not None:
                        uncorr_client[kind][k].append(val)
                t_nt = t.get("node_timing")
                if isinstance(t_nt, dict):
                    path = str(t_nt.get("path") or kind or "unknown")
                    for k, v in t_nt.items():
                        if k != "path":
                            val = _finite_nonneg(v)
                            if val is not None:
                                uncorr_node[path][k].append(val)

    def _pack(nested: Dict[str, Dict[str, List[float]]]) -> Dict[str, Any]:
        return {
            kind: {k: summarize_values(vs, digits=1) for k, vs in sorted(metrics.items())}
            for kind, metrics in sorted(nested.items())
        }

    corr_c = _pack(corr_client)
    corr_n = _pack(corr_node)
    uncorr_c = _pack(uncorr_client)
    uncorr_n = _pack(uncorr_node)

    return {
        "correlation_verified": bool(corr_c or corr_n),
        "timing_scopes": dict(sorted(timing_scopes.items())),
        "client_ms": corr_c,
        "node_echo_ms": corr_n,
        "uncorrelated_window_client_ms": uncorr_c,
        "uncorrelated_window_node_echo_ms": uncorr_n,
    }


def _tor_impl_family(tor_impl: Optional[str]) -> str:
    if not tor_impl:
        return "unknown"
    s = str(tor_impl).strip().lower()
    if not s or s == "unknown":
        return "unknown"
    if s == "none":
        return "none"
    if "arti" in s:
        return "arti"
    if "c-tor" in s or "c_tor" in s or "ctor" in s:
        return "c-tor"
    return s


def _arm_tor_field(
    key: str,
    arm: str,
    arm_events: Sequence[Dict[str, Any]],
    meta: Dict[str, Any],
    *,
    ignore_unknown: bool = False,
) -> str:
    """One run-level value of a Tor field for an arm: the only value seen, or `mixed`.

    An explicit `unknown` next to a known value also makes the arm mixed, unless `ignore_unknown`.
    Events without the field say nothing.
    """
    vals = {str(e[key]) for e in arm_events if e.get(key)}
    if ignore_unknown or vals == {"unknown"}:
        vals.discard("unknown")
    if not vals:
        recorded = (meta.get(key + "_by_arm") or {}).get(arm)
        vals.add(str(recorded or ("none" if arm == "direct" else "unknown")))
    return vals.pop() if len(vals) == 1 else "mixed"


def _arm_tor_info(
    arm: str, arm_events: Sequence[Dict[str, Any]], meta: Dict[str, Any]
) -> Dict[str, Any]:
    """Tor client and Tor state of one arm over the whole run, and how each was established."""
    tor_impl, known = _arm_tor_impl(arm, arm_events, meta)
    impl_source = _arm_tor_field("tor_impl_source", arm, arm_events, meta, ignore_unknown=True)
    blocks: Dict[str, set] = defaultdict(set)
    for e in arm_events:
        if e.get("tor_state_mode"):
            blocks[str(e["tor_state_mode"])].add(e.get("block"))
    return {
        "tor_impl": tor_impl,
        "tor_impl_verified": known and impl_source not in ("operator_declared", "mixed"),
        "tor_impl_source": impl_source,
        "tor_state_mode": _arm_tor_field("tor_state_mode", arm, arm_events, meta),
        "tor_state_source": _arm_tor_field("tor_state_source", arm, arm_events, meta),
        "tor_state_blocks": {mode: len(ids) for mode, ids in sorted(blocks.items())},
    }


def _fmt_tor_state(info: Dict[str, Any]) -> str:
    """Tor state for display, or an empty string when there is nothing to say."""
    mode = info.get("tor_state_mode")
    if not mode or mode in ("none", "unknown"):
        return ""
    return f"{mode}, declared" if info.get("tor_state_source") == "operator_declared" else str(mode)


def _observed_exits(
    events: Sequence[Dict[str, Any]], *, include_empty: bool = False
) -> Optional[Dict[str, Any]]:
    """Which exits served the scored OK ShadeNet requests. Diagnostic only, never an estimand.

    `n` counts every attributed OK event of an exit. Latency from different workloads is not
    comparable, so `p50`, `min` and `max` (seconds) cover only `latency_workload`, with
    `latency_n` samples. Returns None when no gateway was observed at all unless `include_empty`.
    """
    ok = [
        e
        for e in events
        if e.get("arm") == "shadenet"
        and e.get("outcome") == "OK"
        and e.get("scored", True)
        and e.get("workload") not in _NON_SCORED_WORKLOADS
        and e.get("workload") != "warmup"
    ]
    if not include_empty and not any(
        e.get("observed_gateway") or e.get("observed_gateways") or e.get("gateway_ambiguous")
        for e in ok
    ):
        return None
    by_exit: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    ambiguous = 0
    for e in ok:
        if e.get("gateway_ambiguous") or len(set(e.get("observed_gateways") or [])) > 1:
            ambiguous += 1
        elif e.get("observed_gateway"):
            by_exit[str(e["observed_gateway"])].append(e)
    attributed = sum(len(evs) for evs in by_exit.values())
    present = {_effective_workload(e) for evs in by_exit.values() for e in evs}
    order = [spec[0] for spec in WORKLOAD_SPECS if spec[0] in present] + sorted(present)
    latency_workload = order[0] if order else None
    out: Dict[str, Any] = {}
    for gateway, evs in sorted(by_exit.items()):
        vals = [
            v
            for e in evs
            if _effective_workload(e) == latency_workload and (v := _extract_total_s(e)) is not None
        ]
        dist = summarize_values(vals)
        out[gateway] = {
            "n": len(evs), "latency_n": dist["n"],
            "p50": dist["p50"], "min": dist["min"], "max": dist["max"],
        }
    return {
        "distinct_count": len(by_exit),
        "attributed_ok": attributed,
        "ambiguous_ok": ambiguous,
        "unattributed_ok": len(ok) - attributed - ambiguous,
        "total_ok": len(ok),
        "latency_workload": latency_workload,
        "by_exit": out,
    }


def _observed_routing_mode(
    meta: Dict[str, Any], events: Sequence[Dict[str, Any]]
) -> str:
    if meta.get("routing_mode"):
        return str(meta["routing_mode"])
    vals = {
        str(e["routing_mode"])
        for e in events
        if e.get("outcome") != OBSERVATION_OUTCOME and e.get("routing_mode")
    }
    if len(vals) == 1:
        return next(iter(vals))
    if len(vals) > 1:
        return "mixed"
    return "unknown"


def _arm_tor_impl(
    arm: str,
    arm_events: Sequence[Dict[str, Any]],
    meta: Dict[str, Any],
) -> Tuple[str, bool]:
    vals = {
        str(e["tor_impl"])
        for e in arm_events
        if e.get("tor_impl") and str(e["tor_impl"]).lower() != "unknown"
    }
    if not vals:
        meta_impl = (meta.get("tor_impl_by_arm") or {}).get(arm)
        if meta_impl and str(meta_impl).lower() != "unknown":
            vals.add(str(meta_impl))
    if len(vals) == 1:
        v = next(iter(vals))
        return v, True
    if len(vals) > 1:
        return "mixed:" + ",".join(sorted(vals)), False
    if arm == "direct":
        return "none", True
    return "unknown", False


def _arm_exit_ips(
    arm: str, arm_events: Sequence[Dict[str, Any]], meta: Dict[str, Any]
) -> List[str]:
    ips = {str(e["exit_ip"]) for e in arm_events if e.get("exit_ip")}
    meta_ip = (meta.get("observed_exit_ips") or {}).get(arm)
    if meta_ip:
        ips.add(str(meta_ip))
    return sorted(ips)


def _pair_confounders(
    arm_a: str,
    arm_b: str,
    *,
    tor_impl_a: str,
    tor_impl_b: str,
    exit_ips_a: List[str],
    exit_ips_b: List[str],
    schedule: str,
    mode_filter_a: Optional[str] = None,
    events_a: Sequence[Dict[str, Any]] = (),
    routing_mode: Optional[str] = None,
    extra_confounders: Sequence[str] = (),
) -> List[str]:
    """Confounders of a comparison. Tor state is judged on the matched pairs only, so it arrives in
    `extra_confounders` from `stats` and not from run-level arm values."""
    confounders: List[str] = []
    fam_a = _tor_impl_family(tor_impl_a)
    fam_b = _tor_impl_family(tor_impl_b)
    if arm_a != "direct" and fam_a == "unknown":
        confounders.append(f"tor_impl_unverified({arm_a})")
    if arm_b != "direct" and fam_b == "unknown":
        confounders.append(f"tor_impl_unverified({arm_b})")
    if arm_a == "shadenet" and arm_b == "plain_onion":
        if fam_a != "unknown" and fam_b != "unknown" and fam_a != fam_b:
            confounders.append(f"tor_impl_mismatch({tor_impl_a}_vs_{tor_impl_b})")
    elif fam_a != fam_b:
        confounders.append(f"different_transport({tor_impl_a}_vs_{tor_impl_b})")

    if routing_mode == "pinned" and "shadenet" in (arm_a, arm_b):
        confounders.append("pinned_no_failover")

    if not exit_ips_a or not exit_ips_b:
        confounders.append("exit_ip_unverified")
    elif len(exit_ips_a) != 1 or len(exit_ips_b) != 1 or exit_ips_a[0] != exit_ips_b[0]:
        confounders.append("different_or_rotating_exit_ip")

    if schedule != "parallel":
        confounders.append(f"schedule_{schedule}")

    if arm_a == "shadenet" and mode_filter_a is None:
        ok_a = [e for e in events_a if e.get("outcome") == "OK"]
        modes = {_effective_admission_mode(e) for e in ok_a}
        if not modes or "unknown" in modes or len(modes) > 1:
            confounders.append("mixed_or_unverified_admission_mode")

    for extra in extra_confounders:
        if extra not in confounders:
            confounders.append(extra)
    return confounders


# ---------------------------------------------------------------------------
# Summary builders
# ---------------------------------------------------------------------------

def summarize_dataplane(meta: Dict[str, Any], events: List[Dict[str, Any]]) -> Dict[str, Any]:
    arms = list(meta.get("arms") or sorted({e.get("arm") for e in events if e.get("arm")}))
    routing_mode = _observed_routing_mode(meta, events)

    meta_nodes = [
        str(n["onion"])
        for n in (meta.get("nodes") or [])
        if isinstance(n, dict) and n.get("onion")
    ]
    event_nodes = sorted(
        {
            str(e.get("node_onion") or e.get("node_id"))
            for e in events
            if (e.get("node_onion") or e.get("node_id"))
        }
    )
    selected_node_ids = meta_nodes if meta_nodes else event_nodes
    selected_nodes_count = len(selected_node_ids)
    # In canopy mode the client picks the exit, so an exit groups only the ShadeNet arm. The block
    # is the one unit all arms share, whichever exit served them.
    by_block = routing_mode == "canopy"
    unit_word = "block" if by_block else "node"
    if by_block:
        blocks = meta.get("blocks")
        selected_nodes_count = blocks if type(blocks) is int else len({e.get("block") for e in events})

    def unit(ev: Dict[str, Any]) -> str:
        if by_block:
            return f"block-{ev.get('block')}"
        return str(ev.get("node_onion") or ev.get("node_id") or "single")

    unit_fn = unit if by_block else None

    bootstrap_events = [e for e in events if e.get("workload") == "client_bootstrap"]
    warmup_events = [e for e in events if e.get("workload") == "warmup"]
    observation_events = [
        e
        for e in events
        if e.get("outcome") == OBSERVATION_OUTCOME or e.get("workload") == "admission_window"
    ]

    # Build per-arm lifecycle funnel: selected -> bootstrapped -> attempted -> completed -> failed
    arm_funnel: Dict[str, Any] = {}
    arms_info: Dict[str, Any] = {}
    bootstrap_by_arm: Dict[str, Any] = {}
    for arm in arms:
        a_boot = [e for e in bootstrap_events if e.get("arm") == arm]
        a_warm = [e for e in warmup_events if e.get("arm") == arm]
        a_obs = [e for e in observation_events if e.get("arm") == arm]
        a_scored = [
            e
            for e in events
            if e.get("arm") == arm
            and e.get("scored", True)
            and e.get("outcome") != OBSERVATION_OUTCOME
            and e.get("workload") not in _NON_SCORED_WORKLOADS
            and e.get("workload") != "warmup"
        ]

        boot_oc = outcome_counts(a_boot)
        boot_applicable = bool(a_boot) or arm in ("tor", "shadenet")
        boot_ok_nodes = {
            unit(e)
            for e in a_boot
            if e.get("outcome") == "OK"
        }
        boot_failed_nodes = {
            unit(e)
            for e in a_boot
            if e.get("outcome") not in ("OK", OBSERVATION_OUTCOME)
        }
        boot_times = [
            f
            for e in a_boot
            if e.get("outcome") == "OK"
            and (f := _finite_nonneg(e.get("bootstrap_s"))) is not None
        ]

        scored_oc = outcome_counts(a_scored)
        scored_nodes_attempted = {
            unit(e)
            for e in a_scored
            if e.get("outcome") != MISSING_OUTCOME
        }
        scored_nodes_completed = {
            unit(e)
            for e in a_scored
            if e.get("outcome") == "OK"
        }
        scored_nodes_failed = {
            unit(e)
            for e in a_scored
            if e.get("outcome") != "OK"
        } | boot_failed_nodes
        nodes_all_ok = {
            n
            for n in scored_nodes_completed
            if n not in scored_nodes_failed
        }

        warm_lat = fleet_aggregate(a_warm, _extract_total_s, unit_fn=unit_fn)
        arms_info[arm] = _arm_tor_info(arm, a_scored + a_warm + a_boot, meta)
        boot_summary = {
            "applicable": boot_applicable,
            "attempted": boot_oc["attempted"],
            "completed": boot_oc["completed"],
            "failed": boot_oc["failed"],
            "missing": boot_oc["missing"],
            "bootstrapped_nodes": len(boot_ok_nodes) if a_boot else (None if boot_applicable else selected_nodes_count),
            "failed_nodes": len(boot_failed_nodes),
            "bootstrap_s": summarize_values(boot_times, digits=3) if boot_times else None,
        }
        bootstrap_by_arm[arm] = boot_summary

        arm_funnel[arm] = {
            **arms_info[arm],
            "nodes": {
                "selected": selected_nodes_count,
                "bootstrapped": boot_summary["bootstrapped_nodes"],
                "attempted": len(scored_nodes_attempted),
                "completed": len(scored_nodes_completed),
                "all_ok": len(nodes_all_ok),
                "failed": len(scored_nodes_failed),
                "unreached": max(0, selected_nodes_count - len(scored_nodes_attempted)),
            },
            "bootstrap": boot_summary,
            "warmup_unscored": {
                "outcomes": warm_lat["outcomes"],
                "latency_s_fleet": warm_lat["fleet"],
                "latency_s_pooled": warm_lat["pooled"],
            },
            "scored_attempts": scored_oc,
            "modes": {
                "reuse_modes": _count_field(a_scored, "reuse_mode"),
                "admission_modes": _count_admission_modes(a_scored),
                "verified_reuse_count": sum(1 for e in a_scored if _is_verified_keepalive_reuse(e)),
            },
            "retries": retry_summary(a_scored + a_warm + a_boot + a_obs),
        }

    # Group workload events using verified-reuse-enforced effective workload names
    events_by_eff_wl: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for ev in events:
        if ev.get("outcome") == OBSERVATION_OUTCOME:
            continue
        wl_raw = str(ev.get("workload") or "")
        if wl_raw in _NON_SCORED_WORKLOADS:
            continue
        events_by_eff_wl[_effective_workload(ev)].append(ev)

    known_keys = {spec[0] for spec in WORKLOAD_SPECS}
    ordered_specs = list(WORKLOAD_SPECS)
    for extra_wl in sorted(set(events_by_eff_wl.keys()) - known_keys):
        ordered_specs.append(
            (extra_wl, extra_wl, "Additional workload", "s", "curl total_s", None)
        )

    by_workload: Dict[str, Any] = {}
    for wl_key, wl_title, wl_desc, kind, timing_label, throughput_label in ordered_specs:
        wl_events = events_by_eff_wl.get(wl_key)
        if not wl_events:
            continue
        wl_schedule = _summarize_schedule(meta, wl_events)
        arm_stats: Dict[str, Any] = {}
        for arm in arms:
            a_evs = [e for e in wl_events if e.get("arm") == arm]
            if not a_evs:
                continue
            lat = fleet_aggregate(a_evs, _extract_total_s, unit_fn=unit_fn)
            ttfb_vals_exist = any(
                e.get("outcome") == "OK" and _extract_ttfb_s(e) is not None for e in a_evs
            )
            ttfb = (
                fleet_aggregate(a_evs, _extract_ttfb_s, unit_fn=unit_fn)
                if ttfb_vals_exist
                else None
            )
            ret = retry_summary(a_evs)
            boot_nodes = bootstrap_by_arm[arm]["bootstrapped_nodes"]
            units_attempted = len({unit(e) for e in a_evs if e.get("outcome") != MISSING_OUTCOME})
            units_ok = len({unit(e) for e in a_evs if e.get("outcome") == "OK"})
            units_failed = len({unit(e) for e in a_evs if e.get("outcome") != "OK"})
            warnings: List[str] = []
            if lat["fleet"]["small_sample_warning"]:
                warnings.append(f"fleet {unit_word}s: {lat['fleet']['small_sample_warning']}")
            if lat["pooled"]["small_sample_warning"]:
                warnings.append(f"pooled attempts: {lat['pooled']['small_sample_warning']}")
            if selected_nodes_count > units_attempted:
                warnings.append(
                    f"{selected_nodes_count - units_attempted}/{selected_nodes_count} selected {unit_word}s did not attempt this workload"
                )
            if lat["outcomes"]["missing"] > 0:
                warnings.append(f"{lat['outcomes']['missing']} missing slot(s)")

            entry: Dict[str, Any] = {
                "quality": _quality(a_evs),
                "outcomes": lat["outcomes"],
                "nodes": {
                    "selected": selected_nodes_count,
                    "bootstrapped": boot_nodes,
                    "attempted": units_attempted,
                    "completed": units_ok if by_block else lat["n_nodes_ok"],
                    "failed": units_failed,
                    "unreached": max(0, selected_nodes_count - units_attempted),
                },
                "n_nodes_total": lat["n_nodes_total"],
                "n_nodes_attempted": lat["n_nodes_attempted"],
                "n_nodes_ok": lat["n_nodes_ok"],
                "n_nodes_failed": lat["n_nodes_failed"],
                "timing_label": timing_label,
                "throughput_label": throughput_label,
                "latency_s_fleet": lat["fleet"],
                "latency_s_pooled": lat["pooled"],
                "ttfb_supported": bool(ttfb_vals_exist),
                "ttfb_s_fleet": ttfb["fleet"] if ttfb else None,
                "ttfb_s_pooled": ttfb["pooled"] if ttfb else None,
                "reuse_modes": _count_field(a_evs, "reuse_mode"),
                "admission_modes": _count_admission_modes(a_evs),
                "verified_reuse_count": sum(1 for e in a_evs if _is_verified_keepalive_reuse(e)),
                "retries": ret,
                "warnings": warnings,
            }
            if kind in ("dl", "fanout"):
                dl = fleet_aggregate(a_evs, lambda e: None if _queued(e) else e.get("down_mbps"), digits=3, unit_fn=unit_fn)
                entry["down_mbps_fleet"] = dl["fleet"]
                entry["down_mbps_pooled"] = dl["pooled"]
                if kind == "dl":
                    for field, digits in (("transfer_down_mbps", 3), ("transfer_s", 4)):
                        xfer = fleet_aggregate(
                            a_evs, lambda e: _extract_transfer(e, field), digits=digits, unit_fn=unit_fn
                        )
                        entry[field + "_fleet"] = xfer["fleet"]
                        entry[field + "_pooled"] = xfer["pooled"]
                    # Budget-queued events have no network timing at all; `quality` counts those.
                    reasons: Dict[str, int] = defaultdict(int)
                    for e in a_evs:
                        if e.get("outcome") == "OK" and not _queued(e) and (why := _transfer_excluded_reason(e)):
                            reasons[why] += 1
                    entry["transfer_excluded_count"] = sum(reasons.values())
                    entry["transfer_excluded_reasons"] = dict(sorted(reasons.items()))
            elif kind == "ul":
                ul = fleet_aggregate(a_evs, lambda e: None if _queued(e) else e.get("up_mbps"), digits=3, unit_fn=unit_fn)
                entry["up_mbps_fleet"] = ul["fleet"]
                entry["up_mbps_pooled"] = ul["pooled"]
            if arm == "shadenet":
                entry["by_admission_mode"] = stratify_by_admission_mode(
                    a_evs, _effective_admission_mode, _extract_total_s, unit_fn=unit_fn
                )
                exits = _observed_exits(a_evs)
                if exits:
                    entry["observed_exits"] = exits
            arm_stats[arm] = entry

        # Paired differences across arms by (block, repeat, call_index)
        paired_diffs_s: Dict[str, Any] = {}
        if wl_key != "warmup":
            arm_pairs = [
                ("tor", "direct", "tor_over_direct_s"),
                ("shadenet", "direct", "shadenet_over_direct_s"),
                ("shadenet", "tor", "shadenet_over_tor_s"),
                ("plain_onion", "tor", "plain_onion_over_tor_s"),
                ("shadenet", "plain_onion", "shadenet_over_plain_onion_s"),
            ]
            for arm_a, arm_b, pair_key in arm_pairs:
                if arm_a not in arm_stats or arm_b not in arm_stats:
                    continue
                evs_a = [e for e in wl_events if e.get("arm") == arm_a]
                evs_b = [e for e in wl_events if e.get("arm") == arm_b]
                pd = paired_fleet_differences(evs_a, evs_b, _extract_total_s, digits=4, unit_fn=unit_fn)
                ti_a, _ = _arm_tor_impl(arm_a, evs_a, meta)
                ti_b, _ = _arm_tor_impl(arm_b, evs_b, meta)
                confs = _pair_confounders(
                    arm_a,
                    arm_b,
                    tor_impl_a=ti_a,
                    tor_impl_b=ti_b,
                    exit_ips_a=_arm_exit_ips(arm_a, evs_a, meta),
                    exit_ips_b=_arm_exit_ips(arm_b, evs_b, meta),
                    schedule=wl_schedule["schedule"],
                    events_a=evs_a,
                    routing_mode=routing_mode,
                    extra_confounders=pd.get("confounders") or (),
                )
                paired_diffs_s[pair_key] = {
                    "arm_a": arm_a,
                    "arm_b": arm_b,
                    **pd,
                    "confounders": confs,
                }

        by_workload[wl_key] = {
            "title": wl_title,
            "description": wl_desc,
            "kind": kind,
            "scored": wl_key != "warmup",
            "verified_reuse_only": wl_key == "keepalive_10k_reuse",
            "timing_label": timing_label,
            "throughput_label": throughput_label,
            "schedule": wl_schedule,
            "arms": arm_stats,
            "paired_diffs_s": paired_diffs_s,
        }

    sh_events = [e for e in events if e.get("arm") == "shadenet"]
    phases_summary = _summarize_admission_phases(sh_events)
    exits = _observed_exits(events, include_empty=by_block)

    return {
        "suite": "dataplane",
        "meta": meta,
        "routing_mode": routing_mode,
        "total_events": len(events),
        "quality": _quality(events),
        "selected_nodes": selected_nodes_count,
        "selection_unit": unit_word,
        "aggregation_unit": "block" if by_block else "exit",
        "arms_info": arms_info,
        **({"observed_exits": exits} if exits else {}),
        "observed_gateways": sorted({
            str(g) for e in events for g in (e.get("observed_gateways") or [])
        }),
        "schedule": _summarize_schedule(meta, events),
        "observed_metadata": _summarize_observed_metadata(meta, events),
        "funnel": arm_funnel,
        "bootstrap": bootstrap_by_arm,
        "overall_outcomes_by_arm": {
            arm: arm_funnel[arm]["scored_attempts"] for arm in arms
        },
        "workloads": by_workload,
        "admission_phases": phases_summary,
    }


def summarize_phases(meta: Dict[str, Any], events: List[Dict[str, Any]]) -> Dict[str, Any]:
    arms = list(meta.get("arms") or sorted({e.get("arm") for e in events if e.get("arm")}))

    bootstrap_events = [e for e in events if e.get("workload") == "client_bootstrap"]
    warmup_events = [
        e
        for e in events
        if e.get("workload") == "warmup"
        or (e.get("first_request") is True and e.get("scored") is False)
    ]
    observation_events = [
        e
        for e in events
        if e.get("outcome") == OBSERVATION_OUTCOME or e.get("workload") == "admission_window"
    ]
    scored_events = [
        e
        for e in events
        if e.get("outcome") != OBSERVATION_OUTCOME
        and e.get("workload") not in _NON_SCORED_WORKLOADS
        and e.get("workload") != "warmup"
        and e.get("scored", True) is not False
    ]

    overall_schedule = _summarize_schedule(meta, scored_events)
    routing_mode = _observed_routing_mode(meta, events)
    arm_summaries: Dict[str, Any] = {}
    arm_funnel: Dict[str, Any] = {}
    bootstrap_by_arm: Dict[str, Any] = {}
    warmup_by_arm: Dict[str, Any] = {}
    scored_by_arm: Dict[str, List[Dict[str, Any]]] = {}

    meta_repeats = meta.get("repeats")

    for arm in arms:
        a_boot = [e for e in bootstrap_events if e.get("arm") == arm]
        a_warm = [e for e in warmup_events if e.get("arm") == arm]
        a_obs = [e for e in observation_events if e.get("arm") == arm]
        a_evs = [e for e in scored_events if e.get("arm") == arm]
        scored_by_arm[arm] = a_evs

        boot_oc = outcome_counts(a_boot)
        boot_times = [
            f
            for e in a_boot
            if e.get("outcome") == "OK"
            and (f := _finite_nonneg(e.get("bootstrap_s"))) is not None
        ]
        if not boot_times and arm == "shadenet":
            ready_ms = _finite_nonneg((meta.get("bootstrap") or {}).get("ready_ms"))
            if ready_ms is not None:
                boot_times.append(ready_ms / 1000.0)
        boot_info = {
            "applicable": bool(a_boot) or arm in ("tor", "shadenet"),
            "attempted": boot_oc["attempted"],
            "completed": boot_oc["completed"],
            "failed": boot_oc["failed"],
            "missing": boot_oc["missing"],
            "bootstrap_s": summarize_values(boot_times, digits=3) if boot_times else None,
        }
        bootstrap_by_arm[arm] = boot_info

        warm_oc = outcome_counts(a_warm)
        warm_totals = [
            v * 1000.0
            for e in a_warm
            if e.get("outcome") == "OK" and (v := _extract_total_s(e)) is not None
        ]
        warm_info = {
            "outcomes": warm_oc,
            "total_ms": summarize_values(warm_totals, digits=1),
            "admission_modes": _count_admission_modes(a_warm),
        }
        warmup_by_arm[arm] = warm_info

        ok_evs = [e for e in a_evs if e.get("outcome") == "OK"]
        total_vals_ms = [
            v * 1000.0 for e in ok_evs if (v := _extract_total_s(e)) is not None
        ]
        ttfb_vals_ms = [
            v * 1000.0 for e in ok_evs if (v := _extract_ttfb_s(e)) is not None
        ]
        tls_vals_ms = [
            v * 1000.0 for e in ok_evs if (v := _extract_tls_s(e)) is not None
        ]

        tor_info = _arm_tor_info(arm, a_evs + a_warm + a_boot, meta)
        exit_ips = _arm_exit_ips(arm, a_evs or a_warm, meta)
        oc = outcome_counts(a_evs)
        tot_summary = summarize_values(total_vals_ms, digits=1)
        ttfb_supported = len(ttfb_vals_ms) > 0
        tls_supported = len(tls_vals_ms) > 0
        ret = retry_summary(a_evs + a_warm + a_boot + a_obs)

        warnings: List[str] = []
        if tot_summary["small_sample_warning"]:
            warnings.append(tot_summary["small_sample_warning"])
        if tor_info["tor_impl_source"] == "operator_declared":
            warnings.append("Tor client implementation declared by the operator, not observed")
        elif not tor_info["tor_impl_verified"] and arm != "direct":
            warnings.append(f"Tor client implementation unverified (tor_impl={tor_info['tor_impl']})")
        if not exit_ips:
            warnings.append("exit IP not observed")
        if oc["missing"] > 0:
            warnings.append(f"{oc['missing']} missing slot(s)")

        selected_slots = (
            int(meta_repeats)
            if isinstance(meta_repeats, int) and meta_repeats > 0
            else oc["scheduled"]
        )
        arm_funnel[arm] = {
            "selected": selected_slots,
            "bootstrapped": boot_info["completed"] if (boot_info["applicable"] and boot_info["attempted"]) else None,
            "bootstrap_applicable": boot_info["applicable"],
            "bootstrap_failed": boot_info["failed"],
            "warmup_attempted": warm_oc["attempted"],
            "warmup_completed": warm_oc["completed"],
            "attempted": oc["attempted"],
            "completed": oc["completed"],
            "failed": oc["failed"],
            "missing": oc["missing"],
        }

        entry: Dict[str, Any] = {
            **tor_info,
            "observed_exit_ips": exit_ips,
            "timing_label": "curl total_s (ms)",
            "outcomes": oc,
            "funnel": arm_funnel[arm],
            "total_ms": tot_summary,
            "ttfb_supported": ttfb_supported,
            "ttfb_ms": summarize_values(ttfb_vals_ms, digits=1) if ttfb_supported else None,
            "tls_supported": tls_supported,
            "tls_ms": summarize_values(tls_vals_ms, digits=1) if tls_supported else None,
            "reuse_modes": _count_field(a_evs, "reuse_mode"),
            "admission_modes": _count_admission_modes(a_evs),
            "retries": ret,
            "warnings": warnings,
        }

        if arm == "shadenet":
            by_mode: Dict[str, Any] = {}
            seen_modes = {_effective_admission_mode(e) for e in a_evs}
            for mode in [*ADMISSION_MODES, *sorted(seen_modes - set(ADMISSION_MODES))]:
                m_evs = [e for e in a_evs if _effective_admission_mode(e) == mode]
                if m_evs:
                    m_vals = [
                        v * 1000.0
                        for e in m_evs
                        if e.get("outcome") == "OK" and (v := _extract_total_s(e)) is not None
                    ]
                    corr_kinds = sorted(
                        {str(e.get("timing_correlation") or "legacy") for e in m_evs}
                    )
                    by_mode[mode] = {
                        "n": len(m_vals),
                        "retry_events": sum(1 for e in m_evs if _has_retries(e)),
                        "ambiguous_events": sum(1 for e in m_evs if _is_ambiguous(e)),
                        "outcomes": outcome_counts(m_evs),
                        "total_ms": summarize_values(m_vals, digits=1),
                        "timing_correlation": corr_kinds,
                    }
            entry["by_admission_mode"] = by_mode
            entry["unverified_admission_mode_ok_count"] = sum(
                1 for e in ok_evs if _effective_admission_mode(e) not in _KNOWN_ADMISSION_MODES
            )
        arm_summaries[arm] = entry

    # Paired differences strictly matched by (block, repeat, call_index)
    def _ms_extractor(ev: Dict[str, Any]) -> Optional[float]:
        s = _extract_total_s(ev)
        return s * 1000.0 if s is not None else None

    paired_deltas_ms: Dict[str, Any] = {}
    pair_specs: List[Tuple[str, str, str, Optional[str]]] = [
        ("tor", "direct", "tor_over_direct_ms", None),
        ("plain_onion", "tor", "plain_onion_over_tor_ms", None),
        ("shadenet", "direct", "shadenet_over_direct_ms", None),
        ("shadenet", "tor", "shadenet_over_tor_ms", None),
        ("shadenet", "plain_onion", "shadenet_over_plain_onion_ms", None),
        ("shadenet", "plain_onion", "shadenet_ticket_over_plain_onion_ms", "ticket_spend"),
    ]

    for arm_a, arm_b, key_name, mode_filter in pair_specs:
        if arm_a not in arm_summaries or arm_b not in arm_summaries:
            continue
        evs_a = scored_by_arm.get(arm_a, [])
        if mode_filter is not None:
            evs_a = [e for e in evs_a if _effective_admission_mode(e) == mode_filter]
            if not evs_a:
                continue
        evs_b = scored_by_arm.get(arm_b, [])
        pair_issues = set()

        def check_pair(a, b):
            family = _tor_impl_family(a.get('tor_impl'))
            if family in ('unknown', 'none') or family != _tor_impl_family(b.get('tor_impl')):
                pair_issues.add('tor_impl_mismatch_or_unverified')
            if (not isinstance(a.get('exit_ip'), str) or a['exit_ip'].strip().lower() in ('', 'unknown')
                    or a['exit_ip'] != b.get('exit_ip')):
                pair_issues.add('exit_ip_unverified')
            if any(e.get('schedule') != 'parallel' for e in (a, b)):
                pair_issues.add('pair_schedule_not_parallel')
            if a.get('admission_mode') != 'ticket_spend' or a.get('timing_correlation') != 'verified':
                pair_issues.add('ticket_spend_timing_unverified')
            states = {a.get('tor_state_mode'), b.get('tor_state_mode')}
            if not states <= {'cold', 'warm'}:
                pair_issues.add('tor_state_unverified')
            elif len(states) == 2:
                pair_issues.add('cold_vs_warm_tor_state')

        pd = paired_differences(evs_a, evs_b, _ms_extractor, digits=1,
                                on_pair=check_pair if mode_filter else None)
        st_a = arm_summaries[arm_a]
        st_b = arm_summaries[arm_b]
        confs = _pair_confounders(
            arm_a,
            arm_b,
            tor_impl_a=st_a["tor_impl"],
            tor_impl_b=st_b["tor_impl"],
            exit_ips_a=st_a["observed_exit_ips"],
            exit_ips_b=st_b["observed_exit_ips"],
            schedule=overall_schedule["schedule"],
            mode_filter_a=mode_filter,
            events_a=evs_a,
            routing_mode=routing_mode,
            extra_confounders=pd.get("confounders") or (),
        )
        scope_notes: List[str] = []
        if mode_filter == 'ticket_spend':
            # Every control was checked on each matched pair, which is stricter than the arm-level
            # list. Scope notes are not controls: they stay disclosed next to the claim.
            scope_notes = [c for c in confs if c in _SCOPE_NOTES]
            confs = sorted(pair_issues)
            if pd['n_pairs'] < MIN_PROTOCOL_ISOLATION_PAIRS:
                confs.append('insufficient verified pairs (n < 20)')
        iso_ok = mode_filter == 'ticket_spend' and not confs
        if pd["n_pairs"] == 0:
            claim_label = "insufficient_pairs"
        elif iso_ok:
            claim_label = "protocol_isolation_supported"
        elif mode_filter and not pair_issues:
            claim_label = "descriptive_paired_difference"
        else:
            claim_label = "confounded_end_to_end_paired_diff"

        paired_deltas_ms[key_name] = {
            "arm_a": arm_a,
            "arm_b": arm_b,
            "mode_filter_a": mode_filter,
            "n_pairs": pd["n_pairs"],
            "n_a_ok": pd["n_a_ok"],
            "n_b_ok": pd["n_b_ok"],
            "unpaired_a": pd["unpaired_a"],
            "unpaired_b": pd["unpaired_b"],
            "unmatched_a": pd["unmatched_a"],
            "unmatched_b": pd["unmatched_b"],
            "unkeyed_a": pd["unkeyed_a"],
            "unkeyed_b": pd["unkeyed_b"],
            "ambiguous_keys": pd["ambiguous_keys"],
            "diff_ms": pd["diff"],
            "confounders": confs,
            "scope_notes": scope_notes,
            "pair_confounder_counts": pd["pair_confounder_counts"],
            "protocol_isolation_supported": iso_ok,
            "claim_label": claim_label,
        }

    # Overall protocol isolation eligibility assessment
    iso_reasons: List[str] = []
    if "plain_onion" not in arm_summaries or "shadenet" not in arm_summaries:
        iso_reasons.append("requires both plain_onion and shadenet arms")
    else:
        ticket_pair = paired_deltas_ms.get("shadenet_ticket_over_plain_onion_ms")
        if not ticket_pair or ticket_pair["n_pairs"] == 0:
            iso_reasons.append("zero matched (block, repeat, call_index) pairs between shadenet and plain_onion")
        if ticket_pair:
            iso_reasons.extend(ticket_pair["confounders"])
        if ticket_pair is None:
            iso_reasons.append("no verified ticket_spend events paired against plain_onion")
    protocol_isolation_supported = len(iso_reasons) == 0

    # Strictly gated layer_deltas_ms: ONLY emit protocol isolation delta when supported
    layer_deltas_ms: Dict[str, Any] = {}
    if protocol_isolation_supported:
        tp = paired_deltas_ms["shadenet_ticket_over_plain_onion_ms"]
        layer_deltas_ms["shadenet_ticket_over_plain_onion_ms"] = {
            "p50_ms": tp["diff_ms"]["p50"],
            "n_pairs": tp["n_pairs"],
            "basis": "paired_by_block_repeat",
            "scope_notes": tp["scope_notes"],
        }

    sh_events = [e for e in events if e.get("arm") == "shadenet"]
    return {
        "suite": "phases",
        "meta": meta,
        "routing_mode": routing_mode,
        "total_events": len(events),
        "quality": _quality(events),
        "schedule": overall_schedule,
        "observed_metadata": _summarize_observed_metadata(meta, scored_events),
        "funnel": arm_funnel,
        "bootstrap": bootstrap_by_arm,
        "warmup_unscored": warmup_by_arm,
        "arms": arm_summaries,
        "paired_deltas_ms": paired_deltas_ms,
        "protocol_isolation": {
            "supported": protocol_isolation_supported,
            "reasons": iso_reasons,
            "scope_notes": (paired_deltas_ms.get("shadenet_ticket_over_plain_onion_ms") or {}).get("scope_notes", []),
        },
        "layer_deltas_ms": layer_deltas_ms,
        "admission_phases": _summarize_admission_phases(sh_events),
    }


def summarize_providers(meta: Dict[str, Any], providers_doc: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "suite": "providers",
        "meta": meta,
        "snapshot": providers_doc,
    }


# ---------------------------------------------------------------------------
# Terminal output
# ---------------------------------------------------------------------------

def _fmt_stability_short(stab: Dict[str, Any]) -> str:
    if not stab:
        return "-"
    s = stab.get("stable", 0)
    r = stab.get("rotated", 0)
    ins = stab.get("insufficient_checks", 0)
    u = stab.get("untested", 0)
    parts = [f"{s} stable", f"{r} rotated"]
    if ins:
        parts.append(f"{ins} <2chk")
    if u:
        parts.append(f"{u} untested")
    rate = stab.get("check_match_rate")
    chk_denom = stab.get("checks_with_known_matches")
    if chk_denom is None:
        chk_denom = stab.get("checks_total", 0)
    chk_m = stab.get("checks_matched", 0)
    out = " / ".join(parts)
    if rate is not None and chk_denom > 0:
        out += f" ({chk_m}/{chk_denom} chk {rate*100:.0f}%)"
    return out


def _fmt_rel_summary_short(rel: Dict[str, Any]) -> str:
    if not rel:
        return "-"
    by_basis = rel.get("by_basis") or {}
    if len(by_basis) > 1:
        parts = []
        for basis, rec in sorted(by_basis.items()):
            if rec.get("checks"):
                parts.append(f"{basis}:{rec['ok']}/{rec['checks']}")
        return "; ".join(parts) or "-"
    if rel.get("checks"):
        basis = rel.get("measurement_basis") or "unknown"
        return f"{rel['ok']}/{rel['checks']} [{basis}]"
    return "-"


def format_terminal_report(summary: Dict[str, Any]) -> str:
    suite = summary.get("suite")
    lines: List[str] = []
    meta = summary.get("meta") or {}
    lines.append(f"shadebench report | suite={suite} | created={meta.get('created_at', '-')}")
    if meta.get("target"):
        lines.append(f"target={meta['target']}  shadenet={meta.get('shadenet_version') or '-'}")
    lines.extend(_notices(summary))
    lines.append("=" * 108)

    if suite == "dataplane":
        sched = (summary.get("schedule") or {}).get("schedule", "unverified")
        routing = summary.get("routing_mode") or "unknown"
        lines.append(
            f"Selected {summary.get('selection_unit', 'node')}s: {summary.get('selected_nodes', 0)} | Routing: {routing} | Schedule: {sched}"
        )
        agg_unit = summary.get("aggregation_unit", "exit")
        lines.append(
            f"Aggregation: per-{agg_unit} median first, then the median across {agg_unit}s, for every arm "
            "(p95 requires n>=20, p99 requires n>=100)."
        )
        lines.append(
            "Non-OK outcomes, MISSING slots, and OBSERVATION windows are never folded into latency or goodput.\n"
        )

        # Explicit lifecycle funnel
        funnel = summary.get("funnel") or {}
        if funnel:
            unit_title = summary.get("selection_unit", "node").capitalize() + "s"
            lines.append(f"[Run Funnel by Arm ({unit_title} & Scored Attempts)]")
            lines.append(
                f"  {'Arm':<12s} {'Tor Impl':<16s} {unit_title + ' Sel/Boot/Att/OK/Fail':<28s} "
                f"{'Scored Att/OK/Fail/Miss':<26s} {'Retries':<14s}"
            )
            for arm, fn in funnel.items():
                nd = fn["nodes"]
                boot_s = str(nd["bootstrapped"]) if nd["bootstrapped"] is not None else "n/a"
                node_str = f"{nd['selected']}/{boot_s}/{nd['attempted']}/{nd['completed']}/{nd['failed']}"
                sc = fn["scored_attempts"]
                att_str = f"{sc['attempted']}/{sc['completed']}/{sc['failed']}/{sc['missing']}"
                ti_s = str(fn["tor_impl"])
                state_s = _fmt_tor_state(fn)
                if state_s:
                    ti_s = f"{ti_s} ({state_s})"
                lines.append(
                    f"  {arm:<12s} {ti_s:<16s} {node_str:<28s} "
                    f"{att_str:<26s} {_fmt_retries_short(fn['retries']):<14s}"
                )
            lines.append("")

        exits = summary.get("observed_exits")
        if exits:
            lines.append(
                f"[Observed Exits (diagnostic only)]  {exits['distinct_count']} distinct | scored OK ShadeNet "
                f"requests: {exits['attributed_ok']} attributed, {exits['ambiguous_ok']} ambiguous, "
                f"{exits['unattributed_ok']} unattributed, {exits['total_ok']} total\n"
            )

        for wl_key, wl in (summary.get("workloads") or {}).items():
            wl_sched = (wl.get("schedule") or {}).get("schedule", "unverified")
            lines.append(
                f"[{wl['title']}]  {wl['description']}  (timing={wl['timing_label']}, schedule={wl_sched})"
            )
            show_ttfb = any(st.get("ttfb_supported") for st in (wl.get("arms") or {}).values())
            show_p99 = any(
                (st.get("latency_s_fleet") or {}).get("p99_supported")
                or (st.get("latency_s_pooled") or {}).get("p99_supported")
                for st in (wl.get("arms") or {}).values()
            )
            show_ret = any(
                (st.get("retries") or {}).get("supported")
                for st in (wl.get("arms") or {}).values()
            )
            show_xfer = wl["kind"] == "dl" and any(
                (st.get("transfer_down_mbps_fleet") or {}).get("p50") is not None
                for st in (wl.get("arms") or {}).values()
            )
            hdr = f"  {'Arm':<12s} {'Outcomes':<24s} {'n_bl' if agg_unit == 'block' else 'n_ex':>4s} {'p50':>9s} {'p95':>9s}"
            if show_p99:
                hdr += f" {'p99':>9s}"
            hdr += f" {'Min..Max':>17s}"
            if show_ttfb:
                hdr += f" {'TTFB p50':>10s}"
            if wl["kind"] == "dl":
                hdr += f" {'DL Goodput':>13s}"
                if show_xfer:
                    hdr += f" {'post-TTFB xfer':>14s}"
            elif wl["kind"] == "ul":
                hdr += f" {'UL Goodput':>13s}"
            elif wl["kind"] == "fanout":
                hdr += f" {'Agg Goodput':>13s}"
            if show_ret:
                hdr += f" {'Retries':>13s}"
            lines.append(hdr)

            for arm, st in (wl.get("arms") or {}).items():
                fl = st["latency_s_fleet"]
                mm = f"{_fmt_ms(fl['min'])}..{_fmt_ms(fl['max'])}" if fl["n"] else "-"
                p95_s = _fmt_ms(fl["p95"]) if fl.get("p95_supported") else "-"
                row = (
                    f"  {arm:<12s} {_fmt_outcomes_short(st['outcomes']):<24s} "
                    f"{fl['n']:>4d} {_fmt_ms(fl['p50']):>9s} {p95_s:>9s}"
                )
                if show_p99:
                    pl = st.get("latency_s_pooled") or {}
                    if fl.get("p99_supported"):
                        p99_s = _fmt_ms(fl["p99"])
                    elif pl.get("p99_supported"):
                        p99_s = _fmt_ms(pl["p99"]) + "*"
                    else:
                        p99_s = "-"
                    row += f" {p99_s:>9s}"
                row += f" {mm:>17s}"
                if show_ttfb:
                    t_p50 = (st.get("ttfb_s_fleet") or {}).get("p50") if st.get("ttfb_supported") else None
                    row += f" {_fmt_ms(t_p50):>10s}"
                if wl["kind"] in ("dl", "fanout"):
                    rate = (st.get("down_mbps_fleet") or {}).get("p50")
                    row += f" {_fmt_num(rate, 'Mbit/s'):>13s}"
                    if show_xfer:
                        xrate = (st.get("transfer_down_mbps_fleet") or {}).get("p50")
                        row += f" {_fmt_num(xrate, 'Mbit/s'):>14s}"
                elif wl["kind"] == "ul":
                    rate = (st.get("up_mbps_fleet") or {}).get("p50")
                    row += f" {_fmt_num(rate, 'Mbit/s'):>13s}"
                if show_ret:
                    row += f" {_fmt_retries_short(st.get('retries') or {}):>13s}"
                lines.append(row)
                if st.get("transfer_excluded_count"):
                    lines.append(
                        f"    post-TTFB transfer rate ({arm}): {st['transfer_excluded_count']} OK download(s) excluded ("
                        + ", ".join(f"{k}={v}" for k, v in st["transfer_excluded_reasons"].items()) + ")"
                    )
                by_adm = st.get("by_admission_mode") or {}
                if _has_known_admission(by_adm):
                    for mode, mst in by_adm.items():
                        if mst.get("n", 0) > 0:
                            mfl = mst["latency_s_fleet"]
                            mp95 = _fmt_ms(mfl["p95"]) if mfl.get("p95_supported") else "-"
                            lines.append(
                                f"    |- admission={mode:<20s} (n={mst['n']:<3d}) "
                                f"p50={_fmt_ms(mfl['p50']):>9s} p95={mp95:>9s}{_fmt_mode_flags(mst)}"
                            )
                if st.get("warnings"):
                    lines.append(f"    ! warnings ({arm}): " + "; ".join(st["warnings"]))

            pdiffs = wl.get("paired_diffs_s") or {}
            if pdiffs:
                lines.append("  Paired diffs by (block, repeat):")
                for pk, pd in pdiffs.items():
                    fd = pd["fleet_diff"]
                    if pd["n_pairs"] == 0:
                        lines.append(f"    {pk}: n_pairs=0 (unpaired)")
                    else:
                        p50_ms = fd["p50"] * 1000.0 if fd["p50"] is not None else None
                        conf_s = f" | confounders={','.join(pd['confounders'])}" if pd.get("confounders") else ""
                        lines.append(
                            f"    {pk}: fleet p50={_fmt_signed_ms(p50_ms)} "
                            f"(n_pairs={pd['n_pairs']}, n_{agg_unit}s={pd['n_nodes_paired']}){conf_s}"
                        )
            lines.append("")

        ap = summary.get("admission_phases") or {}
        if ap.get("client_ms"):
            lines.append("[Correlated Client Admission Phases (ms p50)]")
            for kind, m in ap["client_ms"].items():
                parts = [f"{k}={v['p50']}ms (n={v['n']})" for k, v in m.items() if v.get("p50") is not None]
                lines.append(f"  {kind:<10s}: " + ", ".join(parts))
            lines.append("")
        if ap.get("uncorrelated_window_client_ms"):
            lines.append("[Client Log-Window Admission Observations (UNCORRELATED to individual requests, ms p50)]")
            for kind, m in ap["uncorrelated_window_client_ms"].items():
                parts = [f"{k}={v['p50']}ms (n={v['n']})" for k, v in m.items() if v.get("p50") is not None]
                lines.append(f"  {kind:<10s}: " + ", ".join(parts))
            lines.append("")

    elif suite == "phases":
        sched = (summary.get("schedule") or {}).get("schedule", "unverified")
        iso = summary.get("protocol_isolation") or {}
        lines.append(f"Schedule: {sched} | Protocol isolation supported: {bool(iso.get('supported'))}")
        if not iso.get("supported") and iso.get("reasons"):
            lines.append("Protocol isolation suppressed: " + "; ".join(iso["reasons"]))
        if iso.get("scope_notes"):
            lines.append("Protocol isolation scope: " + "; ".join(iso["scope_notes"]))
        states = [f"{a}={s}" for a, st in (summary.get("arms") or {}).items() if (s := _fmt_tor_state(st))]
        if states:
            lines.append("Tor state: " + "; ".join(states))
        lines.append("")

        show_ttfb = any(st.get("ttfb_supported") for st in (summary.get("arms") or {}).values())
        show_p99 = any(
            (st.get("total_ms") or {}).get("p99_supported")
            for st in (summary.get("arms") or {}).values()
        )
        show_ret = any(
            (st.get("retries") or {}).get("supported")
            for st in (summary.get("arms") or {}).values()
        )
        hdr = f"  {'Arm':<13s} {'Tor Impl':<17s} {'Sel/Att/OK/Fail/Ms':<20s} {'p50':>9s} {'p95':>9s}"
        if show_p99:
            hdr += f" {'p99':>9s}"
        hdr += f" {'Min..Max':>17s}"
        if show_ttfb:
            hdr += f" {'TTFB p50':>10s}"
        if show_ret:
            hdr += f" {'Retries':>13s}"
        lines.append(hdr)

        for arm, st in (summary.get("arms") or {}).items():
            tm = st["total_ms"]
            fn = st["funnel"]
            funnel_s = f"{fn['selected']}/{fn['attempted']}/{fn['completed']}/{fn['failed']}/{fn['missing']}"
            mm = f"{tm['min']:.0f}..{tm['max']:.0f}ms" if tm["n"] else "-"
            p95_s = _fmt_num(tm["p95"], "ms", 1) if tm.get("p95_supported") else "-"
            row = (
                f"  {arm:<13s} {str(st.get('tor_impl') or 'unknown'):<17s} "
                f"{funnel_s:<20s} {_fmt_num(tm['p50'], 'ms', 1):>9s} {p95_s:>9s}"
            )
            if show_p99:
                p99_s = _fmt_num(tm["p99"], "ms", 1) if tm.get("p99_supported") else "-"
                row += f" {p99_s:>9s}"
            row += f" {mm:>17s}"
            if show_ttfb:
                tp = (st.get("ttfb_ms") or {}).get("p50") if st.get("ttfb_supported") else None
                row += f" {_fmt_num(tp, 'ms', 1):>10s}"
            if show_ret:
                row += f" {_fmt_retries_short(st.get('retries') or {}):>13s}"
            lines.append(row)
            for mode, mst in (st.get("by_admission_mode") or {}).items():
                mtm = mst["total_ms"]
                mp95 = _fmt_num(mtm["p95"], "ms", 1) if mtm.get("p95_supported") else "-"
                lines.append(
                    f"    |- admission={mode:<14s} (n={mst['n']:<2d})           "
                    f"{_fmt_num(mtm['p50'], 'ms', 1):>9s} {mp95:>9s}{_fmt_mode_flags(mst)}"
                )
            if st.get("warnings"):
                lines.append(f"    ! warnings ({arm}): " + "; ".join(st["warnings"]))

        pdeltas = summary.get("paired_deltas_ms") or {}
        if pdeltas:
            lines.append("\n[Paired Arm Differences by (block, repeat)]")
            for k, pd in pdeltas.items():
                dm = pd["diff_ms"]
                if pd["n_pairs"] == 0:
                    lines.append(f"  {k:<38s}: n_pairs=0 (unpaired; suppressed)")
                else:
                    conf_s = f" | confounders={','.join(pd['confounders'])}" if pd.get("confounders") else ""
                    if pd.get("scope_notes"):
                        conf_s += f" | scope={','.join(pd['scope_notes'])}"
                    lines.append(
                        f"  {k:<38s}: p50={_fmt_signed_ms(dm['p50'])} (n={pd['n_pairs']}, "
                        f"status={pd['claim_label']}){conf_s}"
                    )

        ap = summary.get("admission_phases") or {}
        if ap.get("client_ms"):
            lines.append("\n[Correlated Client Admission Phases (ms p50)]")
            for kind, m in ap["client_ms"].items():
                parts = [f"{k}={v['p50']}ms (n={v['n']})" for k, v in m.items() if v.get("p50") is not None]
                lines.append(f"  {kind:<10s}: " + ", ".join(parts))
        if ap.get("uncorrelated_window_client_ms"):
            lines.append("\n[Client Log-Window Admission Observations (UNCORRELATED, ms p50)]")
            for kind, m in ap["uncorrelated_window_client_ms"].items():
                parts = [f"{k}={v['p50']}ms (n={v['n']})" for k, v in m.items() if v.get("p50") is not None]
                lines.append(f"  {kind:<10s}: " + ", ".join(parts))
        if ap.get("node_echo_ms"):
            lines.append("\n[Correlated Node Timing Echo Phases (ms p50)]")
            for path, m in ap["node_echo_ms"].items():
                parts = [f"{k}={v['p50']}ms (n={v['n']})" for k, v in m.items() if v.get("p50") is not None]
                lines.append(f"  {path:<10s}: " + ", ".join(parts))
        if ap.get("uncorrelated_window_node_echo_ms"):
            lines.append("\n[Node Timing Echo Log-Window Observations (UNCORRELATED, ms p50)]")
            for path, m in ap["uncorrelated_window_node_echo_ms"].items():
                parts = [f"{k}={v['p50']}ms (n={v['n']})" for k, v in m.items() if v.get("p50") is not None]
                lines.append(f"  {path:<10s}: " + ", ".join(parts))

    elif suite == "providers":
        snap = summary.get("snapshot") or {}
        lines.append(_snapshot_title(snap))
        lines.append(
            f"Providers: {snap.get('provider_count', 0)} total "
            f"({snap.get('measured_provider_count', 0)} measured) | "
            f"anonymized={snap.get('anonymized')} | policy={snap.get('export_policy', '-')} | "
            f"labels={snap.get('label_mode', '-')}"
        )
        lines.append(
            "Direct-proxy speed, ShadeNet-tunnel speed, and distinct reliability bases are NEVER mixed.\n"
        )
        lines.append(
            f"  {'Label':<18s} {'Nodes':>5s} {'$/IP':>10s} {'Direct s':>9s} {'Direct Mb':>10s} "
            f"{'Shade 1st':>10s} {'Shade Wrm':>10s} {'Reliability [basis]':<24s} {'Exit IP Stability'}"
        )
        for p in snap.get("providers") or []:
            if not p.get("measured") and p.get("nodes_held", 0) == 0:
                continue
            cost = p.get("cost_usd_per_ip_mo") or {}
            if cost.get("min") is not None:
                c_s = (
                    f"${cost['min']:.2f}"
                    if cost["min"] == cost["max"]
                    else f"${cost['min']:.2f}-{cost['max']:.2f}"
                )
            elif cost.get("band"):
                c_s = str(cost["band"])
            else:
                c_s = "-"
            sd = p.get("speed_direct") or {}
            ss = p.get("speed_shadenet") or {}
            rel = p.get("reliability") or {}
            stab_s = _fmt_stability_short(rel.get("exit_ip_stability") or {})
            lines.append(
                f"  {p['label']:<18s} {p['nodes_held']:>5d} {c_s:>10s} "
                f"{_fmt_num((sd.get('small_fetch_s') or {}).get('median'), 's'):>9s} "
                f"{_fmt_num((sd.get('download_mbit') or {}).get('median'), 'Mb', 1):>10s} "
                f"{_fmt_num((ss.get('tunnel_first_s') or {}).get('median'), 's', 1):>10s} "
                f"{_fmt_num((ss.get('tunnel_warm_s') or {}).get('median'), 's'):>10s} "
                f"{_fmt_rel_summary_short(rel):<24s} {stab_s}"
            )

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Static self-contained HTML report renderer (zero external deps / CDNs)
# ---------------------------------------------------------------------------

_HTML_CSS = """
:root {
  --understory: #07100c;
  --lichen: #e3e9dd;
  --muted: #a3ab9f;
  --leaf: #93a486;
  --pulse: #e2be67;
  --rust: #d98a6c;
  --line: rgba(147, 164, 134, 0.20);
  --line-strong: rgba(147, 164, 134, 0.32);
  --display: Optima, Candara, "Noto Sans", "Avenir Next", sans-serif;
  --sans: "Avenir Next", Avenir, "Helvetica Neue", Helvetica, Arial, sans-serif;
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
}
*, *::before, *::after { box-sizing: border-box; }
html { color: var(--lichen); background: var(--understory); text-rendering: optimizeLegibility; }
body {
  min-height: 100vh; margin: 0; font: 16px/1.55 var(--sans);
  background: radial-gradient(circle at 78% 18%, rgba(83, 107, 84, 0.10), transparent 29rem), var(--understory);
}
::selection { color: var(--understory); background: var(--pulse); }
:focus-visible { outline: 2px solid var(--pulse); outline-offset: 4px; }
.page { width: min(74rem, calc(100vw - 3rem)); margin: 0 auto; padding: 3rem 0 5rem; }
.kicker { margin: 0 0 1.1rem; color: var(--muted); font-size: .86rem; }
h1 {
  max-width: 22ch; margin: 0 0 1rem; font: 400 clamp(2.1rem, 5vw, 3.6rem)/1.05 var(--display);
  letter-spacing: -.03em; text-wrap: balance;
}
.lede { max-width: 46rem; margin: 0 0 2.25rem; color: var(--muted); }
h2 { margin: 0; font: 400 1.5rem/1.2 var(--display); letter-spacing: -.02em; }
h3 { margin: 0; font-size: 1rem; font-weight: 600; }
section.block { margin-top: 3.5rem; }
.lede, .desc, .note, .caveats li { text-wrap: pretty; }
.desc, .note { max-width: 50rem; margin: .5rem 0 0; color: var(--muted); font-size: .9rem; }
.note strong { color: var(--lichen); font-weight: 600; }
.alert {
  margin: 0 0 2rem; padding: .9rem 0 .9rem 1.1rem; border-left: 2px solid var(--rust);
  color: var(--rust); overflow-wrap: anywhere;
}
.stats { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); border: 1px solid rgba(147,164,134,.28); border-radius: .45rem; }
.stats.four { grid-template-columns: repeat(4, minmax(0, 1fr)); }
.stat { padding: 1.3rem 1.4rem; }
.stat + .stat { border-left: 1px solid rgba(147,164,134,.28); }
.stat p { margin: .1rem 0 .8rem; color: var(--muted); font-size: .84rem; }
.stat dl { margin: 0; }
.row { display: flex; justify-content: space-between; align-items: baseline; gap: .8rem; padding: .5rem 0; border-top: 1px solid var(--line); }
.row dt { color: var(--muted); font-size: .92rem; }
.row dd { margin: 0; font-size: 1.12rem; font-variant-numeric: tabular-nums; white-space: nowrap; }
.row small { color: var(--muted); font-size: .78rem; }
.stats.four .row dd { font-size: 1rem; }
.shadenet dt, .shadenet dd, td.gold, .shadenet .key { color: var(--pulse); }
.scroll { margin-top: 1.2rem; overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: .92rem; }
th, td { padding: .72rem 1.1rem .72rem 0; border-bottom: 1px solid var(--line); text-align: left; vertical-align: top; }
th:last-child, td:last-child { padding-right: 0; }
thead th { color: var(--muted); font-size: .8rem; font-weight: 400; vertical-align: bottom; border-color: var(--line-strong); }
thead tr.groups th { padding-bottom: .2rem; border-bottom: 0; color: var(--lichen); font-size: .86rem; }
tbody th { font-weight: 600; }
.num { text-align: right; font-family: var(--mono); font-size: .88rem; font-variant-numeric: tabular-nums; white-space: nowrap; }
thead th.num { font-family: var(--sans); font-size: .8rem; }
.num + th:not(.num), .num + td:not(.num) { padding-left: 1.2rem; }
th.split, td.split { border-left: 1px solid var(--line-strong); padding-left: 1.1rem; }
.sub { display: block; margin-top: .1rem; color: var(--muted); font: 400 .78rem/1.45 var(--sans); }
.code { color: var(--muted); font-family: var(--mono); font-size: .78rem; overflow-wrap: anywhere; }
.warn { color: var(--rust); }
.matrix td, .matrix tbody th { padding-top: .55rem; padding-bottom: .55rem; }
.matrix tbody th { width: 17%; font-weight: 400; }
.pct { display: inline-block; min-width: 3.1rem; font: 600 1.02rem/1.4 var(--mono); font-variant-numeric: tabular-nums; }
.cnt { color: var(--muted); font: .8rem/1.4 var(--mono); font-variant-numeric: tabular-nums; }
.tag { display: block; color: var(--muted); font-size: .78rem; line-height: 1.4; }
.hi .pct { color: var(--lichen); }
.mid .pct { color: var(--leaf); }
.lo .pct { color: var(--rust); }
.caveats { max-width: 50rem; margin: .8rem 0 0; padding: 0; list-style: none; color: var(--muted); font-size: .9rem; }
.caveats li { padding: .6rem 0; border-top: 1px solid var(--line); }
.files { margin: 1rem 0 0; }
a { color: inherit; text-decoration: underline; text-decoration-color: var(--pulse); text-underline-offset: .2em; }
a:hover { color: var(--pulse); }
.files a { display: inline-block; margin: 0 1.5rem .4rem 0; }
.run { margin: .8rem 0 0; color: var(--muted); font-size: .84rem; overflow-wrap: anywhere; }
@media (max-width: 1000px) {
  .stats.four { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .stats.four .stat:nth-child(3) { border-left: 0; }
  .stats.four .stat:nth-child(n+3) { border-top: 1px solid rgba(147,164,134,.28); }
}
@media (max-width: 720px) {
  .stats, .stats.four { grid-template-columns: minmax(0, 1fr); }
  .stat + .stat { border-left: 0; border-top: 1px solid rgba(147,164,134,.28); }
  .scroll table { min-width: 44rem; }
}
"""

_SITE_NAMES = {
    "bestbuy": "Best Buy",
    "chatgpt": "ChatGPT",
    "linkedin": "LinkedIn",
    "nytimes": "NYTimes",
    "stackoverflow": "Stack Overflow",
    "youtube": "YouTube",
}
_CLASS_NAMES = {"isp": "ISP"}
# Per-provider rows stay readable in a summary cell up to this many providers.
_MAX_STRIP_ROWS = 5


def _esc(val: Any) -> str:
    return html.escape(str(val))


def _arm_label(arm: str) -> str:
    return ARM_LABELS.get(arm, arm)


def _arm_cls(arm: str) -> str:
    return "shadenet" if arm == "shadenet" else ""


def _plural(n: int, word: str) -> str:
    return f"{n} {word}" if n == 1 else f"{n} {word}s"


def _join_names(names: Sequence[str]) -> str:
    names = list(names)
    if len(names) < 2:
        return "".join(names)
    return ", ".join(names[:-1]) + " and " + names[-1]


def _fmt_when(ts: Any) -> str:
    s = str(ts or "")
    if len(s) >= 16 and s[10] == "T" and s.endswith("Z"):
        return f"{s[:10]} {s[11:16]} UTC"
    return s or "unknown time"


def _fmt_span(vals: Sequence[float], unit: str, digits: int = 2) -> str:
    if not vals:
        return "-"
    lo, hi = f"{min(vals):.{digits}f}", f"{max(vals):.{digits}f}"
    return f"{lo} {unit}" if lo == hi else f"{lo} to {hi} {unit}"


def _fmt_ms_range(st: Dict[str, Any]) -> str:
    if not st.get("n"):
        return "-"
    lo, hi = _fmt_ms(st["min"]), _fmt_ms(st["max"])
    if lo == hi:
        return lo
    lo_v, lo_u = lo.split(" ")
    return f"{lo_v} to {hi}" if hi.endswith(" " + lo_u) else f"{lo} to {hi}"


def _td(val: Any, sub: str = "", cls: str = "num") -> str:
    sub_html = f'<span class="sub">{_esc(sub)}</span>' if sub else ""
    return f'<td class="{cls}">{_esc(val)}{sub_html}</td>'


def _table(head: str, body: str, cls: str = "") -> str:
    return f'<div class="scroll"><table class="{cls}"><thead>{head}</thead>{body}</table></div>'


def _section(title: str, desc: str, *content: str) -> str:
    desc_html = f'<p class="desc">{_esc(desc)}</p>' if desc else ""
    return f'<section class="block"><h2>{_esc(title)}</h2>{desc_html}{"".join(content)}</section>'


def _strip(cells: Sequence[Tuple[str, str, List[Tuple[str, str, str, str]]]]) -> str:
    """Hairline summary strip. Each cell is (title, note, [(label, value, small, css_class)])."""
    out = []
    for title, note, rows in cells:
        rows_html = "".join(
            f'<div class="row {cls}"><dt>{_esc(label)}</dt><dd>{_esc(value)}'
            + (f" <small>{_esc(small)}</small>" if small else "")
            + "</dd></div>"
            for label, value, small, cls in rows
        )
        out.append(f'<div class="stat"><h3>{_esc(title)}</h3><p>{_esc(note)}</p><dl>{rows_html}</dl></div>')
    return f'<div class="stats{" four" if len(cells) == 4 else ""}">{"".join(out)}</div>'


def _fmt_modes(st: Dict[str, Any]) -> str:
    def show(counts: Dict[str, int]) -> str:
        items = [(k.replace("_", " "), v) for k, v in sorted(counts.items()) if k != "not_applicable"]
        if len(items) == 1:
            return items[0][0]
        return ", ".join(f"{k} {v}" for k, v in items)

    parts = [show(st.get("reuse_modes") or {}), show(st.get("admission_modes") or {})]
    return "; ".join(p for p in parts if p) or "-"


def _outcome_cell(oc: Dict[str, Any]) -> str:
    ok, total = oc.get("completed", oc.get("ok", 0)), oc.get("total", 0)
    problems = [f"{n} {k}" for k, n in (oc.get("counts") or {}).items() if k != "OK" and n]
    sub = f'<span class="sub warn">{_esc(", ".join(problems))}</span>' if problems else ""
    return f'<td class="num">{ok}/{total}{sub}</td>'


def _sample_note(samples: Sequence[Dict[str, Any]], unit: str, attempts: Sequence[int] = ()) -> str:
    """One run-level note standing in for the same sample-size warning on every row."""
    small = [s["n"] for s in samples if 0 < s.get("n", 0) < MIN_N_P95]
    if not small:
        return ""
    lo, hi = min(small), max(small)
    span = _plural(lo, unit) if lo == hi else f"{lo} to {hi} {unit}s"
    if len(small) == len(samples):
        scope = "Every row covers"
    else:
        scope = f"{len(small)} of {len(samples)} rows {'covers' if len(small) == 1 else 'cover'}"
    if attempts:
        a_lo, a_hi = min(attempts), max(attempts)
        span += ", with " + (_plural(a_lo, "attempt") if a_lo == a_hi else f"{a_lo} to {a_hi} attempts")
    unstable = f" Medians from fewer than {MIN_N_SMALL_SAMPLE} are unstable." if lo < MIN_N_SMALL_SAMPLE else ""
    return (
        f'<p class="note"><strong>Small sample.</strong> {scope} {span}.{unstable} '
        f"p95 is shown from {MIN_N_P95} {unit}s and p99 from {MIN_N_P99}.</p>"
    )


def _is_sample_warning(text: str) -> bool:
    return "small sample (n=" in text


def _render_admission_blocks_html(ap: Dict[str, Any]) -> List[str]:
    parts: List[str] = []
    window = (
        "Uncorrelated: read from client log windows, not matched one to one with HTTP requests. Milliseconds."
    )
    sections = [
        (
            "Client admission phases",
            "Correlated to individual requests. Milliseconds.",
            ap.get("client_ms") or {},
        ),
        (
            "Node timing echo",
            "Node-side phases, correlated to individual requests. Milliseconds.",
            ap.get("node_echo_ms") or {},
        ),
        ("Client admission, log windows", window, ap.get("uncorrelated_window_client_ms") or {}),
        ("Node timing echo, log windows", window, ap.get("uncorrelated_window_node_echo_ms") or {}),
    ]
    for title, desc, block in sections:
        if not block:
            continue
        rows = []
        for kind, metrics in block.items():
            for k, v in metrics.items():
                rows.append(
                    f'<tr><th>{_esc(kind.replace("_", " "))}</th><td class="code">{_esc(k)}</td>'
                    + _td(v["n"])
                    + _td(_fmt_num(v["p50"], "", 1))
                    + _td(_fmt_num(v["p95"], "", 1) if v.get("p95_supported") else "-")
                    + _td(_fmt_num(v["p99"], "", 1) if v.get("p99_supported") else "-")
                    + "</tr>"
                )
        head = (
            '<tr><th>Path</th><th>Phase</th><th class="num">n</th><th class="num">Median</th>'
            '<th class="num">p95 (n&ge;20)</th><th class="num">p99 (n&ge;100)</th></tr>'
        )
        parts.append(_section(title, desc, _table(head, f'<tbody>{"".join(rows)}</tbody>')))
    return parts


def _render_paired_html(rows: Sequence[Tuple[str, Dict[str, Any], Optional[float], str]]) -> str:
    """Rows are (context, pair, median_diff_ms, claim)."""
    body = []
    for context, pd, diff_ms, claim in rows:
        name = f'{_arm_label(pd["arm_a"])} minus {_arm_label(pd["arm_b"])}'
        mode = pd.get("mode_filter_a")
        sub = context or (f'{mode.replace("_", " ")} only' if mode else "")
        confs = ", ".join(pd.get("confounders") or []) or "none"
        if pd.get("scope_notes"):
            confs += "; scope: " + ", ".join(pd["scope_notes"])
        claim_html = f'<td class="code">{_esc(claim)}</td>' if claim else ""
        body.append(
            f'<tr><th>{_esc(name)}<span class="sub">{_esc(sub)}</span></th>'
            + _td(_fmt_signed_ms(diff_ms))
            + _td(pd["n_pairs"])
            + claim_html
            + f'<td class="code">{_esc(confs)}</td></tr>'
        )
    claim_th = "<th>Claim status</th>" if any(r[3] for r in rows) else ""
    head = (
        '<tr><th>Comparison</th><th class="num">Median difference</th><th class="num">Pairs</th>'
        f"{claim_th}<th>Confounders</th></tr>"
    )
    return _section(
        "Paired differences",
        "Matched by block, repeat and call. Unpaired attempts are never subtracted.",
        _table(head, f'<tbody>{"".join(body)}</tbody>'),
    )


def _goodput(st: Dict[str, Any]) -> Optional[float]:
    return (st.get("down_mbps_fleet") or st.get("up_mbps_fleet") or {}).get("p50")


def _dataplane_strip(summary: Dict[str, Any], arms: Sequence[str]) -> str:
    """Latency, throughput and reliability at a glance."""
    workloads = summary.get("workloads") or {}
    totals = {a: summary["funnel"][a]["scored_attempts"] for a in arms}
    lat_keys = [k for k in ("fresh_10k", "keepalive_10k_first", "keepalive_10k_reuse") if k in workloads]
    dl_keys = [k for k in ("dl_10m", "dl_1m", "dl_100k") if k in workloads]
    ul_keys = [k for k in ("ul_1m", "ul_450k") if k in workloads]
    cells = []

    def median_time(st: Dict[str, Any]) -> str:
        return _fmt_ms(st["latency_s_fleet"].get("p50"))

    def median_rate(st: Dict[str, Any]) -> str:
        return _fmt_num(_goodput(st), "Mbit/s", 1)

    def done(oc: Dict[str, Any]) -> str:
        return f'{oc.get("completed", 0)}/{oc.get("total", 0)}'

    if len(arms) == 1:
        arm = arms[0]
        names = {
            "fresh_10k": "New connection",
            "keepalive_10k_first": "Keep-alive, first call",
            "keepalive_10k_reuse": "Keep-alive, reused",
            "fanout_4x100k": "4 parallel 100 KB",
        }

        def wl_rows(keys: Sequence[str], fmt: Any) -> List[Tuple[str, str, str, str]]:
            return [
                (names.get(k, workloads[k]["title"]), fmt(workloads[k]["arms"][arm]), "", _arm_cls(arm))
                for k in keys
                if arm in workloads[k]["arms"]
            ]

        fan = ["fanout_4x100k"] if "fanout_4x100k" in workloads else []
        lat_rows = wl_rows(lat_keys, median_time)
        thr_rows = wl_rows(dl_keys[:1] + ul_keys[:1] + fan, median_rate)
        if lat_rows:
            cells.append(("Latency", "Median time for a 10 KB request", lat_rows))
        if thr_rows:
            cells.append(("Throughput", "Median payload rate, setup time included", thr_rows))
        q = summary.get("quality") or {}
        cells.append((
            "Reliability",
            "Scored attempts and download checks",
            [
                ("Completed", done(totals[arm]), "", _arm_cls(arm)),
                ("Content hash verified", str(q.get("content_verified", 0)), "", ""),
                ("Length checked only", str(q.get("length_only", 0)), "", ""),
            ],
        ))
        return _strip(cells)

    def arm_rows(key: str, fmt: Any) -> List[Tuple[str, str, str, str]]:
        found = [(a, workloads[key]["arms"][a]) for a in arms if a in workloads[key]["arms"]]
        return [(_arm_label(a), fmt(st), done(st["outcomes"]), _arm_cls(a)) for a, st in found]

    if lat_keys:
        cells.append(("Latency", f'{workloads[lat_keys[0]]["title"]}, median', arm_rows(lat_keys[0], median_time)))
    if dl_keys or ul_keys:
        key = (dl_keys or ul_keys)[0]
        cells.append(("Throughput", f'{workloads[key]["title"]}, median', arm_rows(key, median_rate)))
    cells.append((
        "Reliability",
        "Scored attempts completed, all workloads",
        [(_arm_label(a), done(totals[a]), "", _arm_cls(a)) for a in arms],
    ))
    return _strip(cells)


def _workloads_section(workloads: Dict[str, Any], single_arm: bool, unit: str = "exit") -> str:
    """One table for every workload; repeated sample-size warnings become one note."""
    stats = [st for w in workloads.values() for st in w["arms"].values()]
    fleets = [st["latency_s_fleet"] for st in stats]
    one_node = all(f["n"] <= 1 for f in fleets)
    show_p95 = any(f.get("p95_supported") for f in fleets)
    show_p99 = any(
        st["latency_s_fleet"].get("p99_supported") or st["latency_s_pooled"].get("p99_supported") for st in stats
    )
    show_ttfb = any(st.get("ttfb_supported") for st in stats)
    show_ret = any((st.get("retries") or {}).get("supported") for st in stats)
    bodies = []
    for wl in workloads.values():
        trs = []
        for i, (arm, st) in enumerate(wl["arms"].items()):
            fl, pl = st["latency_s_fleet"], st["latency_s_pooled"]
            tds = []
            if i == 0:
                tds.append(
                    f'<th rowspan="{len(wl["arms"])}">{_esc(wl["title"])}'
                    f'<span class="sub">{_esc(wl["description"])}</span></th>'
                )
            warn_html = "".join(
                f'<span class="sub warn">{_esc(w)}</span>'
                for w in st.get("warnings") or []
                if not _is_sample_warning(w)
            )
            if not single_arm:
                tds.append(f'<td class="key">{_esc(_arm_label(arm))}</td>')
            tds.append(_outcome_cell(st["outcomes"]))
            if not one_node:
                tds.append(_td(fl["n"]))
            tds.append(_td(_fmt_ms(fl.get("p50")), cls="num key"))
            if show_p95:
                tds.append(_td(_fmt_ms(fl["p95"]) if fl.get("p95_supported") else "-"))
            if show_p99:
                if fl.get("p99_supported"):
                    tds.append(_td(_fmt_ms(fl["p99"])))
                elif pl.get("p99_supported"):
                    tds.append(_td(_fmt_ms(pl["p99"]), "pooled attempts"))
                else:
                    tds.append(_td("-"))
            tds.append(_td(_fmt_ms_range(pl if one_node else fl)))
            if show_ttfb:
                tds.append(_td(_fmt_ms((st.get("ttfb_s_fleet") or {}).get("p50"))))
            xfer_rate = (st.get("transfer_down_mbps_fleet") or {}).get("p50")
            xfer_sub = f"post-TTFB {_fmt_num(xfer_rate, 'Mbit/s', 1)}" if xfer_rate is not None else ""
            if st.get("transfer_excluded_count"):
                xfer_sub += (", " if xfer_sub else "post-TTFB: ") + f"{st['transfer_excluded_count']} excluded"
            tds.append(_td(_fmt_num(_goodput(st), "Mbit/s", 1), xfer_sub))
            if show_ret:
                tds.append(_td(_fmt_retries_short(st.get("retries") or {})))
            adm_parts = []
            by_adm = st.get("by_admission_mode") or {}
            if _has_known_admission(by_adm):
                for mode, mst in by_adm.items():
                    if mst.get("n", 0) > 0:
                        adm_parts.append(f"{mode.replace('_', ' ')} {_fmt_ms(mst['latency_s_fleet'].get('p50'))} (n={mst['n']}){_fmt_mode_flags(mst)}")
            adm_html = f'<span class="sub">{_esc("; ".join(adm_parts))}</span>' if adm_parts else ""
            tds.append(f'<td><span class="sub">{_esc(_fmt_modes(st))}</span>{adm_html}{warn_html}</td>')
            trs.append(f'<tr class="{_arm_cls(arm)}">{"".join(tds)}</tr>')
        bodies.append(f'<tbody>{"".join(trs)}</tbody>')
    head = (
        "<tr><th>Workload</th>"
        + ("" if single_arm else "<th>Arm</th>")
        + '<th class="num">Completed</th>'
        + ("" if one_node else f'<th class="num">{unit.capitalize()}s</th>')
        + '<th class="num">Median</th>'
        + ('<th class="num">p95</th>' if show_p95 else "")
        + ('<th class="num">p99</th>' if show_p99 else "")
        + f'<th class="num">{"Attempt range" if one_node else unit.capitalize() + " range"}</th>'
        + ('<th class="num">First byte</th>' if show_ttfb else "")
        + '<th class="num">Goodput</th>'
        + ('<th class="num">Retries</th>' if show_ret else "")
        + "<th>Connection</th></tr>"
    )

    def grouped(pairs: Sequence[Tuple[str, str]]) -> str:
        groups: Dict[str, List[str]] = {}
        for val, title in pairs:
            groups.setdefault(val, []).append(title)
        if len(groups) == 1:
            return f"{next(iter(groups))} for every workload"
        usual = max(groups, key=lambda val: len(groups[val]))
        rest = "; ".join(f'{val} for {", ".join(titles)}' for val, titles in groups.items() if val != usual)
        return f"{usual}, except {rest}"

    timing = grouped([(w["timing_label"], w["title"]) for w in workloads.values()])
    schedule = grouped([
        ((w.get("schedule") or {}).get("schedule", "unverified"), w["title"]) for w in workloads.values()
    ])
    labels = list(dict.fromkeys(w["throughput_label"] for w in workloads.values() if w.get("throughput_label")))
    how = [f"Timing: {timing}.", f"Schedule: {schedule}."]
    if labels:
        how.append(f'Rates: {"; ".join(labels)}.')
    if any((st.get("transfer_down_mbps_fleet") or {}).get("p50") is not None or st.get("transfer_excluded_count")
           for st in stats):
        how.append(
            "Post-TTFB transfer rate is payload / (total_s - ttfb_s), the part after the first byte. It still "
            "includes congestion control and every hop. Completed downloads under "
            f"{MIN_TRANSFER_BYTES // 1000} KB, with under {MIN_TRANSFER_WINDOW_S * 1000:.0f} ms after the first "
            "byte or with no valid first-byte time are excluded and counted."
        )
    return _section(
        "Workloads",
        "Medians count completed attempts only. "
        + ("" if one_node else f"Each {unit}'s median is taken first, then the median across {unit}s, for every arm. ")
        + "Failures stay in the completed count and never enter a time.",
        _sample_note(fleets, unit, [st["latency_s_pooled"]["n"] for st in stats] if one_node else ()),
        _table(head, "".join(bodies)),
        "".join(f'<p class="note">{_esc(line)}</p>' for line in how),
    )


def _run_accounting_section(funnel: Dict[str, Any], arms: Sequence[str], unit: str = "node") -> str:
    trs = []
    for a in arms:
        fn = funnel[a]
        nd, sc = fn["nodes"], fn["scored_attempts"]
        boot = nd["bootstrapped"] if nd["bootstrapped"] is not None else "n/a"
        state_s = _fmt_tor_state(fn)
        tsm_s = f", state: {state_s}" if state_s else ""
        trs.append(
            f'<tr class="{_arm_cls(a)}"><th class="key">{_esc(_arm_label(a))}'
            f'<span class="sub">Tor client: {_esc(fn.get("tor_impl") or "unknown")}{_esc(tsm_s)}</span></th>'
            + _td(nd["selected"], cls="num split")
            + "".join(_td(v) for v in (boot, nd["attempted"], nd["completed"], nd["failed"]))
            + _td(sc["scheduled"], cls="num split")
            + "".join(_td(sc[k]) for k in ("attempted", "completed", "failed", "missing"))
            + _td(_fmt_retries_short(fn["retries"]), cls="num split")
            + "</tr>"
        )
    node_ths = "".join(f'<th class="num">{t}</th>' for t in ("Started", "Attempted", "Completed", "Failed"))
    att_ths = "".join(f'<th class="num">{t}</th>' for t in ("Attempted", "Completed", "Failed", "Missing"))
    head = (
        '<tr class="groups"><th></th><th class="split" colspan="5">' + unit.capitalize() + 's</th>'
        '<th class="split" colspan="5">Scored attempts</th><th class="split"></th></tr>'
        f'<tr><th>Arm</th><th class="num split">Selected</th>{node_ths}'
        f'<th class="num split">Scheduled</th>{att_ths}<th class="num split">Client retries</th></tr>'
    )
    return _section(
        "Run accounting",
        f"A {unit} with any failed attempt counts as failed, even if other attempts completed.",
        _table(head, f'<tbody>{"".join(trs)}</tbody>'),
    )


def _observed_exits_section(exits: Dict[str, Any]) -> str:
    rows = "".join(
        f'<tr><td class="code">{_esc(gateway)}</td>'
        + _td(rec["n"])
        + _td(rec["latency_n"])
        + _td(_fmt_ms(rec["p50"]))
        + _td(_fmt_ms_range(dict(rec, n=rec["latency_n"])))
        + "</tr>"
        for gateway, rec in exits["by_exit"].items()
    )
    head = (
        '<tr><th>Exit</th><th class="num">Completed requests</th><th class="num">Timed</th>'
        '<th class="num">Median</th><th class="num">Range</th></tr>'
    )
    return _section(
        "Observed exits",
        f"Diagnostic only. Of {exits['total_ok']} completed ShadeNet requests, {exits['attributed_ok']} named one "
        f"exit, {exits['ambiguous_ok']} named several and {exits['unattributed_ok']} named none. The client chose "
        f"these exits, so this is not a comparison between them. Times cover {exits['latency_workload'] or 'no workload'} only.",
        _table(head, f"<tbody>{rows}</tbody>") if rows else "",
    )


def _render_dataplane_html(summary: Dict[str, Any]) -> Tuple[str, List[str]]:
    workloads = summary.get("workloads") or {}
    funnel = summary.get("funnel") or {}
    arms = list(funnel)
    if not arms:
        return "No scored requests in this run", []
    parts = [_dataplane_strip(summary, arms)]
    if workloads:
        parts.append(_workloads_section(workloads, len(arms) == 1, summary.get("aggregation_unit", "exit")))
    pair_rows = []
    for wl in workloads.values():
        for pd in (wl.get("paired_diffs_s") or {}).values():
            p50 = pd["fleet_diff"]["p50"]
            pair_rows.append((wl["title"], pd, None if p50 is None else p50 * 1000.0, ""))
    if pair_rows:
        parts.append(_render_paired_html(pair_rows))
    parts.extend(_render_admission_blocks_html(summary.get("admission_phases") or {}))
    if summary.get("observed_exits"):
        parts.append(_observed_exits_section(summary["observed_exits"]))
    parts.append(_run_accounting_section(funnel, arms, summary.get("selection_unit", "node")))
    if len(arms) == 1:
        oc = funnel[arms[0]]["scored_attempts"]
        title = f'{oc.get("completed", 0)} of {oc.get("total", 0)} {_arm_label(arms[0])} requests completed'
    else:
        title = f"{_join_names([_arm_label(a) for a in arms])}, side by side"
    return title, parts


def _render_phases_html(summary: Dict[str, Any]) -> Tuple[str, List[str]]:
    iso = summary.get("protocol_isolation") or {}
    arms = summary.get("arms") or {}
    pdeltas = summary.get("paired_deltas_ms") or {}
    sched = (summary.get("schedule") or {}).get("schedule", "unverified")
    parts: List[str] = []

    if arms:
        cells = [(
            "Latency",
            "Median request time",
            [
                (_arm_label(a), _fmt_num(st["total_ms"].get("p50"), "ms", 1), "", _arm_cls(a))
                for a, st in arms.items()
            ],
        )]
        if pdeltas:
            cells.append((
                "Paired difference",
                "Median over matched requests",
                [
                    (
                        f'{_arm_label(pd["arm_a"])} minus {_arm_label(pd["arm_b"])}'
                        + (" (ticket)" if pd.get("mode_filter_a") == "ticket_spend" else ""),
                        _fmt_signed_ms(pd["diff_ms"]["p50"]),
                        "",
                        _arm_cls(pd["arm_a"]),
                    )
                    for pd in pdeltas.values()
                ],
            ))
        cells.append((
            "Reliability",
            "Scored attempts completed",
            [
                (
                    _arm_label(a),
                    f'{st["outcomes"].get("completed", 0)}/{st["outcomes"].get("total", 0)}',
                    "",
                    _arm_cls(a),
                )
                for a, st in arms.items()
            ],
        ))
        parts.append(_strip(cells))

    iso_html = ""
    if not iso.get("supported"):
        reasons_s = "; ".join(iso.get("reasons") or ["insufficient controls"])
        iso_html = (
            f'<p class="note"><strong>Protocol isolation NOT supported:</strong> {_esc(reasons_s)}. '
            "Differences here are end to end, not the cost of one layer.</p>"
        )

    if iso.get("scope_notes"):
        iso_html += (
            f'<p class="note"><strong>Scope:</strong> {_esc(", ".join(iso["scope_notes"]))}. '
            "The ticket comparison covers one pinned exit without failover.</p>"
        )

    show_p95 = any(st["total_ms"].get("p95_supported") for st in arms.values())
    show_p99 = any(st["total_ms"].get("p99_supported") for st in arms.values())
    show_ttfb = any(st.get("ttfb_supported") for st in arms.values())
    show_ret = any((st.get("retries") or {}).get("supported") for st in arms.values())
    shared: Dict[str, List[str]] = {}
    trs = []
    for arm, st in arms.items():
        tm, fn = st["total_ms"], st["funnel"]
        for w in st.get("warnings") or []:
            if not _is_sample_warning(w):
                shared.setdefault(w, []).append(_arm_label(arm))
        state_s = _fmt_tor_state(st)
        state_s = f", state: {state_s}" if state_s else ""
        rng = f'{tm["min"]:.0f} to {tm["max"]:.0f} ms' if tm["n"] else "-"
        trs.append(
            f'<tr class="{_arm_cls(arm)}"><th class="key">{_esc(_arm_label(arm))}'
            f'<span class="sub">Tor client: {_esc(st.get("tor_impl") or "unknown")}{_esc(state_s)}</span></th>'
            + _td(fn["selected"])
            + _td(fn["attempted"])
            + _outcome_cell(st["outcomes"])
            + _td(_fmt_num(tm.get("p50"), "ms", 1), cls="num key")
            + (_td(_fmt_num(tm["p95"], "ms", 1) if tm.get("p95_supported") else "-") if show_p95 else "")
            + (_td(_fmt_num(tm["p99"], "ms", 1) if tm.get("p99_supported") else "-") if show_p99 else "")
            + _td(rng)
            + (_td(_fmt_num((st.get("ttfb_ms") or {}).get("p50"), "ms", 1)) if show_ttfb else "")
            + (_td(_fmt_retries_short(st.get("retries") or {})) if show_ret else "")
            + "</tr>"
        )
    warn_html = "".join(
        f'<p class="note"><strong>{_esc(", ".join(names))}:</strong> {_esc(w)}.</p>' for w, names in shared.items()
    )
    head = (
        '<tr><th>Arm</th><th class="num">Selected</th><th class="num">Attempted</th>'
        '<th class="num">Completed</th><th class="num">Median</th>'
        + ('<th class="num">p95</th>' if show_p95 else "")
        + ('<th class="num">p99</th>' if show_p99 else "")
        + '<th class="num">Range</th>'
        + ('<th class="num">First byte</th>' if show_ttfb else "")
        + ('<th class="num">Retries</th>' if show_ret else "")
        + "</tr>"
    )
    parts.append(_section(
        "Phase Isolation Comparison" if iso.get("supported") else "End-to-end comparison",
        f"Observed schedule: {sched}. Warm-up and start-up are excluded from scored times.",
        iso_html,
        _sample_note([st["total_ms"] for st in arms.values()], "request"),
        warn_html,
        _table(head, f'<tbody>{"".join(trs)}</tbody>'),
    ))
    if pdeltas:
        parts.append(_render_paired_html(
            [("", pd, pd["diff_ms"]["p50"], pd["claim_label"]) for pd in pdeltas.values()]
        ))
    parts.extend(_render_admission_blocks_html(summary.get("admission_phases") or {}))
    if not arms:
        return "No scored requests in this run", parts
    return f"{_join_names([_arm_label(a) for a in arms])}, request by request", parts


def _site_name(site: str) -> str:
    return _SITE_NAMES.get(site) or site.replace("_", " ").capitalize()


def _class_names(counts: Dict[str, int], with_counts: bool = False) -> str:
    return ", ".join(_CLASS_NAMES.get(k, k) + (f" {v}" if with_counts else "") for k, v in counts.items())


def _site_cell(rec: Optional[Dict[str, Any]], shared_basis: str) -> str:
    if not rec or not rec.get("n"):
        return '<td><span class="cnt">not tested</span></td>'
    ok, n = rec["ok"], rec["n"]
    rate = ok / n
    pct = f"{round(rate * 100)}%"
    if ok < n and pct == "100%":
        pct = ">99%"
    elif ok and pct == "0%":
        pct = "<1%"
    # The cell shows a short tag; its title spells out the anti-bot vs transport split.
    anti = [(k, s) for k, s in (
        ("captcha", "cap"), ("block", "blk"), ("challenge", "chal"), ("rate_limited", "rl")) if rec.get(k)]
    trans = [(k, s) for k, s in (("timeout", "to"), ("error", "err"), ("other", "oth")) if rec.get(k)]
    visible = {"to": "timeout", "oth": "other", "rl": "rate limited"}
    tags = [f"{rec[k]} {visible.get(s, s)}" for k, s in anti + trans]
    families = []
    for name, group in (("anti-bot", anti), ("transport/err", trans)):
        if group:
            families.append(f"{name}: " + ", ".join(f"{rec[k]} {s}" for k, s in group))
    if rec.get("count_mismatch"):
        tags.append("count mismatch")
        families.append("count_mismatch")
    basis = str(rec.get("measurement_basis") or "unknown")
    if basis != shared_basis:
        tags.append(basis)
    tone = "hi" if rate >= 0.95 else ("mid" if rate >= 0.70 else "lo")
    title = f' title="{_esc("; ".join(families))}"' if families else ""
    tag_html = f'<span class="tag">{_esc(", ".join(tags))}</span>' if tags else ""
    return (
        f'<td class="{tone}"{title}><span class="pct">{_esc(pct)}</span> '
        f'<span class="cnt">{ok}/{n}</span>{tag_html}</td>'
    )


def _site_matrix(provs: Sequence[Dict[str, Any]], field: str) -> Tuple[str, str]:
    """Return (basis sentence, table). The usual basis is stated once; only exceptions are tagged."""
    by_basis: Dict[str, int] = defaultdict(int)
    for p in provs:
        for rec in (p.get(field) or {}).values():
            if rec.get("n"):
                by_basis[str(rec.get("measurement_basis") or "unknown")] += 1
    shared = max(sorted(by_basis), key=lambda b: by_basis[b]) if by_basis else "unknown"
    basis_s = f"Measurement basis: {shared}" + (" unless a cell says otherwise." if len(by_basis) > 1 else ".")
    sites = sorted({s for p in provs for s in (p.get(field) or {})})
    heads = []
    for p in provs:
        declared = _class_names((p.get("ip_classes") or {}).get("declared") or {}) or "class not declared"
        heads.append(f'<th>{_esc(p["label"])}<span class="sub">{_esc(declared)}</span></th>')
    body = "".join(
        f"<tr><th>{_esc(_site_name(site))}</th>"
        + "".join(_site_cell((p.get(field) or {}).get(site), shared) for p in provs)
        + "</tr>"
        for site in sites
    )
    return basis_s, _table(f'<tr><th>Site</th>{"".join(heads)}</tr>', f"<tbody>{body}</tbody>", "matrix")


def _mean_site_rates(provs: Sequence[Dict[str, Any]]) -> Tuple[int, Dict[str, float]]:
    """Mean per-site pass rate over sites every provider was tested on, so site mix cannot skew it."""
    tested = [{s for s, r in p["site_access"].items() if r.get("n")} for p in provs]
    common = set.intersection(*tested) if tested else set()
    bases = {p["site_access"][s].get("measurement_basis") for p in provs for s in common}
    if not common or len(bases) != 1:
        return 0, {}
    return len(common), {
        p["label"]: sum(p["site_access"][s]["ok"] / p["site_access"][s]["n"] for s in common) / len(common)
        for p in provs
    }


def _stability_words(stab: Dict[str, Any]) -> Tuple[str, str]:
    stable, rotated = stab.get("stable", 0), stab.get("rotated", 0)
    tested = stab.get("tested_nodes", stable + rotated)
    notes = [f"{rotated} rotated"] if rotated else []
    if stab.get("insufficient_checks"):
        notes.append(f'{stab["insufficient_checks"]} under 2 checks')
    if stab.get("untested"):
        notes.append(f'{stab["untested"]} untested')
    return (f"{stable}/{tested} stable" if tested else "not tested"), ", ".join(notes)


def _providers_strip(
    everyone: Sequence[Dict[str, Any]], provs: Sequence[Dict[str, Any]], n_meas: int, n_total: int
) -> str:
    with_sites = [p for p in everyone if p.get("site_access")]

    def medians(group: str, metric: str) -> List[float]:
        vals = [((p.get(group) or {}).get(metric) or {}).get("median") for p in provs]
        return [v for v in vals if v is not None]

    n_sites, rates = _mean_site_rates(with_sites)
    site_rows: List[Tuple[str, str, str, str]] = []
    site_note = "See the matrix below" if with_sites else "Not tested"
    if rates:
        site_note = f'Mean pass rate, same {_plural(n_sites, "site")}'
        if len(rates) <= _MAX_STRIP_ROWS:
            site_rows = [(label, f"{r * 100:.0f}%", "", "") for label, r in rates.items()]
        else:
            site_rows = [("Provider range", _fmt_span([r * 100 for r in rates.values()], "%", 0), "", "")]
    stabs = [(p["label"], (p.get("reliability") or {}).get("exit_ip_stability") or {}) for p in provs]
    if len(stabs) <= _MAX_STRIP_ROWS:
        stab_rows = [(label, _stability_words(s)[0], "", "") for label, s in stabs]
    else:
        shares = [s["stable_node_rate"] * 100 for _, s in stabs if s.get("stable_node_rate") is not None]
        stab_rows = [
            ("Stable nodes", _fmt_span(shares, "%", 0), "", ""),
            ("Providers tested", f"{len(shares)}/{len(stabs)}", "", ""),
        ]
    return _strip([
        ("Coverage", "What this snapshot holds", [
            ("Providers measured", f"{n_meas} of {n_total}", "", ""),
            ("Exit nodes", str(sum(p.get("nodes_held", 0) for p in provs)), "", ""),
            ("Sites tested", str(len({s for p in with_sites for s in p["site_access"]})), "", ""),
        ]),
        ("Speed", "Range of provider medians", [
            ("Direct", _fmt_span(medians("speed_direct", "small_fetch_s"), "s"), "", ""),
            ("ShadeNet warm", _fmt_span(medians("speed_shadenet", "tunnel_warm_s"), "s"), "", "shadenet"),
            ("ShadeNet first", _fmt_span(medians("speed_shadenet", "tunnel_first_s"), "s", 1), "", "shadenet"),
        ]),
        ("Site access", site_note, site_rows),
        ("Exit IP stability", "Same IP over 2 or more checks", stab_rows),
    ])


def _provider_row(p: Dict[str, Any]) -> str:
    cost = p.get("cost_usd_per_ip_mo") or {}
    if cost.get("min") is not None:
        price = f"${cost['min']:.2f}"
        if cost.get("min") != cost.get("max"):
            price += f" to ${cost['max']:.2f}"
    else:
        price = str(cost.get("band") or "-").replace("-$", " to $")
    classes = p.get("ip_classes") or {}
    declared = classes.get("declared") or {}
    inferred = _class_names(classes.get("inferred") or {}, True)

    def speed(group: str, metric: str, unit: str, digits: int, cls: str = "num") -> str:
        rec = (p.get(group) or {}).get(metric) or {}
        n = rec.get("n_nodes")
        return _td(_fmt_num(rec.get("median"), unit, digits), _plural(n, "node") if n else "", cls)

    rel = p.get("reliability") or {}
    checks = [
        f'{r.get("ok", 0)}/{r["checks"]}<span class="sub">{_esc(basis)}</span>'
        for basis, r in sorted((rel.get("by_basis") or {}).items())
        if r.get("checks")
    ]
    stab, stab_sub = _stability_words(rel.get("exit_ip_stability") or {})
    return (
        f'<tr><th>{_esc(p["label"])}<span class="sub">{_plural(p.get("nodes_held", 0), "node")}</span></th>'
        f'<td>{_esc(_class_names(declared, len(declared) > 1) or "-")}'
        f'<span class="sub">{_esc("inferred: " + inferred if inferred else "not inferred")}</span></td>'
        + _td(price)
        + speed("speed_direct", "small_fetch_s", "s", 2, "num split")
        + speed("speed_direct", "download_mbit", "Mbit/s", 1)
        + speed("speed_shadenet", "tunnel_first_s", "s", 1, "num split")
        + speed("speed_shadenet", "tunnel_warm_s", "s", 2, "num gold")
        + f'<td class="num split">{"".join(checks) or "-"}</td>'
        + _td(stab, stab_sub)
        + "</tr>"
    )


def _render_providers_html(summary: Dict[str, Any]) -> Tuple[str, List[str]]:
    snap = summary.get("snapshot") or {}
    everyone = snap.get("providers") or []
    provs = [p for p in everyone if p.get("measured") or p.get("nodes_held", 0)]
    n_total = snap.get("provider_count", len(everyone))
    n_meas = snap.get("measured_provider_count", sum(bool(p.get("measured")) for p in everyone))
    title = f"{n_meas} of {n_total} exit providers measured"
    if not everyone:
        return title, []
    parts = [_providers_strip(everyone, provs, n_meas, n_total)]

    head = (
        '<tr class="groups"><th colspan="3"></th><th class="split" colspan="2">Direct through proxy</th>'
        '<th class="split" colspan="2">Through ShadeNet</th><th class="split" colspan="2">Reliability</th></tr>'
        '<tr><th>Provider</th><th>Declared IP class</th><th class="num">Per IP, monthly</th>'
        '<th class="num split">Small fetch</th><th class="num">Download</th>'
        '<th class="num split">First request</th><th class="num">Warm request</th>'
        '<th class="num split">Checks passed</th><th class="num">Exit IP</th></tr>'
    )
    hidden = len(everyone) - len(provs)
    hidden_s = f' Not shown: {_plural(hidden, "listed provider")} with no nodes or measurements.' if hidden else ""
    parts.append(_section(
        "Providers",
        "Medians across each provider's nodes. Direct and ShadeNet speeds are separate measurements. "
        "The label under each check count is how it was measured; different labels are not comparable." + hidden_s,
        _table(head, f'<tbody>{"".join(_provider_row(p) for p in provs)}</tbody>'),
    ))

    with_sites = [p for p in everyone if p.get("site_access")]
    if with_sites:
        basis_s, table = _site_matrix(with_sites, "site_access")
        parts.append(_section(
            "Site access",
            f"Share of browser page loads that worked. {basis_s} "
            "Failures: cap is a CAPTCHA, blk is a block page, err is a browser or transport error, other is unclassified.",
            table,
        ))
    with_probes = [p for p in everyone if p.get("site_access_confounded")]
    if with_probes:
        basis_s, table = _site_matrix(with_probes, "site_access_confounded")
        parts.append(_section(
            "Diagnostic probes",
            f"Confounded tests, kept out of the site access figures above. {basis_s}",
            table,
        ))

    rel_rows = []
    for p in everyone:
        for basis, rec in sorted(((p.get("reliability") or {}).get("by_basis") or {}).items()):
            cats = rec.get("failure_categories") or {}
            cat_s = ", ".join(f"{k.replace('_', ' ')} {v}" for k, v in sorted(cats.items()) if v > 0) or "none"
            rel_rows.append(
                f'<tr><th>{_esc(p["label"])}</th><td class="code">{_esc(basis)}</td>'
                + _td(f'{rec.get("ok", 0)}/{rec.get("checks", 0)}')
                + _td(rec.get("failed", 0))
                + f"<td>{_esc(cat_s)}</td></tr>"
            )
    if rel_rows:
        parts.append(_section(
            "Reliability by Measurement Basis",
            "Checks made in different ways are never combined.",
            _table(
                '<tr><th>Provider</th><th>Basis</th><th class="num">Passed</th>'
                '<th class="num">Failed</th><th>Failure categories</th></tr>',
                f'<tbody>{"".join(rel_rows)}</tbody>',
            ),
        ))
    return title, parts


def render_html_report(summary: Dict[str, Any]) -> str:
    suite = str(summary.get("suite") or "unknown")
    meta = summary.get("meta") or {}
    if suite == "dataplane":
        title, parts = _render_dataplane_html(summary)
    elif suite == "phases":
        title, parts = _render_phases_html(summary)
    elif suite == "providers":
        title, parts = _render_providers_html(summary)
    else:
        title, parts = f"{suite} run", []

    notices = list(_notices(summary))
    alerts = "".join(f'<p class="alert">{_esc(n)}</p>' for n in notices if n.startswith("WARNING"))
    accounting = "".join(f'<p class="run">{_esc(n)}</p>' for n in notices if not n.startswith("WARNING"))

    if suite == "providers":
        snap = summary.get("snapshot") or {}
        lede = f'{_snapshot_title(snap)}, taken {_fmt_when(snap.get("source_snapshot_at"))}.'
    else:
        target = f' against {meta["target"]}' if meta.get("target") else ""
        lede = f'Run {_fmt_when(meta.get("created_at"))}{target}.'

    version = [
        f'shadebench {meta.get("shadebench_version", "-")}',
        f'commit {str(meta.get("git_commit") or "dev")[:12]}',
    ]
    if meta.get("shadenet_version"):
        version.append(f'client {meta["shadenet_version"]}')
    if meta.get("tor_version"):
        version.append(f'tor {meta["tor_version"]}')
    routing = summary.get("routing_mode")
    if routing and routing not in ("unknown", "not_applicable"):
        version.append(f'routing {routing}')
    version.append(f'created {_fmt_when(meta.get("created_at"))}')

    caveats = meta.get("caveats") or STANDARD_CAVEATS
    cav_html = "".join(f"<li>{_esc(c)}</li>" for c in caveats)
    raw_file = "providers.json" if suite == "providers" else "events.jsonl"
    files = "".join(f'<a href="{f}">{f}</a>' for f in (raw_file, "summary.json", "meta.json", "state.json"))
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="theme-color" content="#07100c">
<title>{_esc(title)} · shadebench</title>
<style>{_HTML_CSS}</style>
</head>
<body>
<main class="page">
  <p class="kicker">shadebench / {_esc(suite)}</p>
  <h1>{_esc(title)}</h1>
  <p class="lede">{_esc(lede)}</p>
  {alerts}
  {"".join(parts)}
  <section class="block">
    <h2>Limits</h2>
    <ul class="caveats">{cav_html}</ul>
  </section>
  <section class="block">
    <h2>Raw data</h2>
    <p class="files">{files}</p>
    {accounting}
    <p class="run">{_esc(", ".join(version))}.</p>
  </section>
</main>
</body>
</html>
"""


def _integrity(run_dir, suite):
    warnings = []
    log_withheld = False
    try:
        doc = json.loads((run_dir / 'state.json').read_text(encoding='utf-8'))
        if not isinstance(doc, dict):
            raise ValueError
    except (OSError, ValueError):
        doc = {}
        warnings.append('state.json missing or unreadable')
    state = doc.get('state', 'missing')
    if state != 'complete':
        warnings.append(f'run state: {state}')
    hashes = doc.get('sha256')
    if not isinstance(hashes, dict):
        hashes = {}
    required = ['meta.json', 'events.jsonl']
    if suite == 'providers':
        required.append('providers.json')
    checked = set()
    for name in list(required) + sorted(hashes.keys()):
        if name in checked:
            continue
        checked.add(name)
        path = run_dir / name
        expected = hashes.get(name)
        if not expected:
            warnings.append(f'{name}: missing digest in state.json')
            continue
        if not path.exists():
            if name == 'client.log':
                log_withheld = True
                warnings.append('client.log: private log withheld (not verified)')
            else:
                warnings.append(f'{name}: missing or unreadable')
            continue
        try:
            if sha256_file(path) != expected:
                warnings.append(f'{name}: SHA256 mismatch')
        except OSError:
            warnings.append(f'{name}: missing or unreadable')
    return dict(state=state, verified=not warnings, log_withheld=log_withheld, warnings=warnings)


def generate_report(
    run_dir: pathlib.Path, write_files: bool = True, print_terminal: bool = True
) -> Dict[str, Any]:
    meta_path = run_dir / "meta.json"
    if not meta_path.exists():
        raise FileNotFoundError(f"meta.json not found in {run_dir}")
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    suite = meta.get("suite")

    if suite == "providers":
        prov_path = run_dir / "providers.json"
        if not prov_path.exists():
            raise FileNotFoundError(f"providers.json not found in {run_dir}")
        summary = summarize_providers(meta, json.loads(prov_path.read_text(encoding="utf-8")))
    elif suite == "phases":
        events = _load_events(run_dir / "events.jsonl")
        summary = summarize_phases(meta, events)
    else:
        events = _load_events(run_dir / "events.jsonl")
        summary = summarize_dataplane(meta, events)

    summary['integrity'] = _integrity(run_dir, suite)
    summary = strip_local_paths(summary)
    if write_files:
        (run_dir / "summary.json").write_text(
            json.dumps(summary, indent=2) + "\n", encoding="utf-8"
        )
        (run_dir / "report.html").write_text(
            render_html_report(summary), encoding="utf-8"
        )

    if print_terminal:
        print(format_terminal_report(summary))
        if write_files:
            print(f"\nSaved: {run_dir / 'summary.json'} and {run_dir / 'report.html'}")

    return summary
