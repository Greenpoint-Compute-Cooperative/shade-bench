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
from .provenance import sha256_file
from .stats import (
    MISSING_OUTCOME,
    OBSERVATION_OUTCOME,
    fleet_aggregate,
    outcome_counts,
    paired_differences,
    paired_fleet_differences,
    retry_summary,
    summarize_values,
)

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

_VERIFIED_ADMISSION_MODES = ("book_open", "ticket_spend", "plain_tunnel")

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
               f"(known wait: {q['queued_s']:.3f}s). Arm blocks skipped after warmup failure: {q['warmup_failed']}.")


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
    if rm in _VERIFIED_ADMISSION_MODES:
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
    if "c-tor" in s or "ctor" in s:
        return "c-tor"
    return s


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
) -> List[str]:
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
    return confounders


# ---------------------------------------------------------------------------
# Summary builders
# ---------------------------------------------------------------------------

def summarize_dataplane(meta: Dict[str, Any], events: List[Dict[str, Any]]) -> Dict[str, Any]:
    arms = list(meta.get("arms") or sorted({e.get("arm") for e in events if e.get("arm")}))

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

    bootstrap_events = [e for e in events if e.get("workload") == "client_bootstrap"]
    warmup_events = [e for e in events if e.get("workload") == "warmup"]
    observation_events = [
        e
        for e in events
        if e.get("outcome") == OBSERVATION_OUTCOME or e.get("workload") == "admission_window"
    ]

    # Build per-arm lifecycle funnel: selected -> bootstrapped -> attempted -> completed -> failed
    arm_funnel: Dict[str, Any] = {}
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
            str(e.get("node_onion") or e.get("node_id") or "single")
            for e in a_boot
            if e.get("outcome") == "OK"
        }
        boot_failed_nodes = {
            str(e.get("node_onion") or e.get("node_id") or "single")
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
            str(e.get("node_onion") or e.get("node_id") or "single")
            for e in a_scored
            if e.get("outcome") != MISSING_OUTCOME
        }
        scored_nodes_completed = {
            str(e.get("node_onion") or e.get("node_id") or "single")
            for e in a_scored
            if e.get("outcome") == "OK"
        }
        scored_nodes_failed = {
            str(e.get("node_onion") or e.get("node_id") or "single")
            for e in a_scored
            if e.get("outcome") != "OK"
        } | boot_failed_nodes
        nodes_all_ok = {
            n
            for n in scored_nodes_completed
            if n not in scored_nodes_failed
        }

        warm_lat = fleet_aggregate(a_warm, _extract_total_s)
        tor_impl, tor_impl_verified = _arm_tor_impl(arm, a_scored or a_warm or a_boot, meta)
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
            "tor_impl": tor_impl,
            "tor_impl_verified": tor_impl_verified,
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
            lat = fleet_aggregate(a_evs, _extract_total_s)
            ttfb_vals_exist = any(
                e.get("outcome") == "OK" and _extract_ttfb_s(e) is not None for e in a_evs
            )
            ttfb = (
                fleet_aggregate(a_evs, _extract_ttfb_s)
                if ttfb_vals_exist
                else None
            )
            ret = retry_summary(a_evs)
            boot_nodes = bootstrap_by_arm[arm]["bootstrapped_nodes"]
            warnings: List[str] = []
            if lat["fleet"]["small_sample_warning"]:
                warnings.append(f"fleet nodes: {lat['fleet']['small_sample_warning']}")
            if lat["pooled"]["small_sample_warning"]:
                warnings.append(f"pooled attempts: {lat['pooled']['small_sample_warning']}")
            if selected_nodes_count > lat["n_nodes_attempted"]:
                warnings.append(
                    f"{selected_nodes_count - lat['n_nodes_attempted']}/{selected_nodes_count} selected nodes did not attempt this workload"
                )
            if lat["outcomes"]["missing"] > 0:
                warnings.append(f"{lat['outcomes']['missing']} missing slot(s)")

            entry: Dict[str, Any] = {
                "quality": _quality(a_evs),
                "outcomes": lat["outcomes"],
                "nodes": {
                    "selected": selected_nodes_count,
                    "bootstrapped": boot_nodes,
                    "attempted": lat["n_nodes_attempted"],
                    "completed": lat["n_nodes_ok"],
                    "failed": lat["n_nodes_failed"],
                    "unreached": max(0, selected_nodes_count - lat["n_nodes_attempted"]),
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
                dl = fleet_aggregate(a_evs, lambda e: None if _queued(e) else e.get("down_mbps"), digits=3)
                entry["down_mbps_fleet"] = dl["fleet"]
                entry["down_mbps_pooled"] = dl["pooled"]
            elif kind == "ul":
                ul = fleet_aggregate(a_evs, lambda e: None if _queued(e) else e.get("up_mbps"), digits=3)
                entry["up_mbps_fleet"] = ul["fleet"]
                entry["up_mbps_pooled"] = ul["pooled"]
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
                pd = paired_fleet_differences(evs_a, evs_b, _extract_total_s, digits=4)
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

    return {
        "suite": "dataplane",
        "meta": meta,
        "total_events": len(events),
        "quality": _quality(events),
        "selected_nodes": selected_nodes_count,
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

        tor_impl, tor_impl_verified = _arm_tor_impl(arm, a_evs or a_warm or a_boot, meta)
        exit_ips = _arm_exit_ips(arm, a_evs or a_warm, meta)
        oc = outcome_counts(a_evs)
        tot_summary = summarize_values(total_vals_ms, digits=1)
        ttfb_supported = len(ttfb_vals_ms) > 0
        tls_supported = len(tls_vals_ms) > 0
        ret = retry_summary(a_evs + a_warm + a_boot + a_obs)

        warnings: List[str] = []
        if tot_summary["small_sample_warning"]:
            warnings.append(tot_summary["small_sample_warning"])
        if not tor_impl_verified and arm != "direct":
            warnings.append("Tor client implementation unverified (tor_impl=unknown)")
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
            "tor_impl": tor_impl,
            "tor_impl_verified": tor_impl_verified,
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
            for mode in _VERIFIED_ADMISSION_MODES:
                m_evs = [e for e in ok_evs if _effective_admission_mode(e) == mode]
                if m_evs:
                    m_vals = [
                        v * 1000.0 for e in m_evs if (v := _extract_total_s(e)) is not None
                    ]
                    corr_kinds = sorted(
                        {str(e.get("timing_correlation") or "legacy") for e in m_evs}
                    )
                    by_mode[mode] = {
                        "n": len(m_vals),
                        "total_ms": summarize_values(m_vals, digits=1),
                        "timing_correlation": corr_kinds,
                    }
            entry["by_admission_mode"] = by_mode
            entry["unverified_admission_mode_ok_count"] = sum(
                1 for e in ok_evs if _effective_admission_mode(e) not in _VERIFIED_ADMISSION_MODES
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
        )
        if mode_filter == 'ticket_spend':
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
            "unkeyed_a": pd["unkeyed_a"],
            "unkeyed_b": pd["unkeyed_b"],
            "ambiguous_keys": pd["ambiguous_keys"],
            "diff_ms": pd["diff"],
            "confounders": confs,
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
        }

    sh_events = [e for e in events if e.get("arm") == "shadenet"]
    return {
        "suite": "phases",
        "meta": meta,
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
        lines.append(
            f"Selected nodes: {summary.get('selected_nodes', 0)} | Schedule: {sched}"
        )
        lines.append(
            "Aggregation: per-node median first, then fleet median (p95 requires n>=20, p99 requires n>=100)."
        )
        lines.append(
            "Non-OK outcomes, MISSING slots, and OBSERVATION windows are never folded into latency or goodput.\n"
        )

        # Explicit lifecycle funnel
        funnel = summary.get("funnel") or {}
        if funnel:
            lines.append("[Run Funnel by Arm (Nodes & Scored Attempts)]")
            lines.append(
                f"  {'Arm':<12s} {'Tor Impl':<16s} {'Nodes Sel/Boot/Att/OK/Fail':<28s} "
                f"{'Scored Att/OK/Fail/Miss':<26s} {'Retries':<14s}"
            )
            for arm, fn in funnel.items():
                nd = fn["nodes"]
                boot_s = str(nd["bootstrapped"]) if nd["bootstrapped"] is not None else "n/a"
                node_str = f"{nd['selected']}/{boot_s}/{nd['attempted']}/{nd['completed']}/{nd['failed']}"
                sc = fn["scored_attempts"]
                att_str = f"{sc['attempted']}/{sc['completed']}/{sc['failed']}/{sc['missing']}"
                lines.append(
                    f"  {arm:<12s} {fn['tor_impl']:<16s} {node_str:<28s} "
                    f"{att_str:<26s} {_fmt_retries_short(fn['retries']):<14s}"
                )
            lines.append("")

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
            hdr = f"  {'Arm':<12s} {'Outcomes':<24s} {'n_nd':>4s} {'p50':>9s} {'p95':>9s}"
            if show_p99:
                hdr += f" {'p99':>9s}"
            hdr += f" {'Min..Max':>17s}"
            if show_ttfb:
                hdr += f" {'TTFB p50':>10s}"
            if wl["kind"] == "dl":
                hdr += f" {'DL Goodput':>13s}"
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
                elif wl["kind"] == "ul":
                    rate = (st.get("up_mbps_fleet") or {}).get("p50")
                    row += f" {_fmt_num(rate, 'Mbit/s'):>13s}"
                if show_ret:
                    row += f" {_fmt_retries_short(st.get('retries') or {}):>13s}"
                lines.append(row)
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
                            f"(n_pairs={pd['n_pairs']}, n_nodes={pd['n_nodes_paired']}){conf_s}"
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
                    f"{_fmt_num(mtm['p50'], 'ms', 1):>9s} {mp95:>9s}"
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
  --bg: #0c0f12;
  --panel: #13181e;
  --border: #242d38;
  --text: #e6edf3;
  --muted: #8b98a8;
  --accent: #58c4dc;
  --ok: #3fb950;
  --warn: #d29922;
  --bad: #f85149;
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
}
* { box-sizing: border-box; }
body {
  margin: 0; padding: 32px 24px 64px;
  background: var(--bg); color: var(--text);
  font-family: var(--sans); line-height: 1.5;
}
.wrap { max-width: 1180px; margin: 0 auto; }
header { border-bottom: 1px solid var(--border); padding-bottom: 18px; margin-bottom: 28px; }
h1 { font-size: 22px; margin: 0 0 6px; font-weight: 600; letter-spacing: -0.01em; }
h2 { font-size: 16px; margin: 20px 0 10px; font-weight: 600; color: var(--text); }
.meta { font-family: var(--mono); font-size: 12px; color: var(--muted); display: flex; flex-wrap: wrap; gap: 14px; }
.card {
  background: var(--panel); border: 1px solid var(--border);
  border-radius: 6px; padding: 16px 18px; margin-bottom: 18px;
}
.desc { font-size: 13px; color: var(--muted); margin: 0 0 12px; }
.warn-box {
  background: rgba(210,153,34,0.08); border: 1px solid rgba(210,153,34,0.35);
  color: #e3b341; border-radius: 5px; padding: 8px 12px; font-size: 12.5px; margin: 8px 0 12px;
}
table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
th, td { text-align: left; padding: 7px 9px; border-bottom: 1px solid var(--border); vertical-align: top; }
th { font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); font-weight: 600; }
td.num, th.num { text-align: right; font-family: var(--mono); font-variant-numeric: tabular-nums; }
.mono { font-family: var(--mono); font-size: 11.5px; }
.pill {
  display: inline-block; padding: 1px 7px; border-radius: 999px;
  font-family: var(--mono); font-size: 11px; border: 1px solid var(--border);
}
.pill.ok { color: var(--ok); border-color: rgba(63,185,80,0.35); }
.pill.warn { color: var(--warn); border-color: rgba(210,153,34,0.35); }
.pill.bad { color: var(--bad); border-color: rgba(248,81,73,0.35); }
.bar-track { background: #1d252e; height: 8px; border-radius: 4px; overflow: hidden; min-width: 80px; }
.bar-fill { background: var(--accent); height: 100%; border-radius: 4px; }
.caveats { font-size: 12.5px; color: var(--muted); padding-left: 18px; }
.caveats li { margin-bottom: 6px; }
footer { margin-top: 36px; padding-top: 14px; border-top: 1px solid var(--border); font-size: 12px; color: var(--muted); font-family: var(--mono); }
"""


def _pill_for_outcome(oc: Dict[str, Any]) -> str:
    txt = html.escape(_fmt_outcomes_short(oc))
    rate = oc.get("ok_rate")
    if rate is None:
        cls = "warn"
    elif rate >= 0.95:
        cls = "ok"
    elif rate >= 0.5:
        cls = "warn"
    else:
        cls = "bad"
    return f'<span class="pill {cls}">{txt}</span>'


def _render_admission_blocks_html(ap: Dict[str, Any]) -> List[str]:
    parts: List[str] = []
    sections = [
        (
            "Correlated Client Admission Phases (ms)",
            "Per-request correlated admission timing breakdown.",
            ap.get("client_ms") or {},
        ),
        (
            "Correlated Node Timing Echo Phases (ms)",
            "Per-request correlated node-side timing breakdown.",
            ap.get("node_echo_ms") or {},
        ),
        (
            "Client Log-Window Admission Observations (ms, Uncorrelated)",
            "Observed from client log windows; NOT 1:1 correlated to individual HTTP requests.",
            ap.get("uncorrelated_window_client_ms") or {},
        ),
        (
            "Node Timing Echo Log-Window Observations (ms, Uncorrelated)",
            "Observed from client log windows; NOT 1:1 correlated to individual HTTP requests.",
            ap.get("uncorrelated_window_node_echo_ms") or {},
        ),
    ]
    for title, desc, block in sections:
        if not block:
            continue
        rows = []
        for kind, metrics in block.items():
            for k, v in metrics.items():
                p95_s = _fmt_num(v["p95"], "ms", 1) if v.get("p95_supported") else "-"
                p99_s = _fmt_num(v["p99"], "ms", 1) if v.get("p99_supported") else "-"
                rows.append(
                    f'<tr><td class="mono">{html.escape(kind)}</td>'
                    f'<td class="mono">{html.escape(k)}</td>'
                    f'<td class="num">{v["n"]}</td>'
                    f'<td class="num">{html.escape(_fmt_num(v["p50"], "ms", 1))}</td>'
                    f'<td class="num">{html.escape(p95_s)}</td>'
                    f'<td class="num">{html.escape(p99_s)}</td></tr>'
                )
        parts.append(
            f'<section class="card"><h2>{html.escape(title)}</h2>'
            f'<p class="desc">{html.escape(desc)}</p>'
            '<table><thead><tr><th>Path</th><th>Phase</th><th class="num">n</th>'
            '<th class="num">p50</th><th class="num">p95 (n&ge;20)</th><th class="num">p99 (n&ge;100)</th></tr></thead>'
            f'<tbody>{"".join(rows)}</tbody></table></section>'
        )
    return parts


def render_html_report(summary: Dict[str, Any]) -> str:
    suite = str(summary.get("suite") or "unknown")
    meta = summary.get("meta") or {}
    body_parts: List[str] = [f'<div class="warn-box">{html.escape(n)}</div>' for n in _notices(summary)]

    if suite == "dataplane":
        funnel = summary.get("funnel") or {}
        if funnel:
            f_rows = []
            for arm, fn in funnel.items():
                nd = fn["nodes"]
                sc = fn["scored_attempts"]
                boot_s = str(nd["bootstrapped"]) if nd["bootstrapped"] is not None else "n/a"
                modes_s = ", ".join(
                    f"{k}:{v}" for k, v in sorted((fn["modes"].get("reuse_modes") or {}).items())
                )
                adm_s = ", ".join(
                    f"{k}:{v}" for k, v in sorted((fn["modes"].get("admission_modes") or {}).items())
                )
                f_rows.append(
                    "<tr>"
                    f"<td><strong>{html.escape(ARM_LABELS.get(arm, arm))}</strong></td>"
                    f'<td class="mono">{html.escape(str(fn.get("tor_impl") or "unknown"))}</td>'
                    f'<td class="num">{nd["selected"]} / {html.escape(boot_s)} / {nd["attempted"]} / {nd["completed"]} / {nd["failed"]}</td>'
                    f'<td class="num">{sc["scheduled"]} / {sc["attempted"]} / {sc["completed"]} / {sc["failed"]} / {sc["missing"]}</td>'
                    f'<td class="mono">{html.escape(_fmt_retries_short(fn["retries"]))}</td>'
                    f'<td class="mono">{html.escape(modes_s or "-")}</td>'
                    f'<td class="mono">{html.escape(adm_s or "-")}</td>'
                    "</tr>"
                )
            body_parts.append(
                '<section class="card"><h2>Run Funnel (Selected / Bootstrapped / Attempted / Completed / Failed)</h2>'
                '<p class="desc">Non-OK outcomes, missing slots, and log-window OBSERVATION records are never folded into latencies.</p>'
                '<table><thead><tr><th>Arm</th><th>Tor Impl</th>'
                '<th class="num">Nodes (Sel/Boot/Att/OK/Fail)</th>'
                '<th class="num">Scored Attempts (Sched/Att/OK/Fail/Miss)</th>'
                '<th>Client Retries</th><th>Reuse Modes</th><th>Admission Modes</th></tr></thead>'
                f'<tbody>{"".join(f_rows)}</tbody></table></section>'
            )

        for wl_key, wl in (summary.get("workloads") or {}).items():
            rows_html = []
            max_p50 = max(
                (
                    (st.get("latency_s_fleet") or {}).get("p50") or 0.0
                    for st in (wl.get("arms") or {}).values()
                ),
                default=0.0,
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
            wl_warnings: List[str] = []

            for arm, st in (wl.get("arms") or {}).items():
                fl = st["latency_s_fleet"]
                p50 = fl.get("p50")
                pct = int((p50 / max_p50) * 100) if (p50 and max_p50 > 0) else 0
                mm = f"{_fmt_ms(fl['min'])} - {_fmt_ms(fl['max'])}" if fl["n"] else "-"
                p95_s = _fmt_ms(fl["p95"]) if fl.get("p95_supported") else "-"
                pl = st.get("latency_s_pooled") or {}
                if fl.get("p99_supported"):
                    p99_disp = _fmt_ms(fl["p99"])
                elif pl.get("p99_supported"):
                    p99_disp = _fmt_ms(pl["p99"]) + " (pooled)"
                else:
                    p99_disp = "-"
                p99_cell = (
                    f'<td class="num">{html.escape(p99_disp)}</td>'
                    if show_p99
                    else ""
                )
                ttfb_cell = ""
                if show_ttfb:
                    t_p50 = (st.get("ttfb_s_fleet") or {}).get("p50") if st.get("ttfb_supported") else None
                    ttfb_cell = f'<td class="num">{html.escape(_fmt_ms(t_p50))}</td>'
                rate_cell = ""
                if wl["kind"] in ("dl", "fanout"):
                    rate = (st.get("down_mbps_fleet") or {}).get("p50")
                    rate_cell = f'<td class="num">{html.escape(_fmt_num(rate, "Mbit/s"))}</td>'
                elif wl["kind"] == "ul":
                    rate = (st.get("up_mbps_fleet") or {}).get("p50")
                    rate_cell = f'<td class="num">{html.escape(_fmt_num(rate, "Mbit/s"))}</td>'
                ret_cell = (
                    f'<td class="mono">{html.escape(_fmt_retries_short(st.get("retries") or {}))}</td>'
                    if show_ret
                    else ""
                )
                rmodes = ", ".join(f"{k}:{v}" for k, v in sorted((st.get("reuse_modes") or {}).items()))
                amodes = ", ".join(f"{k}:{v}" for k, v in sorted((st.get("admission_modes") or {}).items()))
                mode_cell = f"reuse=[{rmodes or '-'}] adm=[{amodes or '-'}]"
                for w in st.get("warnings") or []:
                    wl_warnings.append(f"{arm}: {w}")

                rows_html.append(
                    "<tr>"
                    f"<td><strong>{html.escape(ARM_LABELS.get(arm, arm))}</strong></td>"
                    f"<td>{_pill_for_outcome(st['outcomes'])}</td>"
                    f'<td class="num">{fl["n"]}</td>'
                    f'<td class="num">{html.escape(_fmt_ms(p50))}</td>'
                    f'<td class="num">{html.escape(p95_s)}</td>'
                    f"{p99_cell}"
                    f'<td class="num">{html.escape(mm)}</td>'
                    f"{ttfb_cell}"
                    f"{rate_cell}"
                    f"{ret_cell}"
                    f'<td><div class="bar-track"><div class="bar-fill" style="width:{pct}%"></div></div></td>'
                    f'<td class="mono">{html.escape(mode_cell)}</td>'
                    "</tr>"
                )

            p99_th = '<th class="num">Fleet p99</th>' if show_p99 else ""
            ttfb_th = '<th class="num">TTFB p50</th>' if show_ttfb else ""
            extra_th = ""
            if wl["kind"] == "dl":
                extra_th = '<th class="num">DL Goodput p50</th>'
            elif wl["kind"] == "ul":
                extra_th = '<th class="num">UL Goodput p50</th>'
            elif wl["kind"] == "fanout":
                extra_th = '<th class="num">Agg Goodput p50</th>'
            ret_th = "<th>Retries</th>" if show_ret else ""
            warn_html = (
                f'<div class="warn-box"><strong>Warnings:</strong> {html.escape(" | ".join(wl_warnings))}</div>'
                if wl_warnings
                else ""
            )

            pdiff_html = ""
            pdiffs = wl.get("paired_diffs_s") or {}
            if pdiffs:
                pd_rows = []
                for pk, pd in pdiffs.items():
                    fd = pd["fleet_diff"]
                    p50_ms = fd["p50"] * 1000.0 if fd["p50"] is not None else None
                    confs = ", ".join(pd.get("confounders") or []) or "-"
                    pd_rows.append(
                        f'<tr><td class="mono">{html.escape(pk)}</td>'
                        f'<td class="num">{pd["n_pairs"]}</td>'
                        f'<td class="num">{pd["n_nodes_paired"]}</td>'
                        f'<td class="num">{html.escape(_fmt_signed_ms(p50_ms))}</td>'
                        f'<td class="mono">{html.escape(confs)}</td></tr>'
                    )
                pdiff_html = (
                    '<h3>Paired Differences by (block, repeat)</h3>'
                    '<table><thead><tr><th>Comparison</th><th class="num">n pairs</th>'
                    '<th class="num">n nodes</th><th class="num">Fleet p50 diff</th>'
                    f'<th>Confounders</th></tr></thead><tbody>{"".join(pd_rows)}</tbody></table>'
                )

            wl_sched = (wl.get("schedule") or {}).get("schedule", "unverified")
            tp_note = f" | throughput={wl['throughput_label']}" if wl.get("throughput_label") else ""
            body_parts.append(
                f'<section class="card"><h2>{html.escape(wl["title"])}</h2>'
                f'<p class="desc">{html.escape(wl["description"])} '
                f'(timing={html.escape(wl["timing_label"])}{html.escape(tp_note)} | schedule={html.escape(wl_sched)})</p>'
                f"{warn_html}"
                f'<table><thead><tr><th>Arm</th><th>Outcomes</th><th class="num">n nodes</th>'
                f'<th class="num">Fleet p50</th><th class="num">Fleet p95 (n&ge;20)</th>{p99_th}'
                f'<th class="num">Min - Max</th>{ttfb_th}{extra_th}{ret_th}'
                f'<th>Relative</th><th>Modes (Reuse / Admission)</th></tr></thead>'
                f'<tbody>{"".join(rows_html)}</tbody></table>{pdiff_html}</section>'
            )

        body_parts.extend(_render_admission_blocks_html(summary.get("admission_phases") or {}))

    elif suite == "phases":
        iso = summary.get("protocol_isolation") or {}
        sched = (summary.get("schedule") or {}).get("schedule", "unverified")
        if not iso.get("supported"):
            reasons_s = "; ".join(iso.get("reasons") or ["insufficient controls"])
            body_parts.append(
                f'<div class="warn-box"><strong>Protocol isolation NOT supported:</strong> '
                f"{html.escape(reasons_s)}. Comparisons below are end-to-end paired arm differences only.</div>"
            )

        rows_html = []
        max_p50 = max(
            (((st.get("total_ms") or {}).get("p50") or 0.0) for st in (summary.get("arms") or {}).values()),
            default=0.0,
        )
        show_ttfb = any(st.get("ttfb_supported") for st in (summary.get("arms") or {}).values())
        show_p99 = any(
            (st.get("total_ms") or {}).get("p99_supported")
            for st in (summary.get("arms") or {}).values()
        )
        show_ret = any(
            (st.get("retries") or {}).get("supported")
            for st in (summary.get("arms") or {}).values()
        )
        phase_warnings: List[str] = []

        for arm, st in (summary.get("arms") or {}).items():
            tm = st["total_ms"]
            fn = st["funnel"]
            p50 = tm.get("p50")
            pct = int((p50 / max_p50) * 100) if (p50 and max_p50 > 0) else 0
            mm = f"{tm['min']:.0f} - {tm['max']:.0f} ms" if tm["n"] else "-"
            p95_s = _fmt_num(tm["p95"], "ms", 1) if tm.get("p95_supported") else "-"
            p99_cell = (
                f'<td class="num">{html.escape(_fmt_num(tm["p99"], "ms", 1) if tm.get("p99_supported") else "-")}</td>'
                if show_p99
                else ""
            )
            ttfb_cell = (
                f'<td class="num">{html.escape(_fmt_num((st.get("ttfb_ms") or {}).get("p50"), "ms", 1) if st.get("ttfb_supported") else "-")}</td>'
                if show_ttfb
                else ""
            )
            ret_cell = (
                f'<td class="mono">{html.escape(_fmt_retries_short(st.get("retries") or {}))}</td>'
                if show_ret
                else ""
            )
            funnel_s = f"{fn['selected']}/{fn['attempted']}/{fn['completed']}/{fn['failed']}/{fn['missing']}"
            for w in st.get("warnings") or []:
                phase_warnings.append(f"{arm}: {w}")
            rows_html.append(
                "<tr>"
                f"<td><strong>{html.escape(ARM_LABELS.get(arm, arm))}</strong></td>"
                f'<td class="mono">{html.escape(str(st.get("tor_impl") or "unknown"))}</td>'
                f'<td class="num">{html.escape(funnel_s)}</td>'
                f"<td>{_pill_for_outcome(st['outcomes'])}</td>"
                f'<td class="num">{html.escape(_fmt_num(p50, "ms", 1))}</td>'
                f'<td class="num">{html.escape(p95_s)}</td>'
                f"{p99_cell}"
                f'<td class="num">{html.escape(mm)}</td>'
                f"{ttfb_cell}"
                f"{ret_cell}"
                f'<td><div class="bar-track"><div class="bar-fill" style="width:{pct}%"></div></div></td>'
                "</tr>"
            )

        p99_th = '<th class="num">p99 (n&ge;100)</th>' if show_p99 else ""
        ttfb_th = '<th class="num">TTFB p50</th>' if show_ttfb else ""
        ret_th = "<th>Retries</th>" if show_ret else ""
        warn_html = (
            f'<div class="warn-box"><strong>Warnings:</strong> {html.escape(" | ".join(phase_warnings))}</div>'
            if phase_warnings
            else ""
        )
        section_title = (
            "Phase Isolation Comparison"
            if iso.get("supported")
            else "Arm Latency Comparison (End-to-End, Protocol Isolation Unverified)"
        )
        body_parts.append(
            f'<section class="card"><h2>{html.escape(section_title)}</h2>'
            f'<p class="desc">Observed schedule: {html.escape(sched)}. Warm-up and bootstrap events are excluded from scored totals.</p>'
            f"{warn_html}"
            '<table><thead><tr><th>Arm</th><th>Tor Impl</th>'
            '<th class="num">Sel/Att/OK/Fail/Ms</th><th>Outcomes</th>'
            f'<th class="num">p50</th><th class="num">p95 (n&ge;20)</th>{p99_th}'
            f'<th class="num">Min - Max</th>{ttfb_th}{ret_th}<th>Relative</th></tr></thead>'
            f'<tbody>{"".join(rows_html)}</tbody></table></section>'
        )

        pdeltas = summary.get("paired_deltas_ms") or {}
        if pdeltas:
            d_rows = []
            for k, pd in pdeltas.items():
                dm = pd["diff_ms"]
                confs = ", ".join(pd.get("confounders") or []) or "none"
                d_rows.append(
                    f'<tr><td class="mono">{html.escape(k)}</td>'
                    f'<td class="num">{pd["n_pairs"]}</td>'
                    f'<td class="num">{html.escape(_fmt_signed_ms(dm["p50"]))}</td>'
                    f'<td class="mono">{html.escape(pd["claim_label"])}</td>'
                    f'<td class="mono">{html.escape(confs)}</td></tr>'
                )
            body_parts.append(
                '<section class="card"><h2>Paired Arm Differences by (block, repeat)</h2>'
                '<p class="desc">Computed strictly over matched (block, repeat, call_index) OK pairs; unpaired attempts are never subtracted.</p>'
                '<table><thead><tr><th>Comparison</th><th class="num">n pairs</th>'
                '<th class="num">Paired p50 Diff</th><th>Claim Status</th><th>Confounders</th></tr></thead>'
                f'<tbody>{"".join(d_rows)}</tbody></table></section>'
            )

        body_parts.extend(_render_admission_blocks_html(summary.get("admission_phases") or {}))

    elif suite == "providers":
        snap = summary.get("snapshot") or {}
        rows_html = []
        for p in snap.get("providers") or []:
            if not p.get("measured") and p.get("nodes_held", 0) == 0:
                continue
            cost = p.get("cost_usd_per_ip_mo") or {}
            if cost.get("min") is not None:
                c_s = (
                    f"${cost['min']:.2f}"
                    if cost.get("min") == cost.get("max")
                    else f"${cost['min']:.2f}-${cost['max']:.2f}"
                )
            elif cost.get("band"):
                c_s = str(cost["band"])
            else:
                c_s = "-"
            decl = ", ".join(f"{k} ({v})" for k, v in (p.get("ip_classes", {}).get("declared") or {}).items()) or "-"
            infr = ", ".join(f"{k} ({v})" for k, v in (p.get("ip_classes", {}).get("inferred") or {}).items()) or "-"
            sd = p.get("speed_direct") or {}
            ss = p.get("speed_shadenet") or {}
            rel = p.get("reliability") or {}
            stab_s = _fmt_stability_short(rel.get("exit_ip_stability") or {})
            rows_html.append(
                "<tr>"
                f"<td><strong>{html.escape(p['label'])}</strong></td>"
                f'<td class="num">{p["nodes_held"]}</td>'
                f"<td>{html.escape(decl)}</td>"
                f"<td>{html.escape(infr)}</td>"
                f'<td class="num">{html.escape(c_s)}</td>'
                f'<td class="num">{html.escape(_fmt_num((sd.get("small_fetch_s") or {}).get("median"), "s"))}</td>'
                f'<td class="num">{html.escape(_fmt_num((sd.get("download_mbit") or {}).get("median"), "Mbit/s", 1))}</td>'
                f'<td class="num">{html.escape(_fmt_num((ss.get("tunnel_first_s") or {}).get("median"), "s", 1))}</td>'
                f'<td class="num">{html.escape(_fmt_num((ss.get("tunnel_warm_s") or {}).get("median"), "s"))}</td>'
                f'<td class="mono">{html.escape(_fmt_rel_summary_short(rel))}</td>'
                f'<td class="mono">{html.escape(stab_s)}</td>'
                "</tr>"
            )
        body_parts.append(
            f'<section class="card"><h2>Exit Providers ({_snapshot_title(snap)})</h2>'
            '<p class="desc">Direct-through-proxy speed, through-ShadeNet speed, and distinct reliability bases are kept strictly separate. Exit IP stability requires &ge;2 checks per node.</p>'
            '<table><thead><tr><th>Provider</th><th class="num">Nodes</th><th>Declared IP</th><th>Inferred IP</th>'
            '<th class="num">$/IP/mo</th><th class="num">Direct Fetch</th><th class="num">Direct DL</th>'
            '<th class="num">ShadeNet 1st</th><th class="num">ShadeNet Warm</th>'
            '<th>Reliability [Basis]</th><th>Exit IP Stability</th></tr></thead>'
            f'<tbody>{"".join(rows_html)}</tbody></table></section>'
        )

        # Reliability failure categories separated by measurement basis
        rel_rows = []
        for p in snap.get("providers") or []:
            by_basis = (p.get("reliability") or {}).get("by_basis") or {}
            for basis, rec in sorted(by_basis.items()):
                cats = rec.get("failure_categories") or {}
                cat_s = ", ".join(f"{k}:{v}" for k, v in sorted(cats.items()) if v > 0) or "none"
                rel_rows.append(
                    f'<tr><td><strong>{html.escape(p["label"])}</strong></td>'
                    f'<td class="mono">{html.escape(basis)}</td>'
                    f'<td class="num">{rec.get("ok", 0)}/{rec.get("checks", 0)}</td>'
                    f'<td class="num">{rec.get("failed", 0)}</td>'
                    f'<td class="mono">{html.escape(cat_s)}</td></tr>'
                )
        if rel_rows:
            body_parts.append(
                '<section class="card"><h2>Reliability by Measurement Basis &amp; Failure Category</h2>'
                '<p class="desc">Providers measured on different bases are never combined.</p>'
                '<table><thead><tr><th>Provider</th><th>Measurement Basis</th><th class="num">OK / Checks</th>'
                '<th class="num">Failed</th><th>Failure Categories</th></tr></thead>'
                f'<tbody>{"".join(rel_rows)}</tbody></table></section>'
            )

        # Site Access Matrix separating anti-bot blocks from transport/runtime errors
        provs_with_sa = [p for p in (snap.get("providers") or []) if p.get("site_access")]
        if provs_with_sa:
            all_sites = sorted({s for p in provs_with_sa for s in (p.get("site_access") or {}).keys()})
            hdr_cells = "".join(f'<th class="num">{html.escape(p["label"])}</th>' for p in provs_with_sa)
            sa_rows = []
            for site in all_sites:
                cells = []
                for p in provs_with_sa:
                    rec = (p.get("site_access") or {}).get(site)
                    if not rec or not rec.get("n"):
                        cells.append('<td class="num">-</td>')
                    else:
                        ok_c = rec["ok"]
                        n_c = rec["n"]
                        pct = int(round((ok_c / n_c) * 100))
                        ab_parts = []
                        if rec.get("captcha"):
                            ab_parts.append(f"{rec['captcha']} cap")
                        if rec.get("block"):
                            ab_parts.append(f"{rec['block']} blk")
                        if rec.get("challenge"):
                            ab_parts.append(f"{rec['challenge']} chal")
                        if rec.get("rate_limited"):
                            ab_parts.append(f"{rec['rate_limited']} rl")
                        tr_parts = []
                        if rec.get("timeout"):
                            tr_parts.append(f"{rec['timeout']} to")
                        if rec.get("error"):
                            tr_parts.append(f"{rec['error']} err")
                        if rec.get("other"):
                            tr_parts.append(f"{rec['other']} oth")
                        tags = []
                        if ab_parts:
                            tags.append("anti-bot: " + ", ".join(ab_parts))
                        if tr_parts:
                            tags.append("transport/err: " + ", ".join(tr_parts))
                        if rec.get("count_mismatch"):
                            tags.append("count_mismatch")
                        extra_s = f" ({'; '.join(tags)})" if tags else ""
                        basis_s = rec.get("measurement_basis") or "unknown"
                        cells.append(
                            f'<td class="num">{ok_c}/{n_c} {pct}%{html.escape(extra_s)}'
                            f'<div class="mono">{html.escape(basis_s)}</div></td>'
                        )
                sa_rows.append(f'<tr><td class="mono">{html.escape(site)}</td>{"".join(cells)}</tr>')
            body_parts.append(
                '<section class="card"><h2>Site Access Matrix (Anti-Bot vs Transport/Runtime Separated)</h2>'
                '<p class="desc">Fair browser loads only; confounded diagnostic probes (reddit_deep_link, google_repeated_query) are separated in providers.json.</p>'
                f'<table><thead><tr><th>Site</th>{hdr_cells}</tr></thead><tbody>{"".join(sa_rows)}</tbody></table></section>'
            )

    caveats = meta.get("caveats") or STANDARD_CAVEATS
    cav_html = "".join(f"<li>{html.escape(str(c))}</li>" for c in caveats)
    meta_chips = [
        f"suite: {suite}",
        f"created: {meta.get('created_at', '-')}",
        f"shadebench: v{meta.get('shadebench_version', '-')} ({meta.get('git_commit') or 'dev'})",
    ]
    if meta.get("target"):
        meta_chips.append(f"target: {meta['target']}")
    if meta.get("shadenet_version"):
        meta_chips.append(f"client: {meta['shadenet_version']}")
    chips_html = "".join(f"<span>{html.escape(c)}</span>" for c in meta_chips)

    raw_file = "providers.json" if suite == "providers" else "events.jsonl"
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>shadebench report: {html.escape(suite)}</title>
<style>{_HTML_CSS}</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>shadebench: {html.escape(suite)}</h1>
    <div class="meta">{chips_html}</div>
  </header>
  {"".join(body_parts)}
  <section class="card">
    <h2>Methodology Caveats &amp; Non-Goals</h2>
    <ul class="caveats">{cav_html}</ul>
  </section>
  <footer>Generated deterministically from saved meta.json + raw run data. Raw files: meta.json, {raw_file}, summary.json.</footer>
</div>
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
