"""Statistical aggregation helpers for shadebench.

Key methodological invariants:
- Non-OK outcomes (and OBSERVATION log-window records) are NEVER folded into
  latency or throughput percentiles.
- Missing scheduled slots (`MISSING`) are tracked distinctly from attempted
  failures (`TIMEOUT`, `NODE_REFUSED`, `RPC_ERR`, `TRANSPORT_ERR`, `HTTP_BLOCK`).
- Tail percentiles (`p95`, `p99`) are only reported when sample sizes empirically
  support them (`n >= 20` for p95, `n >= 100` for p99); otherwise they are
  suppressed with explicit small-sample warnings.
- For multi-node fleet metrics, per-node medians are computed first, then
  aggregated across nodes so fast or slow individual nodes cannot skew pooled
  distributions.
- Cross-arm comparisons use paired differences matched by `(block, repeat, call_index)`
  with explicit pair counts `n`, never unpaired median subtraction.
"""

from __future__ import annotations

import math
from collections import defaultdict
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from . import OUTCOMES

MIN_N_SMALL_SAMPLE = 5
MIN_N_P95 = 20
MIN_N_P99 = 100

OBSERVATION_OUTCOME = "OBSERVATION"
MISSING_OUTCOME = "MISSING"


def _finite_float(val: Any) -> Optional[float]:
    if val is None or isinstance(val, bool):
        return None
    try:
        fval = float(val)
    except (TypeError, ValueError):
        return None
    if math.isnan(fval) or math.isinf(fval):
        return None
    return fval


def percentile(values: Sequence[float], p: float) -> Optional[float]:
    """Linear-interpolated percentile (R-7 / NumPy default), p in [0, 100]."""
    if not values:
        return None
    xs = sorted(float(v) for v in values)
    if len(xs) == 1:
        return xs[0]
    rank = (p / 100.0) * (len(xs) - 1)
    lo = int(math.floor(rank))
    hi = int(math.ceil(rank))
    if lo == hi:
        return xs[lo]
    frac = rank - lo
    return xs[lo] + frac * (xs[hi] - xs[lo])


def summarize_values(
    values: Sequence[float],
    digits: int = 4,
    *,
    min_n_p95: int = MIN_N_P95,
    min_n_p99: int = MIN_N_P99,
) -> Dict[str, Any]:
    """Compute distribution stats with sample-size gating for p95/p99 and warnings."""
    xs = [f for v in values if (f := _finite_float(v)) is not None]
    n = len(xs)
    if n == 0:
        return {
            "n": 0,
            "p50": None,
            "p95": None,
            "p99": None,
            "p95_supported": False,
            "p99_supported": False,
            "min": None,
            "max": None,
            "mean": None,
            "small_sample_warning": "no valid samples",
            "warnings": ["no valid samples"],
        }

    p95_ok = n >= min_n_p95
    p99_ok = n >= min_n_p99
    warnings: List[str] = []
    small_warn: Optional[str] = None
    if n < MIN_N_SMALL_SAMPLE:
        small_warn = (
            f"very small sample (n={n} < {MIN_N_SMALL_SAMPLE}); "
            f"median unstable, p95/p99 suppressed"
        )
        warnings.append(small_warn)
    elif not p95_ok:
        small_warn = f"small sample (n={n} < {min_n_p95}); p95/p99 suppressed"
        warnings.append(small_warn)
    elif not p99_ok:
        warnings.append(f"sample size n={n} < {min_n_p99}; p99 suppressed")

    return {
        "n": n,
        "p50": round(percentile(xs, 50.0), digits),
        "p95": round(percentile(xs, 95.0), digits) if p95_ok else None,
        "p99": round(percentile(xs, 99.0), digits) if p99_ok else None,
        "p95_supported": p95_ok,
        "p99_supported": p99_ok,
        "min": round(min(xs), digits),
        "max": round(max(xs), digits),
        "mean": round(sum(xs) / n, digits),
        "small_sample_warning": small_warn,
        "warnings": warnings,
    }


def outcome_counts(events: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    """Return exact outcome breakdown and explicit scheduled/attempted/completed/failed counts.

    Pure `OBSERVATION` records (such as log-window admission observations) are
    excluded from attempt totals and tracked separately in `observations`.
    """
    counts: Dict[str, int] = {k: 0 for k in OUTCOMES}
    counts[MISSING_OUTCOME] = 0
    total = 0
    observations = 0
    refusal_reasons: Dict[str, int] = defaultdict(int)
    block_kinds: Dict[str, int] = defaultdict(int)

    for ev in events:
        oc = ev.get("outcome", "TRANSPORT_ERR")
        if oc == OBSERVATION_OUTCOME:
            observations += 1
            continue
        total += 1
        if oc not in counts:
            counts[oc] = 0
        counts[oc] += 1
        if oc == "NODE_REFUSED" and ev.get("refusal_reason"):
            refusal_reasons[str(ev["refusal_reason"])] += 1
        if oc == "HTTP_BLOCK" and ev.get("block_kind"):
            block_kinds[str(ev["block_kind"])] += 1

    completed = counts.get("OK", 0)
    missing = counts.get(MISSING_OUTCOME, 0)
    attempted = total - missing
    failed = attempted - completed
    return {
        "total": total,
        "scheduled": total,
        "attempted": attempted,
        "completed": completed,
        "ok": completed,
        "failed": failed,
        "missing": missing,
        "observations": observations,
        "ok_rate": round(completed / total, 4) if total else None,
        "attempted_ok_rate": round(completed / attempted, 4) if attempted else None,
        "counts": counts,
        "refusal_reasons": dict(refusal_reasons),
        "block_kinds": dict(block_kinds),
    }


def retry_summary(events: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    """Summarize client retry telemetry when supported by the event stream."""
    telemetry_count = 0
    total_retries = 0
    events_with_retries = 0
    max_retries = 0
    for ev in events:
        val = ev.get("client_retries")
        if val is None or isinstance(val, bool):
            continue
        try:
            ival = int(val)
        except (TypeError, ValueError):
            continue
        if ival < 0:
            continue
        telemetry_count += 1
        total_retries += ival
        if ival > 0:
            events_with_retries += 1
        if ival > max_retries:
            max_retries = ival

    if telemetry_count == 0:
        return {
            "supported": False,
            "events_with_telemetry": 0,
            "total_retries": None,
            "events_with_retries": None,
            "max_retries": None,
        }
    return {
        "supported": True,
        "events_with_telemetry": telemetry_count,
        "total_retries": total_retries,
        "events_with_retries": events_with_retries,
        "max_retries": max_retries,
    }


def fleet_aggregate(
    events: Sequence[Dict[str, Any]],
    metric_fn: Callable[[Dict[str, Any]], Any],
    node_key: str = "node_onion",
    digits: int = 4,
    *,
    min_n_p95: int = MIN_N_P95,
    min_n_p99: int = MIN_N_P99,
) -> Dict[str, Any]:
    """Compute per-node medians over OK events first, then aggregate across nodes.

    Returns both node-level fleet aggregation and raw pooled OK distribution,
    alongside explicit node attempt/completion/failure counts.
    """
    non_obs = [e for e in events if e.get("outcome") != OBSERVATION_OUTCOME]
    outcomes = outcome_counts(events)
    ok_events = [e for e in non_obs if e.get("outcome") == "OK"]

    by_node: Dict[str, List[float]] = defaultdict(list)
    all_vals: List[float] = []
    nodes_total: set[str] = set()
    nodes_attempted: set[str] = set()
    nodes_failed: set[str] = set()

    for ev in non_obs:
        node = str(ev.get(node_key) or ev.get("node_id") or "single")
        nodes_total.add(node)
        oc = ev.get("outcome")
        if oc != MISSING_OUTCOME:
            nodes_attempted.add(node)
        if oc != "OK":
            nodes_failed.add(node)

    for ev in ok_events:
        fval = _finite_float(metric_fn(ev))
        if fval is None:
            continue
        all_vals.append(fval)
        node = str(ev.get(node_key) or ev.get("node_id") or "single")
        by_node[node].append(fval)

    per_node_medians: Dict[str, float] = {}
    for node, vals in sorted(by_node.items()):
        med = percentile(vals, 50.0)
        if med is not None:
            per_node_medians[node] = round(med, digits)

    fleet_vals = list(per_node_medians.values())
    return {
        "outcomes": outcomes,
        "n_nodes_total": len(nodes_total),
        "n_nodes_attempted": len(nodes_attempted),
        "n_nodes_ok": len(fleet_vals),
        "n_nodes_failed": len(nodes_failed),
        "fleet": summarize_values(
            fleet_vals, digits=digits, min_n_p95=min_n_p95, min_n_p99=min_n_p99
        ),
        "pooled": summarize_values(
            all_vals, digits=digits, min_n_p95=min_n_p95, min_n_p99=min_n_p99
        ),
        "per_node_medians": per_node_medians,
    }


def _pair_key(
    ev: Dict[str, Any], key_fields: Tuple[str, ...], allow_legacy_keys: bool = False
) -> Optional[Tuple[Any, ...]]:
    """Build an explicit pairing key; returns None if required repeat/block identifiers are absent."""
    if not allow_legacy_keys:
        key = tuple(ev.get(f) for f in key_fields)
        return key if key and all(type(v) is int for v in key) else None
    has_repeat = ev.get("repeat") is not None
    has_block = ev.get("block") is not None
    if "repeat" in key_fields and not has_repeat:
        return None
    if not has_repeat and not has_block:
        return None
    return tuple(
        0 if (f == "call_index" and ev.get(f) is None) else ev.get(f)
        for f in key_fields
    )


def paired_differences(
    events_a: Sequence[Dict[str, Any]],
    events_b: Sequence[Dict[str, Any]],
    metric_fn: Callable[[Dict[str, Any]], Any],
    *,
    digits: int = 4,
    on_pair: Optional[Callable] = None,
    allow_legacy_keys: bool = False,
    key_fields: Tuple[str, ...] = ("block", "repeat", "call_index"),
    min_n_p95: int = MIN_N_P95,
    min_n_p99: int = MIN_N_P99,
) -> Dict[str, Any]:
    """Compute paired differences (A - B) matched strictly by `(block, repeat, call_index)`.

    Events without valid pairing keys or with duplicate ambiguous keys are never
    silently paired.
    """
    matched_rows = {}
    a_by_key: Dict[Tuple[Any, ...], List[float]] = defaultdict(list)
    b_by_key: Dict[Tuple[Any, ...], List[float]] = defaultdict(list)
    n_a_ok = 0
    n_b_ok = 0
    unkeyed_a = 0
    unkeyed_b = 0

    for ev in events_a:
        if ev.get("outcome") != "OK":
            continue
        fval = _finite_float(metric_fn(ev))
        if fval is None:
            continue
        n_a_ok += 1
        k = _pair_key(ev, key_fields, allow_legacy_keys)
        if k is None:
            unkeyed_a += 1
            continue
        if on_pair:
            matched_rows["a", k] = ev
        a_by_key[k].append(fval)

    for ev in events_b:
        if ev.get("outcome") != "OK":
            continue
        fval = _finite_float(metric_fn(ev))
        if fval is None:
            continue
        n_b_ok += 1
        k = _pair_key(ev, key_fields, allow_legacy_keys)
        if k is None:
            unkeyed_b += 1
            continue
        if on_pair:
            matched_rows["b", k] = ev
        b_by_key[k].append(fval)

    diffs: List[float] = []
    ambiguous_keys = 0
    matched_keys: set[Tuple[Any, ...]] = set()
    common_keys = set(a_by_key.keys()) & set(b_by_key.keys())
    for k in sorted(common_keys, key=str):
        va_list = a_by_key[k]
        vb_list = b_by_key[k]
        if len(va_list) != 1 or len(vb_list) != 1:
            ambiguous_keys += 1
            continue
        if on_pair:
            on_pair(matched_rows["a", k], matched_rows["b", k])
        matched_keys.add(k)
        diffs.append(va_list[0] - vb_list[0])

    n_pairs = len(diffs)
    return {
        "basis": "paired_by_block_repeat",
        "key_fields": list(key_fields),
        "n_pairs": n_pairs,
        "n_a_ok": n_a_ok,
        "n_b_ok": n_b_ok,
        "unpaired_a": n_a_ok - n_pairs,
        "unpaired_b": n_b_ok - n_pairs,
        "unkeyed_a": unkeyed_a,
        "unkeyed_b": unkeyed_b,
        "ambiguous_keys": ambiguous_keys,
        "diff": summarize_values(
            diffs, digits=digits, min_n_p95=min_n_p95, min_n_p99=min_n_p99
        ),
    }


def paired_fleet_differences(
    events_a: Sequence[Dict[str, Any]],
    events_b: Sequence[Dict[str, Any]],
    metric_fn: Callable[[Dict[str, Any]], Any],
    *,
    node_key: str = "node_onion",
    digits: int = 4,
    allow_legacy_keys: bool = False,
    key_fields: Tuple[str, ...] = ("block", "repeat", "call_index"),
    min_n_p95: int = MIN_N_P95,
    min_n_p99: int = MIN_N_P99,
) -> Dict[str, Any]:
    """Compute paired differences (A - B) grouped by node/block first, then across fleet."""
    a_by_key: Dict[Tuple[Any, ...], List[Tuple[str, float]]] = defaultdict(list)
    b_by_key: Dict[Tuple[Any, ...], List[Tuple[str, float]]] = defaultdict(list)
    n_a_ok = 0
    n_b_ok = 0

    for ev in events_a:
        if ev.get("outcome") != "OK":
            continue
        fval = _finite_float(metric_fn(ev))
        if fval is None:
            continue
        n_a_ok += 1
        k = _pair_key(ev, key_fields, allow_legacy_keys)
        if k is None:
            continue
        node = str(ev.get(node_key) or ev.get("block") or "single")
        a_by_key[k].append((node, fval))

    for ev in events_b:
        if ev.get("outcome") != "OK":
            continue
        fval = _finite_float(metric_fn(ev))
        if fval is None:
            continue
        n_b_ok += 1
        k = _pair_key(ev, key_fields, allow_legacy_keys)
        if k is None:
            continue
        node = str(ev.get(node_key) or ev.get("block") or "single")
        b_by_key[k].append((node, fval))

    all_diffs: List[float] = []
    diffs_by_node: Dict[str, List[float]] = defaultdict(list)
    ambiguous_keys = 0
    common_keys = set(a_by_key.keys()) & set(b_by_key.keys())
    for k in sorted(common_keys, key=str):
        va_list = a_by_key[k]
        vb_list = b_by_key[k]
        if len(va_list) != 1 or len(vb_list) != 1:
            ambiguous_keys += 1
            continue
        node_a, va = va_list[0]
        _, vb = vb_list[0]
        d = va - vb
        all_diffs.append(d)
        diffs_by_node[node_a].append(d)

    per_node_median_diffs: Dict[str, float] = {}
    for node, ds in sorted(diffs_by_node.items()):
        med = percentile(ds, 50.0)
        if med is not None:
            per_node_median_diffs[node] = round(med, digits)

    fleet_vals = list(per_node_median_diffs.values())
    n_pairs = len(all_diffs)
    return {
        "basis": "paired_by_block_repeat",
        "key_fields": list(key_fields),
        "n_pairs": n_pairs,
        "n_nodes_paired": len(fleet_vals),
        "n_a_ok": n_a_ok,
        "n_b_ok": n_b_ok,
        "unpaired_a": n_a_ok - n_pairs,
        "unpaired_b": n_b_ok - n_pairs,
        "ambiguous_keys": ambiguous_keys,
        "fleet_diff": summarize_values(
            fleet_vals, digits=digits, min_n_p95=min_n_p95, min_n_p99=min_n_p99
        ),
        "pooled_diff": summarize_values(
            all_diffs, digits=digits, min_n_p95=min_n_p95, min_n_p99=min_n_p99
        ),
        "per_node_median_diffs": per_node_median_diffs,
    }


def group_by(
    events: Iterable[Dict[str, Any]],
    keys: Tuple[str, ...],
) -> Dict[Tuple[Any, ...], List[Dict[str, Any]]]:
    groups: Dict[Tuple[Any, ...], List[Dict[str, Any]]] = defaultdict(list)
    for ev in events:
        k = tuple(ev.get(f) for f in keys)
        groups[k].append(ev)
    return dict(groups)
