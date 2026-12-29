"""Statistical aggregation helpers for shadebench.

Key methodological invariants:
- Non-OK outcomes (and OBSERVATION log-window records) are NEVER folded into
  latency or throughput percentiles.
- Missing scheduled slots (`MISSING`) are tracked distinctly from attempted
  failures (`TIMEOUT`, `NODE_REFUSED`, `RPC_ERR`, `TRANSPORT_ERR`, `HTTP_BLOCK`).
- Tail percentiles (`p95`, `p99`) are only reported when sample sizes empirically
  support them (`n >= 20` for p95, `n >= 100` for p99); otherwise they are
  suppressed with explicit small-sample warnings.
- For fleet metrics, per-unit medians are computed first, then aggregated across
  units so fast or slow individual units cannot skew pooled distributions. The
  unit is the exit node by default; canopy runs pass `unit_fn` to use the block
  for every arm.
- Cross-arm comparisons use paired differences matched by `(block, repeat, call_index)`
  with explicit pair counts `n`, never unpaired median subtraction. Confounders are
  counted on those matched pairs, not on whole arms.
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
    unit_fn: Optional[Callable[[Dict[str, Any]], str]] = None,
) -> Dict[str, Any]:
    """Compute per-node medians over OK events first, then aggregate across nodes.

    `unit_fn` replaces the node as the grouping unit; the `node` names in the result then count
    those units.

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

    def unit(ev: Dict[str, Any]) -> str:
        return unit_fn(ev) if unit_fn else str(ev.get(node_key) or ev.get("node_id") or "single")

    for ev in non_obs:
        node = unit(ev)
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
        by_node[unit(ev)].append(fval)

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


ADMISSION_MODES = ("book_open", "book_open_and_ticket", "ticket_spend", "plain_tunnel", "unknown")


def _has_retries(ev: Dict[str, Any]) -> bool:
    val = ev.get("client_retries")
    return isinstance(val, int) and val > 0


def _is_ambiguous(ev: Dict[str, Any]) -> bool:
    """The event's log window held several gateways, or several admissions of one kind."""
    books = [b for b in ev.get("session_books_opened") or [] if not b.get("preopened")]
    seen = (ev.get("observed_gateways"), ev.get("admission_timings"), ev.get("tickets_accepted"), books)
    return bool(ev.get("gateway_ambiguous")) or any(len(entries or []) > 1 for entries in seen)


def stratify_by_admission_mode(
    events: Sequence[Dict[str, Any]],
    mode_fn: Callable[[Dict[str, Any]], str],
    metric_fn: Callable[[Dict[str, Any]], Any],
    *,
    node_key: str = "node_onion",
    digits: int = 4,
    min_n_p95: int = MIN_N_P95,
    min_n_p99: int = MIN_N_P99,
    unit_fn: Optional[Callable[[Dict[str, Any]], str]] = None,
) -> Dict[str, Any]:
    """Stratify latency by admission mode so book-open proofs are never blended with ticket spends.

    `retry_events` and `ambiguous_events` say why a window's mode may be unknown.
    """
    groups: Dict[str, List[Dict[str, Any]]] = {mode: [] for mode in ADMISSION_MODES}
    for ev in events:
        if ev.get("outcome") == OBSERVATION_OUTCOME:
            continue
        groups.setdefault(mode_fn(ev), []).append(ev)
    out: Dict[str, Any] = {}
    for mode, evs in groups.items():
        agg = fleet_aggregate(
            evs, metric_fn, node_key=node_key, digits=digits,
            min_n_p95=min_n_p95, min_n_p99=min_n_p99, unit_fn=unit_fn,
        )
        out[mode] = {
            "n": agg["pooled"]["n"],
            "retry_events": sum(1 for e in evs if _has_retries(e)),
            "ambiguous_events": sum(1 for e in evs if _is_ambiguous(e)),
            "outcomes": agg["outcomes"],
            "latency_s_fleet": agg["fleet"],
            "latency_s_pooled": agg["pooled"],
        }
    return out


def tor_impl_family(tor_impl: Optional[str]) -> str:
    s = str(tor_impl or "").strip().lower()
    if not s or s == "unknown":
        return "unknown"
    if s == "none":
        return "none"
    if "arti" in s:
        return "arti"
    if "c-tor" in s or "c_tor" in s or "ctor" in s:
        return "c-tor"
    return s


def count_pair_confounders(
    pairs: Iterable[Tuple[Dict[str, Any], Dict[str, Any]]],
) -> Dict[str, int]:
    """Count state, routing and Tor client differences over matched `(event_a, event_b)` pairs."""
    counts = {
        "cold_vs_warm_pairs": 0,
        "tor_state_unverified_pairs": 0,
        "pinned_pairs": 0,
        "different_tor_impl_pairs": 0,
    }
    for pair in pairs:
        proxied = [e for e in pair if e.get("arm") != "direct"]
        if {e.get("tor_state_mode") for e in pair} == {"cold", "warm"}:
            counts["cold_vs_warm_pairs"] += 1
        if any(e.get("tor_state_mode") in (None, "", "unknown") for e in proxied):
            counts["tor_state_unverified_pairs"] += 1
        if any(e.get("arm") == "shadenet" and e.get("routing_mode") == "pinned" for e in pair):
            counts["pinned_pairs"] += 1
        # A direct arm has no Tor client, and an unknown one cannot be compared.
        families = {tor_impl_family(e.get("tor_impl")) for e in pair}
        if len(families) == 2 and not families & {"none", "unknown"}:
            counts["different_tor_impl_pairs"] += 1
    return counts


def pair_state_confounders(counts: Dict[str, int]) -> List[str]:
    """Confounder names for the counts of `count_pair_confounders`."""
    names = {
        "cold_vs_warm_pairs": "cold_vs_warm_tor_state",
        "tor_state_unverified_pairs": "tor_state_unverified",
        "pinned_pairs": "pinned_no_failover",
    }
    return [name for key, name in names.items() if counts[key] > 0]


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


_Pair = Tuple[Dict[str, Any], Dict[str, Any], float]


def _match_pairs(
    events_a: Sequence[Dict[str, Any]],
    events_b: Sequence[Dict[str, Any]],
    metric_fn: Callable[[Dict[str, Any]], Any],
    key_fields: Tuple[str, ...],
    allow_legacy_keys: bool,
) -> Tuple[List[_Pair], Dict[str, Any]]:
    """Match OK events one to one by key. Returns [(event_a, event_b, a - b)] and the accounting.

    `unpaired_*` counts every measured OK event outside a pair. `unmatched_*` is the part of it
    whose key is valid but absent from the other arm; the rest is unkeyed or ambiguous.
    """

    def index(events: Sequence[Dict[str, Any]]):
        by_key: Dict[Tuple[Any, ...], List[Tuple[Dict[str, Any], float]]] = defaultdict(list)
        n_ok = unkeyed = 0
        for ev in events:
            if ev.get("outcome") != "OK":
                continue
            fval = _finite_float(metric_fn(ev))
            if fval is None:
                continue
            n_ok += 1
            k = _pair_key(ev, key_fields, allow_legacy_keys)
            if k is None:
                unkeyed += 1
            else:
                by_key[k].append((ev, fval))
        return by_key, n_ok, unkeyed

    a_by_key, n_a_ok, unkeyed_a = index(events_a)
    b_by_key, n_b_ok, unkeyed_b = index(events_b)
    pairs: List[_Pair] = []
    ambiguous_keys = 0
    for k in sorted(a_by_key.keys() & b_by_key.keys(), key=str):
        if len(a_by_key[k]) != 1 or len(b_by_key[k]) != 1:
            ambiguous_keys += 1
            continue
        (ev_a, va), (ev_b, vb) = a_by_key[k][0], b_by_key[k][0]
        pairs.append((ev_a, ev_b, va - vb))

    counts = count_pair_confounders((a, b) for a, b, _ in pairs)
    return pairs, {
        "basis": "paired_by_block_repeat",
        "key_fields": list(key_fields),
        "n_pairs": len(pairs),
        "n_a_ok": n_a_ok,
        "n_b_ok": n_b_ok,
        "unpaired_a": n_a_ok - len(pairs),
        "unpaired_b": n_b_ok - len(pairs),
        "unmatched_a": sum(len(v) for k, v in a_by_key.items() if k not in b_by_key),
        "unmatched_b": sum(len(v) for k, v in b_by_key.items() if k not in a_by_key),
        "unkeyed_a": unkeyed_a,
        "unkeyed_b": unkeyed_b,
        "ambiguous_keys": ambiguous_keys,
        "pair_confounder_counts": counts,
        "confounders": pair_state_confounders(counts),
    }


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
    pairs, info = _match_pairs(events_a, events_b, metric_fn, key_fields, allow_legacy_keys)
    if on_pair:
        for ev_a, ev_b, _ in pairs:
            on_pair(ev_a, ev_b)
    return {
        **info,
        "diff": summarize_values(
            [d for _, _, d in pairs], digits=digits, min_n_p95=min_n_p95, min_n_p99=min_n_p99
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
    unit_fn: Optional[Callable[[Dict[str, Any]], str]] = None,
) -> Dict[str, Any]:
    """Compute paired differences (A - B) grouped by node (or `unit_fn`) first, then across fleet."""
    pairs, info = _match_pairs(events_a, events_b, metric_fn, key_fields, allow_legacy_keys)
    all_diffs = [d for _, _, d in pairs]
    diffs_by_node: Dict[str, List[float]] = defaultdict(list)
    for ev_a, _, d in pairs:
        node = unit_fn(ev_a) if unit_fn else str(ev_a.get(node_key) or ev_a.get("block") or "single")
        diffs_by_node[node].append(d)

    per_node_median_diffs: Dict[str, float] = {}
    for node, ds in sorted(diffs_by_node.items()):
        med = percentile(ds, 50.0)
        if med is not None:
            per_node_median_diffs[node] = round(med, digits)

    fleet_vals = list(per_node_median_diffs.values())
    return {
        **info,
        "n_nodes_paired": len(fleet_vals),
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
