"""Aligned latency probes and rotating, non-overlapping bulk measurements."""
from __future__ import annotations

import concurrent.futures
import json
import inspect
import math
from ..sink import verify_download
import threading
from contextlib import ExitStack
import pathlib
import random
import secrets
import shutil
import tempfile
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..core import (
    LIVE_BLOCK_MESSAGE,
    RunWriter,
    ShadeNetClient,
    SlotStateError,
    TorManager,
    _build_proxy_config,
    arti_state_preexisting,
    classify_attempt,
    discover_canopy_nodes,
    external_tor_state,
    make_deterministic_payload,
    read_log_slice,
    run_curl_keepalive_series,
    run_curl_single,
    stray_slot_dirs,
    tor_impl_source,
    utc_now_iso,
    verified_shadenet_tor_impl,
    verified_tor_impl,
)

DEFAULT_WORKLOADS: Dict[str, Any] = {
    "fresh_10k": {"bytes": 10_000, "repeats": 5, "timeout_s": 90},
    "keepalive_10k": {"bytes": 10_000, "calls": 10, "timeout_s": 90},
    "dl_100k": {"bytes": 100_000, "repeats": 2, "timeout_s": 90},
    "dl_1m": {"bytes": 1_000_000, "repeats": 2, "timeout_s": 90},
    "dl_10m": {"bytes": 10_000_000, "repeats": 2, "timeout_s": 120},
    "ul_450k": {"bytes": 450_000, "repeats": 2, "timeout_s": 90},
    "ul_1m": {"bytes": 1_000_000, "repeats": 2, "timeout_s": 120},
    "fanout_4x100k": {"bytes": 100_000, "concurrency": 4, "rounds": 2, "timeout_s": 90},
}

ARMS = ("direct", "tor", "shadenet", "plain_onion")
ROUTING_MODES = ("canopy", "pinned")
DEFAULT_BLOCKS = 5

# Validity floor of the post-TTFB transfer rate, payload / (total_s - ttfb_s). A small body can
# arrive in one buffered read with the first byte, and a very short window is mostly timer noise,
# so either would give an arbitrary rate.
MIN_TRANSFER_BYTES = 100_000
MIN_TRANSFER_WINDOW_S = 0.05

_TOR_FIELDS = ("tor_impl", "tor_impl_source", "tor_state_mode", "tor_state_source")


def _unverified_arm_info(arm: str) -> Dict[str, Any]:
    return dict.fromkeys(_TOR_FIELDS, "none" if arm == "direct" else "unknown")


def _tor_fields(info: Dict[str, Any]) -> Dict[str, Any]:
    return {k: info[k] for k in _TOR_FIELDS}


def _is_serial(workload: str) -> bool:
    return workload.startswith(("dl_", "ul_", "fanout_"))


def _rounds(spec: Dict[str, Any]) -> int:
    return int(spec.get("rounds", spec.get("repeats", 1)))


def scheduled_slots(workload: str, spec: Dict[str, Any]) -> List[Tuple[str, int, int]]:
    """(event workload, repeat, call_index) of every scored row one arm owes in one block.

    A fan-out round is one scored row; its streams are unscored. Reuse of a keep-alive call that
    never ran is unknown, so those slots use the same name as calls missing from a series.
    """
    slots = []
    for repeat in range(1, _rounds(spec) + 1):
        if workload == "keepalive_10k":
            slots += [(f"{workload}_{'unknown' if i else 'first'}", repeat, i) for i in range(int(spec["calls"]))]
        else:
            slots.append((workload, repeat, 0))
    return slots


def schedule_meta(blocks: int, arms: Sequence[str], workloads: Dict[str, Any]) -> Dict[str, Any]:
    """What the run owes, so a checker can derive the scored row count without the events."""
    by_workload = {k: len(scheduled_slots(k, spec)) for k, spec in workloads.items()}
    slots = sum(by_workload.values())
    return dict(scheduled_blocks=blocks, slots_per_block=slots, slots_per_block_by_workload=by_workload,
                scheduled_scored_rows=blocks * len(arms) * slots)


def resolve_routing(
    routing: Optional[str],
    onion: Optional[str],
    mode: str = "quick",
    node_count: Optional[int] = None,
    blocks: Optional[int] = None,
) -> str:
    """Resolve canopy vs pinned routing mode and reject contradictory CLI flags."""
    resolved = routing or ("pinned" if onion else "canopy")
    if resolved not in ROUTING_MODES:
        raise ValueError(f"unknown routing mode: {resolved}")
    if any(n is not None and n < 1 for n in (node_count, blocks)):
        raise ValueError("--nodes and --blocks must be at least 1")
    if resolved == "canopy":
        if onion:
            raise ValueError("--onion pins an exit and cannot be combined with --routing canopy")
        if mode == "full":
            raise ValueError("--mode full pins every canopy exit; pass --routing pinned")
        if node_count is not None and blocks is not None and node_count != blocks:
            raise ValueError("--nodes and --blocks disagree; in canopy mode both set the block count")
    elif blocks is not None:
        raise ValueError("--blocks applies to --routing canopy; use --nodes for pinned exit sampling")
    return resolved


def workload_order(names: Sequence[str], seed: int, block: int, shuffle: bool) -> List[str]:
    """Deterministic per-block workload order seeded by (seed, block)."""
    order = list(names)
    if shuffle:
        random.Random(f"{seed}:{block}").shuffle(order)
    return order


def _mbps(byte_count: int, seconds: float) -> Optional[float]:
    if byte_count <= 0 or seconds <= 0:
        return None
    return byte_count * 8 / seconds / 1_000_000


def run_dataplane(
    *,
    run_dir: pathlib.Path,
    target: str,
    mode: str = "quick",
    arms: Sequence[str] = ("direct", "tor", "shadenet"),
    onion: Optional[str] = None,
    node_count: Optional[int] = None,
    seed: int = 42,
    shadenet_bin: Optional[str] = None,
    warm_state: bool = False,
    workloads_override: Optional[Dict[str, Any]] = None,
    selected_workloads: Optional[Sequence[str]] = None,
    ready_timeout_s: float = 300.0,
    slot_key: Optional[str] = None,
    allow_first_use: bool = False,
    allowed_binary_sha256: Optional[Sequence[str]] = None,
    pace_s: float = 0.0,
    quiet: bool = False,
    routing: Optional[str] = None,
    blocks: Optional[int] = None,
    warm_state_dir: Optional[pathlib.Path] = None,
    shuffle_workloads: bool = False,
) -> pathlib.Path:
    routing_mode = resolve_routing(routing, onion, mode, node_count, blocks)
    workloads = {k: dict(v) for k, v in DEFAULT_WORKLOADS.items()}
    if workloads_override:
        for k, v in workloads_override.items():
            if k in workloads and isinstance(v, dict):
                workloads[k].update(v)
    active_wls = list(dict.fromkeys(selected_workloads or workloads))
    arms_list = list(arms)

    writer = RunWriter(run_dir)
    with ExitStack() as stack:
        stack.callback(writer.close)
        payload_dir = stack.enter_context(tempfile.TemporaryDirectory(prefix="shadebench-payloads-"))
        # Prepare deterministic upload payload files once
        upload_files: Dict[str, pathlib.Path] = {}
        for wl in ("ul_450k", "ul_1m"):
            if wl in active_wls:
                p = pathlib.Path(payload_dir) / f"{wl}.bin"
                make_deterministic_payload(p, int(workloads[wl]["bytes"]))
                upload_files[wl] = p

        # Determine block plan: canopy (client-selected with failover) vs pinned (per-exit)
        nodes: List[Dict[str, Any]] = []
        block_onions: List[Optional[str]] = []
        if routing_mode == "canopy":
            n_blocks = blocks or node_count or (DEFAULT_BLOCKS if "shadenet" in arms_list else 1)
            block_onions = [None] * n_blocks
        elif onion:
            for item in [x.strip() for x in onion.split(",") if x.strip()]:
                nodes.append({"onion": item, "version": None, "region": None, "admit": []})
        elif "shadenet" in arms_list:
            if not quiet:
                print("Discovering signed canopy directory via ShadeNet client...", flush=True)
            all_nodes = discover_canopy_nodes(
                log_path=writer.client_log_path,
                shadenet_bin=shadenet_bin,
                ready_timeout_s=ready_timeout_s,
                slot_key=slot_key,
                allow_first_use=allow_first_use,
                allowed_binary_sha256=allowed_binary_sha256,
            )
            rng = random.Random(seed)
            if mode == "full":
                nodes = list(all_nodes)
                rng.shuffle(nodes)
            else:
                want = node_count if node_count is not None else DEFAULT_BLOCKS
                nodes = rng.sample(all_nodes, min(want, len(all_nodes)))
        else:
            nodes = [{"onion": "local", "version": None, "region": None, "admit": []}]

        if routing_mode == "pinned":
            block_onions = [n["onion"] for n in nodes]
        if not block_onions:
            raise ValueError('no benchmark nodes')
        orders = [
            workload_order(active_wls, seed, b, shuffle_workloads)
            for b in range(1, len(block_onions) + 1)
        ]
        meta: Dict[str, Any] = dict(
            suite='dataplane',
            mode=mode,
            routing_mode=routing_mode,
            blocks=len(block_onions),
            arms=arms_list,
            pace_s=pace_s,
            target=target,
            seed=seed,
            warm_state=bool(warm_state or warm_state_dir),
            warm_state_persistent=warm_state_dir is not None,
            shuffle_workloads=shuffle_workloads,
            workload_orders=orders,
            nodes=nodes,
            shadenet_bin=shadenet_bin,
            workloads={k: workloads[k] for k in active_wls},
            **schedule_meta(len(block_onions), arms_list, {k: workloads[k] for k in active_wls}),
        )
        writer.write_meta(meta)
        warm_path = None
        if warm_state_dir is not None:
            # Caller-owned persistent Arti/cache directory across runs; never auto-deleted.
            warm_path = pathlib.Path(warm_state_dir).expanduser()
        elif warm_state:
            warm_path = pathlib.Path(tempfile.mkdtemp(prefix="shadebench-warm-"))

            def _cleanup_warm(p: pathlib.Path = warm_path) -> None:
                # Never delete stray RLN slot state if a client ignored the pinned directory.
                if stray_slot_dirs(p):
                    return
                shutil.rmtree(p, ignore_errors=True)

            stack.callback(_cleanup_warm)
        for block, node_onion in enumerate(block_onions, 1):
            with ExitStack() as resources:
                context = dict(
                    suite='dataplane',
                    block=block,
                    routing_mode=routing_mode,
                    node_onion=node_onion,
                )
                if routing_mode == 'canopy':
                    # Every arm is aggregated by block here, whichever exit served it.
                    context['node_id'] = f'block-{block}'
                configs, cursor = _configure(resources, writer, context, arms_list,
                                             shadenet_bin, ready_timeout_s, warm_path,
                                             slot_key=slot_key, allow_first_use=allow_first_use,
                                             allowed_binary_sha256=allowed_binary_sha256)
                _record_arm_info(writer, meta, cursor)
                _run_block(writer, context, configs, cursor, target,
                           {k: workloads[k] for k in orders[block - 1]}, upload_files,
                           quiet, run_curl_single, pace_s)
    return run_dir


def _record_arm_info(writer, meta, cursor):
    """Persist per-arm Tor implementation, state, and versions into meta.json.

    Tor state is kept per block. The per-arm value is `mixed` when blocks differ, so a later warm
    block never hides an earlier cold one.
    """
    for arm, info in (cursor.get('arm_info') or {}).items():
        for key in ('tor_impl', 'tor_impl_source'):
            known = meta.setdefault(key + '_by_arm', {})
            if arm not in known or info[key] != 'unknown':
                known[arm] = info[key]
        history = meta.setdefault('tor_state_by_block', {}).setdefault(arm, [])
        history.append({'block': cursor.get('block'), 'tor_state_mode': info['tor_state_mode'],
                        'tor_state_source': info['tor_state_source']})
        for key in ('tor_state_mode', 'tor_state_source'):
            values = {h[key] for h in history}
            meta.setdefault(key + '_by_arm', {})[arm] = values.pop() if len(values) == 1 else 'mixed'
        for key in ('tor_version', 'shadenet_version'):
            if info.get(key):
                meta[key] = info[key]
    writer.write_meta(meta)


def _base(context, arm, workload, repeat=0, index=0):
    return dict(context, timestamp=utc_now_iso(), arm=arm, workload=workload,
                **_unverified_arm_info(arm), observed_gateway=None, observed_gateways=[],
                gateway_ambiguous=False,
                repeat=repeat, call_index=index,
                scored=False, node_version=None, exit_ip=None, remote_ip=None,
                curl_peer_ip=None, destination_ip=None, reuse_mode='unknown',
                payload_bytes_down=None, payload_bytes_up=None, down_mbps=None,
                transfer_s=None, transfer_down_mbps=None, transfer_excluded_reason=None,
                up_mbps=None, curl={'total_s': None}, target_url=None,
                error='', refusal_reason=None, block_kind=None,
                admission_mode='unknown' if arm == 'shadenet' else 'not_applicable',
                admission_source=None, admission_timings=[], timing_scope=None,
                admission_phases=None, node_timing=None, client_retries=None)


def _serving_gateways(parsed):
    """Distinct gateway onions (without port) in every kind of admission event of a log window."""
    entries = [*(parsed.get('tickets_accepted') or []), *(parsed.get('admission_timings') or []),
               *_request_books(parsed)]
    return list(dict.fromkeys(str(e['gateway']).rsplit(':', 1)[0] for e in entries if e.get('gateway')))


def _request_books(parsed):
    return [b for b in parsed.get('session_books_opened') or [] if not b.get('preopened')]


def _set_gateways(event, gateways):
    """List every gateway seen; name one as the serving exit only when it was the only one."""
    gateway = gateways[0] if len(gateways) == 1 else None
    event.update(observed_gateways=list(gateways), observed_gateway=gateway,
                 gateway_ambiguous=len(gateways) > 1)
    if event.get('routing_mode') == 'canopy':
        event['node_onion'] = gateway


def _share_gateway(events, window, parsed):
    """Propagate observed gateway to series events only when one exit clearly served them."""
    if window.get('gateway_ambiguous'):
        for event in events:
            if event.get('outcome') == 'OK':
                _set_gateways(event, window['observed_gateways'])
        return
    gateway = window.get('observed_gateway')
    opened = sum(1 for e in events if ((e.get('curl') or {}).get('num_connects') or 0) > 0)
    if (
        gateway
        and opened
        and not parsed.get('client_retries')
        and len(parsed.get('tickets_accepted') or []) >= opened
    ):
        for event in events:
            if event.get('outcome') == 'OK':
                _set_gateways(event, [gateway])


def _window_admission_mode(parsed):
    """Return (admission_mode, admission_source) for a window that holds one request.

    Retries, several gateways or several admissions of one kind cannot be tied to the request, so
    they stay unknown.
    """
    unknown = ('unknown', None)
    if parsed.get('client_retries') or len(_serving_gateways(parsed)) > 1:
        return unknown
    timings = parsed.get('admission_timings') or []
    if timings:
        kind = timings[0].get('kind')
        if len(timings) > 1 or not kind:
            return unknown
        return {'session': 'book_open', 'ticket': 'ticket_spend',
                'tunnel': 'plain_tunnel'}.get(kind, kind), 'admission_timing'
    # v0.7.5 emits session book opened / ticket accepted rather than PR #532 admission timing.
    counts = len(_request_books(parsed)), len(parsed.get('tickets_accepted') or [])
    mode = {(1, 0): 'book_open', (0, 1): 'ticket_spend', (1, 1): 'book_open_and_ticket'}.get(counts)
    return (mode, 'v075_events') if mode else unknown


def _window(event, parsed, scope):
    # Log offsets delimit observations, not causal request IDs.
    queued = parsed.get('queued_tunnels') or []
    queue_waits = parsed.get('queue_waits') or []
    if parsed.get('queued_s') is not None:
        event['queued_s'] = parsed['queued_s']
    if isinstance(queued, list):
        waits = [q.get('queued_s') if isinstance(q, dict) else q for q in queued]
        if waits and all(isinstance(v, (float, int)) for v in waits):
            event['queued_s'] = sum(waits)
        queued = len(queued)
    event['queue_waits'] = list(queue_waits) if isinstance(queue_waits, list) else []
    event['queued_tunnel_count'] = max(event.get('queued_tunnel_count', 0), int(queued), len(event['queue_waits']))
    event['budget_held'] = bool(event.get('budget_held') or event['queued_tunnel_count'] > 0 or event['queue_waits'])
    _set_gateways(event, _serving_gateways(parsed))
    timings = parsed.get('admission_timings') or []
    event.update(admission_timings=timings, timing_scope=scope,
                 timing_correlation='unverified', client_retries=parsed.get('client_retries'),
                 member_set_fetches=parsed.get('member_set_fetches', []),
                 session_books_opened=parsed.get('session_books_opened', []),
                 tickets_accepted=parsed.get('tickets_accepted', []),
                 refusal_count=len(parsed.get('node_refused') or []),
                 rpc_error_count=len(parsed.get('rpc_errors') or []))
    if scope == 'single_window':
        event['admission_mode'], event['admission_source'] = _window_admission_mode(parsed)


def _configure(stack, writer, context, arms, binary, timeout, warm=None,
               plain=None, client_cls=None, tor_cls=None,
               slot_key=None, allow_first_use=False, allowed_binary_sha256=None):
    if not arms or len(set(arms)) != len(arms) or set(arms) - set(ARMS):
        raise ValueError('invalid arms')
    path = writer.client_log_path
    offset = path.stat().st_size if path.exists() else 0
    arm_info = {arm: _unverified_arm_info(arm) for arm in arms}
    bootstrap_failed = {}
    cursor = {'offset': offset, 'arm_info': arm_info, 'block': context.get('block'),
              'bootstrap_failed': bootstrap_failed}

    def drain_tail():
        _, parsed = read_log_slice(path, cursor['offset'], final=True)
        if any(parsed.get(k) for k in ('admission_timings', 'session_books_opened', 'tickets_accepted')):
            tail = _base(context, 'shadenet', 'admission_window')
            tail.update(
                outcome='OBSERVATION',
                source_workload=None,
                **_tor_fields(arm_info['shadenet']),
            )
            _window(tail, parsed, 'shutdown_window')
            writer.write_event(tail)

    configs = {}
    for arm in arms:
        if arm == 'direct':
            configs[arm] = ''
            continue
        if arm == 'plain_onion':
            if not plain:
                raise ValueError('plain_onion requires proxy')
            configs[arm] = _build_proxy_config(arm, plain_onion_proxy=plain)
            continue
        event = _base(context, arm, 'client_bootstrap')
        client = None
        manager = None
        info = arm_info[arm]
        if arm == 'shadenet':
            # Read before the launch: only a bootstrap that already succeeded here makes it warm.
            preexisting = arti_state_preexisting(warm)
            info.update(tor_state_mode='warm' if preexisting else 'cold', tor_state_source='observed')
            event['tor_state_preexisting'] = preexisting
        start = time.monotonic()
        try:
            if arm == 'tor':
                manager = (tor_cls or TorManager)()
                stack.callback(manager.stop)
                configs[arm] = _build_proxy_config(arm, tor_socks=manager.start(),
                                                  tor_circuit_user=secrets.token_hex(8))
                event['tor_external'] = manager.external
            else:
                client_kwargs = dict(
                    log_path=path,
                    shadenet_bin=binary,
                    ready_timeout_s=timeout,
                    warm_state_dir=warm,
                    slot_key=slot_key,
                    allow_first_use=allow_first_use,
                )
                if allowed_binary_sha256 is not None:
                    client_kwargs["allowed_binary_sha256"] = allowed_binary_sha256
                client = (client_cls or ShadeNetClient)(**client_kwargs)
                stack.callback(drain_tail)
                stack.callback(client.stop)
                addr, _ = client.start(onion=context.get('node_onion'), no_warm=False)
                configs[arm] = _build_proxy_config(arm, shadenet_listen=addr,
                                                  shadenet_token=client.proxy_token())
                event.update(ready_ms=client.ready_ms)
            event['outcome'] = 'OK'
        except SlotStateError:
            raise
        except (RuntimeError, OSError, ValueError) as exc:
            if str(exc) == LIVE_BLOCK_MESSAGE:
                raise
            configs.pop(arm, None)
            event.update(outcome='TRANSPORT_ERR', error=type(exc).__name__)
            bootstrap_failed[arm] = type(exc).__name__
        event['bootstrap_s'] = time.monotonic() - start
        if arm == 'tor' and manager is not None:
            external = manager.external is True
            launched = not external and event['outcome'] == 'OK'
            tor_ver = getattr(manager, 'tor_version', None)
            impl = verified_tor_impl(tor_ver, launched=launched)
            state, state_source = external_tor_state() if external else ('cold', 'observed')
            info.update(
                tor_state_mode=state,
                tor_state_source=state_source,
                tor_version=tor_ver,
                tor_impl=impl,
                tor_impl_source=tor_impl_source(impl, launched),
            )
            event.update(tor_version=tor_ver)
        if arm == 'shadenet':
            event['tor_ready'] = getattr(client, 'tor_ready', None)
            offset, parsed = read_log_slice(path, offset)
            _window(event, parsed, 'bootstrap_window')
            sh_ver = getattr(client, 'version', None)
            impl = verified_shadenet_tor_impl(sh_ver, bool(parsed.get('arti_bootstrapped')))
            info.update(shadenet_version=sh_ver, tor_impl=impl,
                        tor_impl_source=tor_impl_source(impl, launched=True))
            event.update(shadenet_version=sh_ver)
        event.update(_tor_fields(info))
        writer.write_event(event)
    cursor['offset'] = offset
    return configs, cursor


def _ack(body, expected):
    def unique(pairs):
        if len(dict(pairs)) != len(pairs):
            raise ValueError('duplicate key')
        return dict(pairs)
    try:
        doc = json.loads(body, object_pairs_hook=unique)
    except (TypeError, ValueError, RecursionError):
        return False
    return (isinstance(doc, dict) and doc.get('ok') is True
            and type(doc.get('bytes_received')) is int and doc['bytes_received'] == expected)


def _transfer_window(byte_count, total_s, ttfb_s):
    """Return (transfer_s, excluded_reason) for the post-TTFB part of an OK download."""
    if byte_count < MIN_TRANSFER_BYTES:
        return None, 'below_min_bytes'
    for value in (total_s, ttfb_s):
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
            return None, 'invalid_ttfb'
    if ttfb_s <= 0 or total_s <= ttfb_s:
        return None, 'invalid_ttfb'
    window = round(total_s - ttfb_s, 6)  # curl reports microseconds
    if window < MIN_TRANSFER_WINDOW_S:
        return None, 'below_min_window'
    return window, None


def _transfer(event, url, result, expected, upload=False):
    m, body, timeout = result
    event.update(target_url=url, scored=event['workload'] != 'warmup', expected_bytes=expected)
    if not upload:
        event.update(content_verified=bool(m and m.get('content_verified') is True),
                     content_checked=bool(m and 'content_verified' in m))
    if m and (m.get('x_shadenet_queued') is not None or m.get('queued') is True):
        value = m.get('x_shadenet_queued')
        if value is not None:
            try:
                event['queued_s'] = float(value)
            except (ValueError, TypeError):
                pass
        event['queued_tunnel_count'] = 1 if (m.get('queued') is True or (event.get('queued_s') or 0) > 0) else 0
        if event['queued_tunnel_count'] > 0:
            event['budget_held'] = True
    if not m or m.get('missing') or m.get('missing_record'):
        event.update(outcome='TIMEOUT' if timeout else 'MISSING', error='no transfer record')
        return event
    oc, ref, block, error = classify_attempt(m['curl_exit'], m['http_code'], m.get('errormsg', ''),
        body_snippet=body, timed_out=timeout)
    count = m.get('size_upload' if upload else 'size_download')
    if oc == 'OK' and (m['http_code'] != 200 or type(count) is not int or count != expected
                       or (upload and (not _ack(body, expected)
                                       or m.get('size_download') != len(body.encode('utf-8'))))):
        oc, error = 'TRANSPORT_ERR', 'invalid status, payload length or sink acknowledgement'
    if oc == 'OK' and not upload and m.get('content_verified') is False:
        oc, error = 'TRANSPORT_ERR', 'download content hash mismatch'
    peer = m.get('remote_ip')
    dest = peer if event['arm'] == 'direct' else None
    curl = {name+'_s': m.get('time_'+key) for name, key in zip(
        ('dns','connect','tls','pretransfer','ttfb','total'),
        ('namelookup','connect','appconnect','pretransfer','starttransfer','total'))}
    curl.update({k: m.get(k) for k in ('num_connects','http_code','curl_exit','size_download','size_upload','http_version')})
    event.update(curl=curl, outcome=oc, refusal_reason=ref, block_kind=block, error=error,
                 curl_peer_ip=peer, destination_ip=dest, remote_ip=dest,
                 payload_bytes_up=m.get('size_upload') if upload else 0,
                 payload_bytes_down=0 if upload else m.get('size_download'))
    for direction, key in [('down', 'speed_download'), ('up', 'speed_upload')]:
        if m.get(key) is not None:
            curl[f'speed_{direction}_bps'] = 8 * m[key]
    if oc == 'OK' and curl['total_s']:
        event['up_mbps' if upload else 'down_mbps'] = _mbps(count, curl['total_s'])
    if oc == 'OK' and not upload:
        window, reason = _transfer_window(count, curl['total_s'], curl['ttfb_s'])
        event.update(transfer_s=window, transfer_excluded_reason=reason,
                     transfer_down_mbps=None if window is None else _mbps(count, window))
    if type(m.get('num_connects')) is int and m['num_connects'] > 0:
        event['reuse_mode'] = 'new_connection'
    elif type(m.get('num_connects')) is int and m['num_connects'] == 0 and event['call_index'] and event['workload'].startswith('keepalive') and m['http_code']:
        event['reuse_mode'] = 'keepalive_reuse'
    return event


def _series(context, arm, repeat, cfg, url, spec):
    urls = [f'{url}?ka={i}' for i in range(int(spec['calls']))]
    rows, timeout = run_curl_keepalive_series(urls=urls, arm=arm, timeout_s=spec['timeout_s'], proxy_cfg=cfg)
    by_index = {}
    for i, row in enumerate(rows):
        slot = row.get('urlnum', i) if row else i
        by_index[slot] = row if slot not in by_index else None
    events = []
    interrupted = any(r and r.get('transfer_state') == 'timed_out' for r in by_index.values())
    for i, target in enumerate(urls):
        row = by_index.get(i) or {}
        event = _base(context, arm, 'keepalive_10k', repeat, i)
        state = row.get('transfer_state')
        missing = (not row or row.get('missing') or row.get('missing_record')
                   or not any(row.get(k) for k in ('http_code', 'time_total', 'num_connects')))
        timed = state == 'timed_out' or (state != 'not_attempted' and row.get('curl_exit') == 28)
        if missing and not state and timeout and not interrupted:
            timed = True
        interrupted |= timed
        event['transfer_state'] = state or ('timed_out' if timed else 'not_attempted' if missing else 'complete')
        if missing or state == 'not_attempted':
            row = None
        _transfer(event, target, (row, '', timed), int(spec['bytes']))
        suffix = {'new_connection': 'reconnect', 'keepalive_reuse': 'reuse'}.get(event['reuse_mode'], 'unknown')
        event['workload'] += '_' + (suffix if i else 'first')
        event.update(series_timeout=timeout, timing_unit='series')
        events.append(event)
    return events


def _measure(context, arm, cfg, base, workload, spec, repeat, upload, single, barrier):
    n = int(spec['bytes'])
    url = f'{base}/sink' if upload else f'{base}/bytes/{n}'
    if workload == 'phase_probe':
        url += f'?p={repeat}'

    def request(target):
        with ExitStack() as files:
            options = {}
            if not upload and 'save_body_path' in inspect.signature(single).parameters:
                folder = files.enter_context(tempfile.TemporaryDirectory(prefix='shadebench-body-'))
                options['save_body_path'] = pathlib.Path(folder) / 'body'
            started = time.monotonic()
            m, body, timeout = single(url=target, arm=arm, timeout_s=spec['timeout_s'], proxy_cfg=cfg,
                                     method='POST' if upload else 'GET', upload_file=upload,
                                     capture_body=bool(upload), no_keepalive=True, **options)
            ended = time.monotonic()
            if options and m and m.get('curl_exit') == 0 and m.get('http_code') == 200:
                try:
                    with options['save_body_path'].open('rb') as stream:
                        verified = verify_download(n, iter(lambda: stream.read(65536), b''))
                except OSError:
                    verified = False
                m = dict(m, content_verified=verified)
            return (m, body, timeout), started, ended

    if barrier:
        barrier.wait(timeout=30)
    start = time.monotonic()
    if workload == 'keepalive_10k':
        events = _series(context, arm, repeat, cfg, url, spec)
    elif workload == 'fanout_4x100k':
        count = int(spec['concurrency'])
        urls = [f'{url}?fo={repeat}-{i}' for i in range(count)]
        with concurrent.futures.ThreadPoolExecutor(count) as pool:
            results = list(pool.map(request, urls))
        end = max(r[2] for r in results)
        wall = end - start
        events = [_transfer(_base(context, arm, workload+'_stream', repeat, i), urls[i], result[0], n)
                  for i, result in enumerate(results)]
        for event, (_, stream_start, stream_end) in zip(events, results):
            event.update(scored=False, timing_unit='round', stream_started_monotonic_s=stream_start,
                         stream_ended_monotonic_s=stream_end)
        failures = [e for e in events if e['outcome'] != 'OK']
        total = (count - len(failures)) * n
        summary = _base(context, arm, workload, repeat)
        summary.update(scored=True, timing_unit='round', curl={'total_s': wall}, round_wall_s=wall,
                       streams=count, streams_ok=count-len(failures), payload_bytes_down=total,
                       outcome=failures[0]['outcome'] if failures else 'OK',
                       error=f'{len(failures)} streams failed' if failures else '',
                       down_mbps=None if failures else _mbps(total, wall))
        summary.update(queued_s=sum(e.get('queued_s', 0) for e in events),
                       content_verified=all(e['content_verified'] for e in events),
                       content_checked=all(e['content_checked'] for e in events),
                       queued_tunnel_count=sum(e.get('queued_tunnel_count', 0) for e in events))
        events.append(summary)
        return start, end, events
    else:
        result, start, end = request(url)
        event = _transfer(_base(context, arm, workload, repeat), url, result, n, bool(upload))
        return start, end, [event]
    return start, time.monotonic(), events


def _write_missing(writer, context, arm, workloads, reason, info, quiet):
    """Record every scored slot of an arm that cannot run, so it stays in the denominator."""
    for name, spec in workloads.items():
        for label, repeat, index in scheduled_slots(name, spec):
            event = _base(context, arm, label, repeat, index)
            event.update(_tor_fields(info) if info else {})
            event.update(outcome='MISSING', scored=True, error=reason, error_detail=reason,
                         expected_bytes=int(spec['bytes']), first_request=False,
                         schedule='serial_rotating' if _is_serial(name) else 'parallel')
            writer.write_event(event)
    if not quiet:
        print(arm, 'scored slots recorded as MISSING:', reason, flush=True)


def _run_block(writer, context, configs, cursor, target, workloads, uploads, quiet, single, pace_s=0.0):
    arms = list(configs)
    state = cursor if isinstance(cursor, dict) else {}
    arm_info = state.get('arm_info', {})
    for arm, cause in state.get('bootstrap_failed', {}).items():
        _write_missing(writer, context, arm, workloads, f'bootstrap_failed: {cause}', arm_info.get(arm), quiet)
    if not arms:
        return
    warm = dict(bytes=10_000, timeout_s=60, repeats=1)
    if 'phase_probe' in workloads:
        warm.update(workloads['phase_probe'], repeats=1)
    with concurrent.futures.ThreadPoolExecutor(len(arms)) as pool:
        for name, spec in [('warmup', warm), *workloads.items()]:
            if not arms:
                break
            serial = _is_serial(name)
            for i in range(_rounds(spec)):
                if pace_s > 0 and name != 'warmup':
                    time.sleep(pace_s)
                repeat = 0 if name == 'warmup' else i+1
                shift = (context['block'] - 1 + i) % len(arms) if serial else 0
                order = arms[shift:] + arms[:shift]
                barrier = None if serial else threading.Barrier(len(arms))
                pending = {}
                for arm in order:
                    arm_spec = spec
                    if name == 'warmup' and arm == 'shadenet':
                        arm_spec = dict(spec, timeout_s=max(120, spec['timeout_s']))
                    future = pool.submit(_measure, context, arm, configs[arm], target.rstrip('/'),
                                         name, arm_spec, repeat, uploads.get(name), single, barrier)
                    pending[arm] = future
                    if serial:
                        future.result()
                results = {arm: fut.result() for arm, fut in pending.items()}
                starts = [result[0] for result in results.values()]
                for position, (arm, (start, end, events)) in enumerate(results.items()):
                    if arm == 'shadenet':
                        cursor['offset'], parsed = read_log_slice(writer.client_log_path, cursor['offset'])
                        scope = 'single_window'
                        if name == 'keepalive_10k':
                            scope = 'series_window'
                            window = _base(context, arm, 'admission_window', repeat)
                            window.update(outcome='OBSERVATION', source_workload=name)
                            events.append(window)
                        elif name.startswith('fanout_'):
                            scope = 'round_window'
                        _window(events[-1], parsed, scope)
                        if scope == 'series_window':
                            _share_gateway(events[:-1], events[-1], parsed)
                        if events[-1].get('queued_tunnel_count'):
                            for stream in events[:-1]:
                                stream['queued_window'] = True
                    warmup_failed = name == 'warmup' and events[0]['outcome'] != 'OK'
                    if warmup_failed:
                        arms.remove(arm)
                        events[0].update(warmup_failed=True, note='Scoring skipped for this arm and block')
                    for event in events:
                        if arm in arm_info:
                            event.update(_tor_fields(arm_info[arm]))
                        event.update(schedule='serial_rotating' if serial else 'parallel',
                                     arm_position=position, started_monotonic_s=start,
                                     ended_monotonic_s=end, start_skew_s=max(starts)-min(starts),
                                     first_request=name == 'warmup')
                        writer.write_event(event)
                        if not quiet:
                            print(arm, event['workload'], repeat, event['outcome'], flush=True)
                    if warmup_failed:
                        _write_missing(writer, context, arm, workloads,
                                       f"warmup_failed: {events[0]['outcome']}", arm_info.get(arm), quiet)
