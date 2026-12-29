"""Aligned latency probes and rotating, non-overlapping bulk measurements."""
from __future__ import annotations

import concurrent.futures
import json
import inspect
from ..sink import verify_download
import threading
from contextlib import ExitStack
import pathlib
import random
import secrets
import shutil
import tempfile
import time
from typing import Any, Dict, List, Optional, Sequence

from ..core import (
    LIVE_BLOCK_MESSAGE,
    RunWriter,
    ShadeNetClient,
    SlotStateError,
    TorManager,
    _build_proxy_config,
    classify_attempt,
    discover_canopy_nodes,
    make_deterministic_payload,
    read_log_slice,
    run_curl_keepalive_series,
    run_curl_single,
    utc_now_iso,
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

ARM_TOR_IMPL = {
    "direct": "none",
    "tor": "unknown",
    "shadenet": "unknown",
    "plain_onion": "unknown",
}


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
) -> pathlib.Path:
    workloads = {k: dict(v) for k, v in DEFAULT_WORKLOADS.items()}
    if workloads_override:
        for k, v in workloads_override.items():
            if k in workloads and isinstance(v, dict):
                workloads[k].update(v)
    active_wls = list(selected_workloads) if selected_workloads else list(workloads.keys())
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

        # Determine node list
        nodes: List[Dict[str, Any]] = []
        if onion:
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
                want = node_count if node_count is not None else 5
                nodes = rng.sample(all_nodes, min(want, len(all_nodes)))
        else:
            nodes = [{"onion": "local", "version": None, "region": None, "admit": []}]

        if not nodes:
            raise ValueError('no benchmark nodes')
        writer.write_meta(dict(suite='dataplane', mode=mode, arms=arms_list, pace_s=pace_s, target=target,
                               seed=seed, warm_state=warm_state, nodes=nodes,
                               shadenet_bin=shadenet_bin,
                               workloads={k: workloads[k] for k in active_wls}))
        warm_path = None
        if warm_state:
            warm_path = pathlib.Path(tempfile.mkdtemp(prefix="shadebench-warm-"))

            def _cleanup_warm(p: pathlib.Path = warm_path) -> None:
                # Never delete stray RLN slot state if a client ignored the pinned directory.
                if (p / "shade-tree" / "rln-slots").exists():
                    return
                shutil.rmtree(p, ignore_errors=True)

            stack.callback(_cleanup_warm)
        for block, node in enumerate(nodes, 1):
            with ExitStack() as resources:
                context = dict(suite='dataplane', block=block, node_onion=node['onion'])
                configs, cursor = _configure(resources, writer, context, arms_list,
                                             shadenet_bin, ready_timeout_s, warm_path,
                                             slot_key=slot_key, allow_first_use=allow_first_use,
                                             allowed_binary_sha256=allowed_binary_sha256)
                _run_block(writer, context, configs, cursor, target,
                           {k: workloads[k] for k in active_wls}, upload_files,
                           quiet, run_curl_single, pace_s)
    return run_dir


def _base(context, arm, workload, repeat=0, index=0):
    return dict(context, timestamp=utc_now_iso(), arm=arm, workload=workload,
                tor_impl=ARM_TOR_IMPL[arm], repeat=repeat, call_index=index,
                scored=False, node_version=None, exit_ip=None, remote_ip=None,
                curl_peer_ip=None, destination_ip=None, reuse_mode='unknown',
                payload_bytes_down=None, payload_bytes_up=None, down_mbps=None,
                up_mbps=None, curl={'total_s': None}, target_url=None,
                error='', refusal_reason=None, block_kind=None,
                admission_mode='unknown' if arm == 'shadenet' else 'not_applicable',
                admission_timings=[], timing_scope=None, admission_phases=None,
                node_timing=None, client_retries=None)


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
    timings = parsed.get('admission_timings') or []
    event.update(admission_timings=timings, timing_scope=scope,
                 timing_correlation='unverified', client_retries=parsed.get('client_retries'),
                 member_set_fetches=parsed.get('member_set_fetches', []),
                 session_books_opened=parsed.get('session_books_opened', []),
                 tickets_accepted=parsed.get('tickets_accepted', []),
                 refusal_count=len(parsed.get('node_refused') or []),
                 rpc_error_count=len(parsed.get('rpc_errors') or []))
    if scope == 'single_window' and len(timings) == 1 and not parsed.get('client_retries'):
        kind = timings[0].get('kind')
        event['admission_mode'] = {'session': 'book_open', 'ticket': 'ticket_spend'}.get(kind, kind or 'unknown')


def _configure(stack, writer, context, arms, binary, timeout, warm=None,
               plain=None, client_cls=None, tor_cls=None,
               slot_key=None, allow_first_use=False, allowed_binary_sha256=None):
    if not arms or len(set(arms)) != len(arms) or set(arms) - ARM_TOR_IMPL.keys():
        raise ValueError('invalid arms')
    path = writer.client_log_path
    offset = path.stat().st_size if path.exists() else 0
    cursor = {'offset': offset}

    def drain_tail():
        _, parsed = read_log_slice(path, cursor['offset'], final=True)
        if parsed.get('admission_timings'):
            tail = _base(context, 'shadenet', 'admission_window')
            tail.update(outcome='OBSERVATION', source_workload=None)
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
                addr, _ = client.start(onion=context['node_onion'], no_warm=False)
                configs[arm] = _build_proxy_config(arm, shadenet_listen=addr,
                                                  shadenet_token=client.proxy_token())
                event.update(ready_ms=client.ready_ms, shadenet_version=client.version)
            event['outcome'] = 'OK'
        except SlotStateError:
            raise
        except (RuntimeError, OSError, ValueError) as exc:
            if str(exc) == LIVE_BLOCK_MESSAGE:
                raise
            configs.pop(arm, None)
            event.update(outcome='TRANSPORT_ERR', error=type(exc).__name__)
        event['bootstrap_s'] = time.monotonic() - start
        if arm == 'shadenet':
            event['tor_ready'] = getattr(client, 'tor_ready', None)
            offset, parsed = read_log_slice(path, offset)
            _window(event, parsed, 'bootstrap_window')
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


def _run_block(writer, context, configs, cursor, target, workloads, uploads, quiet, single, pace_s=0.0):
    arms = list(configs)
    if not arms:
        return
    warm = dict(bytes=10_000, timeout_s=60, repeats=1)
    if 'phase_probe' in workloads:
        warm.update(workloads['phase_probe'], repeats=1)
    with concurrent.futures.ThreadPoolExecutor(len(arms)) as pool:
        for name, spec in [('warmup', warm), *workloads.items()]:
            if not arms:
                break
            serial = name.startswith(('dl_', 'ul_', 'fanout_'))
            for i in range(int(spec.get('rounds', spec.get('repeats', 1)))):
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
                        if events[-1].get('queued_tunnel_count'):
                            for stream in events[:-1]:
                                stream['queued_window'] = True
                    if name == 'warmup' and events[0]['outcome'] != 'OK':
                        arms.remove(arm)
                        events[0].update(warmup_failed=True, note='Scoring skipped for this arm and block')
                    for event in events:
                        event.update(schedule='serial_rotating' if serial else 'parallel',
                                     arm_position=position, started_monotonic_s=start,
                                     ended_monotonic_s=end, start_skew_s=max(starts)-min(starts),
                                     first_request=name == 'warmup')
                        writer.write_event(event)
                        if not quiet:
                            print(arm, event['workload'], repeat, event['outcome'], flush=True)
