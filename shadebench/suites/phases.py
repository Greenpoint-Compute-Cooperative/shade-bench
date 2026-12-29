"""Aligned first-request and subsequent probes; topology is not inferred."""
from __future__ import annotations

import pathlib
from contextlib import ExitStack
from typing import Optional, Sequence

from ..core import RunWriter, ShadeNetClient, TorManager, run_curl_single
from .dataplane import _configure, _record_arm_info, _run_block, schedule_meta


def run_phases(
    *,
    run_dir: pathlib.Path,
    target: str,
    onion: Optional[str] = None,
    plain_onion_proxy: Optional[str] = None,
    repeats: int = 20,
    payload_bytes: int = 10_000,
    timeout_s: float = 90.0,
    shadenet_bin: Optional[str] = None,
    ready_timeout_s: float = 300.0,
    arms_override: Optional[Sequence[str]] = None,
    slot_key: Optional[str] = None,
    allow_first_use: bool = False,
    allowed_binary_sha256: Optional[Sequence[str]] = None,
    pace_s: float = 0.0,
    quiet: bool = False,
) -> pathlib.Path:

    arms = list(arms_override) if arms_override is not None else (
        ['direct', 'tor'] + (['plain_onion'] if plain_onion_proxy else [])
        + (['shadenet'] if onion else []))
    if 'shadenet' in arms and not onion:
        raise ValueError('shadenet requires --onion')
    with ExitStack() as stack:
        writer = RunWriter(run_dir)
        stack.callback(writer.close)
        context = dict(
            suite='phases',
            block=1,
            node_onion=onion or 'local',
            routing_mode='pinned' if onion else 'not_applicable',
        )
        spec = dict(bytes=payload_bytes, repeats=repeats, timeout_s=timeout_s)
        meta = dict(
            context,
            workloads={'phase_probe': spec},
            **schedule_meta(1, arms, {'phase_probe': spec}),
            arms=arms,
            pace_s=pace_s,
            target=target,
            repeats=repeats,
            payload_bytes=payload_bytes,
            plain_onion_configured=bool(plain_onion_proxy),
            shadenet_bin=shadenet_bin,
        )
        writer.write_meta(meta)
        with ExitStack() as resources:
            configs, cursor = _configure(resources, writer, context, arms, shadenet_bin,
                                         ready_timeout_s, plain=plain_onion_proxy,
                                         client_cls=ShadeNetClient, tor_cls=TorManager,
                                         slot_key=slot_key, allow_first_use=allow_first_use,
                                         allowed_binary_sha256=allowed_binary_sha256)
            _record_arm_info(writer, meta, cursor)
            _run_block(writer, context, configs, cursor, target, {'phase_probe': spec},
                       {}, quiet, run_curl_single, pace_s)
    return run_dir
