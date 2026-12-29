"""CLI entrypoint for shadebench."""

from __future__ import annotations

import argparse
import inspect
import json
import os
import pathlib
import sys
from typing import Any, Dict, Optional, Sequence

from . import __version__
from . import core as _core
from .core import utc_run_stamp
from .report import generate_report
from .sink import serve_forever
from .suites.dataplane import DEFAULT_WORKLOADS, ROUTING_MODES, resolve_routing, run_dataplane
from .suites.doctor import run_doctor
from .suites.phases import run_phases
from .suites.providers import run_providers


def _default_run_dir(suite: str, base: pathlib.Path = pathlib.Path("runs")) -> pathlib.Path:
    return base / f"{utc_run_stamp()}_{suite}"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="shadebench",
        description="Reproducible multi-layer benchmark suite for ShadeNet.",
        allow_abbrev=False,
    )
    p.add_argument("--version", action="version", version=f"shadebench {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    # doctor
    sp_doc = sub.add_parser("doctor", help="Check local tools, credentials, and target reachability")
    sp_doc.add_argument("--target", help="Neutral sink base URL to probe (e.g. https://sink.example.com)")
    sp_doc.add_argument("--shadenet-bin", help="Override shadenet binary path")
    sp_doc.add_argument("--json", action="store_true", help="Print JSON output")

    # sink
    sp_sink = sub.add_parser("sink", help="Run the neutral single-region byte/sink server")
    sp_sink.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    sp_sink.add_argument("--port", type=int, default=8787, help="Bind port (default: 8787)")
    sp_sink.add_argument("--cert", help="TLS certificate PEM file (optional)")
    sp_sink.add_argument("--key", help="TLS private key PEM file (optional)")
    sp_sink.add_argument("--trust-proxy", action="store_true", help="Trust X-Forwarded-For on /ip")

    # dataplane
    sp_dp = sub.add_parser("dataplane", help="Suite 3: fleet latency, throughput, uploads, and fan-out")
    sp_dp.add_argument("--target", required=True, help="Neutral sink base URL (e.g. https://sink.example.com)")
    sp_dp.add_argument("--mode", choices=("quick", "full"), default="quick", help="With --routing pinned: quick=sample --nodes exits (default 5), full=all canopy exits")
    sp_dp.add_argument("--routing", choices=ROUTING_MODES, help="canopy=use full signed canopy with automatic failover (default without --onion); pinned=pin one exit per block with no failover (default with --onion)")
    sp_dp.add_argument("--blocks", type=int, help="Number of independent blocks in canopy mode (default: 5 with shadenet arm, 1 otherwise)")
    sp_dp.add_argument("--nodes", type=int, help="Override number of sampled exits in pinned quick mode (or blocks in canopy mode)")
    sp_dp.add_argument("--onion", help="Pin one or more comma-separated node .onion addresses (implies --routing pinned)")
    sp_dp.add_argument("--arms", default="direct,tor,shadenet", help="Comma-separated arms (direct,tor,shadenet)")
    sp_dp.add_argument("--workloads", help=f"Comma-separated subset of: {','.join(DEFAULT_WORKLOADS.keys())}")
    sp_dp.add_argument("--config", help="Optional JSON file overriding workload sizes/repeats/timeouts")
    sp_dp.add_argument("--seed", type=int, default=42, help="Deterministic random seed for node sampling and --shuffle-workloads")
    sp_dp.add_argument("--shuffle-workloads", action="store_true", help="Deterministically shuffle workload order per block using (seed, block) to avoid fixed RLN session-book boundary bias")
    sp_dp.add_argument("--warm-state", action="store_true", help="Persist temporary Arti/cache state across blocks within this run instead of fresh state per block (the first block is still cold)")
    sp_dp.add_argument("--warm-state-dir", help="Persistent Arti/cache directory reused across runs; cold until a bootstrap has succeeded in it, see prime-warm (RLN slot state remains pinned to the canonical slot directory)")
    sp_dp.add_argument("--shadenet-bin", help="Override shadenet binary path")
    sp_dp.add_argument("--ready-timeout", type=float, default=300.0, help="Client ready timeout in seconds")
    sp_dp.add_argument("--pace", type=float, default=0.0, help="Per-round pause in seconds between workload rounds (default: 0.0)")
    sp_dp.add_argument("--slot-key", help="REQUIRED for shadenet arm: public identity commitment (decimal). WARNING: never run the same staked identity on another machine simultaneously (slashing hazard)")
    sp_dp.add_argument("--allow-first-use", action="store_true", help="Allow starting with no existing RLN slot cursor (brand-new never-used identity only)")
    sp_dp.add_argument("--allowed-binary-sha256", action="append", default=[], help="Allowlist SHA-256 hex digest of approved shadenet binary (repeatable)")
    sp_dp.add_argument("--out", help="Output run directory (default: runs/<timestamp>_dataplane)")
    sp_dp.add_argument("--quiet", action="store_true", help="Suppress per-attempt progress lines")

    # prime-warm
    sp_pw = sub.add_parser(
        "prime-warm",
        help="Bootstrap Arti once into a --warm-state-dir so the next dataplane run starts warm (no requests, no RLN slots spent)",
        allow_abbrev=False,
    )
    sp_pw.add_argument("--warm-state-dir", required=True, help="Persistent Arti/cache directory to prime")
    sp_pw.add_argument("--shadenet-bin", help="Override shadenet binary path")
    sp_pw.add_argument("--ready-timeout", type=float, default=300.0, help="Client ready timeout in seconds")
    sp_pw.add_argument("--slot-key", required=True, help="Public identity commitment (decimal); the slot lease applies although nothing is spent")
    sp_pw.add_argument("--allow-first-use", action="store_true", help="Allow starting with no existing RLN slot cursor (brand-new never-used identity only)")
    sp_pw.add_argument("--allowed-binary-sha256", action="append", default=[], help="Allowlist SHA-256 hex digest of approved shadenet binary (repeatable)")

    # phases
    sp_ph = sub.add_parser("phases", help="Suite 2: compare Direct, Tor, plain onion, and ShadeNet arms with paired timing")
    sp_ph.add_argument("--target", required=True, help="Neutral sink base URL")
    sp_ph.add_argument("--onion", help="Controlled ShadeNet node .onion (with optional SHADE_TREE_TIMING_ECHO=1)")
    sp_ph.add_argument("--plain-onion", help="Plain Tor onion proxy URL on the same server/egress (e.g. socks5h://127.0.0.1:9055)")
    sp_ph.add_argument("--arms", help="Explicit comma-separated arms (direct,tor,plain_onion,shadenet)")
    sp_ph.add_argument("--repeats", type=int, default=20, help="Parallel batches per arm (default: 20)")
    sp_ph.add_argument("--bytes", type=int, default=10_000, help="Payload size per probe in bytes (default: 10000)")
    sp_ph.add_argument("--timeout", type=float, default=90.0, help="Per-attempt timeout in seconds (default: 90.0)")
    sp_ph.add_argument("--shadenet-bin", help="Override shadenet binary path")
    sp_ph.add_argument("--ready-timeout", type=float, default=300.0, help="Client ready timeout in seconds")
    sp_ph.add_argument("--pace", type=float, default=0.0, help="Per-round pause in seconds between workload rounds (default: 0.0)")
    sp_ph.add_argument("--slot-key", help="REQUIRED for shadenet arm: public identity commitment (decimal). WARNING: never run the same staked identity on another machine simultaneously (slashing hazard)")
    sp_ph.add_argument("--allow-first-use", action="store_true", help="Allow starting with no existing RLN slot cursor (brand-new never-used identity only)")
    sp_ph.add_argument("--allowed-binary-sha256", action="append", default=[], help="Allowlist SHA-256 hex digest of approved shadenet binary (repeatable)")
    sp_ph.add_argument("--out", help="Output run directory (default: runs/<timestamp>_phases)")
    sp_ph.add_argument("--quiet", action="store_true", help="Suppress per-attempt progress lines")

    # providers
    sp_pr = sub.add_parser(
        "providers",
        help="Suite 5: export anonymized exit provider metrics from pane.json",
        allow_abbrev=False,
    )
    sp_pr.add_argument("--from-pane", required=True, help="Path to fleet pane.json snapshot")
    sp_pr.add_argument("--anonymize", dest="anonymize", action="store_true", default=True, help="Anonymize vendor names (default: on)")
    sp_pr.add_argument("--no-anonymize", dest="anonymize", action="store_false", help="Keep real vendor names (private use only)")
    sp_pr.add_argument("--measured-only", action="store_true", help="Include only providers with measurements")
    sp_pr.add_argument("--save-key-map", help="Optional private path outside run dir to save Provider label -> real id mapping")
    sp_pr.add_argument("--label-map", help="Optional private path outside run dir for stable persistent provider labels")
    sp_pr.add_argument(
        "--label-salt-file",
        help="Private file outside run dir containing secret salt for HMAC-SHA256 provider labels (must not be world-readable; alternatively set SHADEBENCH_LABEL_SALT)",
    )
    sp_pr.add_argument(
        "--ephemeral-labels",
        action="store_true",
        help="Explicitly allow non-persistent randomly shuffled labels when neither --label-map nor a label salt is provided",
    )
    sp_pr.add_argument("--extra-redact", action="append", default=[], help="Additional sensitive token to check in anonymization leak audit (repeatable)")
    sp_pr.add_argument("--out", help="Output run directory (default: runs/<timestamp>_providers)")
    sp_pr.add_argument("--quiet", action="store_true", help="Suppress stdout summary")

    # report
    sp_rep = sub.add_parser("report", help="Render terminal summary, summary.json, and report.html from a saved run dir")
    sp_rep.add_argument("run_dir", help="Path to saved run directory")
    sp_rep.add_argument("--no-write", action="store_true", help="Print terminal summary without overwriting summary.json/report.html")

    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    install_handlers = getattr(_core, "install_termination_handlers", None)
    if callable(install_handlers):
        install_handlers()

    if args.command == "doctor":
        return run_doctor(
            target=args.target,
            shadenet_bin=args.shadenet_bin,
            json_out=args.json,
        )

    if args.command == "sink":
        serve_forever(
            host=args.host,
            port=args.port,
            certfile=args.cert,
            keyfile=args.key,
            trust_proxy=args.trust_proxy,
        )
        return 0

    if args.command == "dataplane":
        if args.pace < 0:
            parser.error("--pace must be >= 0")
        try:
            resolve_routing(args.routing, args.onion, args.mode, args.nodes, args.blocks)
        except ValueError as exc:
            parser.error(str(exc))
        run_dir = pathlib.Path(args.out) if args.out else _default_run_dir("dataplane")
        arms = [a.strip() for a in args.arms.split(",") if a.strip()]
        sel_wls = [w.strip() for w in args.workloads.split(",") if w.strip()] if args.workloads else None
        wl_override = None
        if args.config:
            cfg = json.loads(pathlib.Path(args.config).read_text(encoding="utf-8"))
            wl_override = cfg.get("workloads", cfg)
        dp_kwargs: Dict[str, Any] = dict(
            run_dir=run_dir,
            target=args.target,
            mode=args.mode,
            arms=arms,
            onion=args.onion,
            node_count=args.nodes,
            seed=args.seed,
            shadenet_bin=args.shadenet_bin,
            warm_state=args.warm_state,
            warm_state_dir=pathlib.Path(args.warm_state_dir) if args.warm_state_dir else None,
            routing=args.routing,
            blocks=args.blocks,
            shuffle_workloads=args.shuffle_workloads,
            workloads_override=wl_override,
            selected_workloads=sel_wls,
            ready_timeout_s=args.ready_timeout,
            slot_key=args.slot_key,
            allow_first_use=args.allow_first_use,
            quiet=args.quiet,
        )
        if "pace_s" in inspect.signature(run_dataplane).parameters:
            dp_kwargs["pace_s"] = args.pace
        if args.allowed_binary_sha256:
            dp_kwargs["allowed_binary_sha256"] = list(args.allowed_binary_sha256)
        try:
            run_dataplane(**dp_kwargs)
        except RuntimeError as exc:
            if str(exc) == getattr(_core, "LIVE_BLOCK_MESSAGE", ""):
                print(f"error: {exc}", file=sys.stderr)
                return 2
            raise
        generate_report(run_dir, write_files=True, print_terminal=not args.quiet)
        return 0

    if args.command == "prime-warm":
        info = _core.prime_warm_state(
            pathlib.Path(args.warm_state_dir),
            shadenet_bin=args.shadenet_bin,
            ready_timeout_s=args.ready_timeout,
            slot_key=args.slot_key,
            allow_first_use=args.allow_first_use,
            allowed_binary_sha256=list(args.allowed_binary_sha256) or None,
        )
        print(json.dumps(info, indent=2))
        return 0

    if args.command == "phases":
        if args.pace < 0:
            parser.error("--pace must be >= 0")
        run_dir = pathlib.Path(args.out) if args.out else _default_run_dir("phases")
        arms_ov = [a.strip() for a in args.arms.split(",") if a.strip()] if args.arms else None
        ph_kwargs: Dict[str, Any] = dict(
            run_dir=run_dir,
            target=args.target,
            onion=args.onion,
            plain_onion_proxy=args.plain_onion,
            repeats=args.repeats,
            payload_bytes=args.bytes,
            timeout_s=args.timeout,
            shadenet_bin=args.shadenet_bin,
            ready_timeout_s=args.ready_timeout,
            arms_override=arms_ov,
            slot_key=args.slot_key,
            allow_first_use=args.allow_first_use,
            quiet=args.quiet,
        )
        if "pace_s" in inspect.signature(run_phases).parameters:
            ph_kwargs["pace_s"] = args.pace
        if args.allowed_binary_sha256:
            ph_kwargs["allowed_binary_sha256"] = list(args.allowed_binary_sha256)
        try:
            run_phases(**ph_kwargs)
        except RuntimeError as exc:
            if str(exc) == getattr(_core, "LIVE_BLOCK_MESSAGE", ""):
                print(f"error: {exc}", file=sys.stderr)
                return 2
            raise
        generate_report(run_dir, write_files=True, print_terminal=not args.quiet)
        return 0

    if args.command == "providers":
        has_env_salt = bool(os.environ.get("SHADEBENCH_LABEL_SALT", "").strip())
        if (
            args.anonymize
            and not args.label_map
            and not args.label_salt_file
            and not has_env_salt
            and not args.ephemeral_labels
        ):
            parser.error(
                "providers --anonymize requires --label-map, --label-salt-file, "
                "SHADEBENCH_LABEL_SALT env var, or explicit --ephemeral-labels"
            )
        run_dir = pathlib.Path(args.out) if args.out else _default_run_dir("providers")
        extra_redact = [t.strip() for item in args.extra_redact for t in item.split(",") if t.strip()]
        run_providers(
            run_dir=run_dir,
            from_pane=pathlib.Path(args.from_pane),
            anonymize=args.anonymize,
            measured_only=args.measured_only,
            save_key_map=pathlib.Path(args.save_key_map) if args.save_key_map else None,
            label_map_path=pathlib.Path(args.label_map) if args.label_map else None,
            label_salt_file=pathlib.Path(args.label_salt_file) if args.label_salt_file else None,
            ephemeral_labels=args.ephemeral_labels,
            extra_redact_tokens=extra_redact or None,
            quiet=args.quiet,
        )
        generate_report(run_dir, write_files=True, print_terminal=not args.quiet)
        return 0

    if args.command == "report":
        generate_report(
            pathlib.Path(args.run_dir),
            write_files=not args.no_write,
            print_terminal=True,
        )
        return 0

    parser.error(f"unknown command: {args.command}")
    return 2
