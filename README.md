# shadebench

Reproducible multi-layer benchmark suite for ShadeNet.

Answer where time actually goes on a ShadeNet request, how fast and reliable the network is across real payloads, and how exit IP classes differ, without black-box wall times, arbitrary pass/fail headlines, or unverified claims.

Full design notes and schema details: [METHODOLOGY.md](METHODOLOGY.md).

## Safety Notice (RLN Slot State)

ShadeNet's client persists one RLN slot cursor per staked identity under `<state>/shade-tree/rln-slots/<commitment>.json`. Launching a client against a fresh state directory mid-epoch can reuse a nullifier and slash the staked member.

**SINGLE-MACHINE OPERATOR REQUIREMENT (CRITICAL):** NEVER use the same staked ShadeNet identity on another machine at the same time (or within the same epoch). Local file locks and process scans CANNOT detect another machine spending from the same identity, and concurrent cross-machine usage can slash your stake.

What `shadebench` enforces locally:
- Isolates Tor and cache state per run (or inside an explicit `--warm-state-dir`) while pinning the canonical slot directory via `SHADENET_SLOT_STATE_DIR` / `SHADE_TREE_SLOT_STATE_DIR` under an exclusive `flock` lease.
- Requires `--slot-key <decimal>` (your public identity commitment) for all `shadenet` arm runs.
- Enforces the `shadenet` client version gate (`>= 0.7.2`, rejecting older leaf-keyed binaries) and supports `--allowed-binary-sha256` binary pinning.
- Enforces an epoch-wait (`65s`, exceeding Sepolia's 60s epoch) on the first launch of a process while holding the exclusive lease so prior-epoch lost state cannot overlap. Note: upstream v0.7.5 `/_shadenet/status` does not yet report `identityCommitment` pre-spend, so post-run cursor checks verify identity binding retrospectively if upstream omits that field.
- Refuses missing, corrupt, ambiguous, or concurrent slot state (`--allow-first-use` is only for a brand-new identity that has never been used on any machine), refuses interfering `config.toml` keys (`preopen_books`, `cache_dir`), and verifies monotonic cursor progress on shutdown.

## Requirements

- Python 3.9+ (standard library only, zero pip dependencies; tested on Python 3.12)
- `curl` >= 7.70 (`-w "%{json}"`)
- `tor` (or `TOR_SOCKS=host:port` pointing at an existing Tor SOCKS port)
- `shadenet` CLI `>= 0.7.2` with a staked Sepolia membership (for the `shadenet` arm; `direct,tor` runs without it)

## Implemented Commands

```sh
# 1. Check local tools, credentials, client version (>= 0.7.2), and target reachability
python3 shadebench.py doctor --target https://your-sink-host

# 2. (Optional) Self-host the neutral byte/sink server (bounded workers, per-stage TLS/transfer timeouts)
python3 shadebench.py sink --host 0.0.0.0 --port 8787 [--cert cert.pem --key key.pem] [--trust-proxy]

# 2b. (Optional) Prime a persistent Arti/cache dir once before a warm dataplane run
#     Bootstraps Arti without making any HTTP request or spending any RLN slot:
python3 shadebench.py prime-warm --warm-state-dir /path/to/arti-cache --slot-key <decimal>

# 3. Fleet dataplane benchmark
#    Direct + Tor only (no ShadeNet identity needed):
python3 shadebench.py dataplane --target https://your-sink-host --arms direct,tor
#    Canopy UX mode (default without --onion; full signed canopy with automatic failover, 5 blocks):
python3 shadebench.py dataplane --target https://your-sink-host --routing canopy --blocks 5 --shuffle-workloads --slot-key <decimal> [--warm-state-dir /path/to/arti-cache] [--pace 0.5]
#    Pinned per-exit diagnostic mode (no failover; quick samples --nodes exits, full visits all canopy exits):
python3 shadebench.py dataplane --target https://your-sink-host --routing pinned --mode quick --nodes 5 --slot-key <decimal> [--pace 0.5]
python3 shadebench.py dataplane --target https://your-sink-host --routing pinned --mode full --slot-key <decimal> [--pace 0.5]
#    Pin a specific exit (implies --routing pinned):
python3 shadebench.py dataplane --target https://your-sink-host --onion <node.onion> --slot-key <decimal> [--pace 0.5]

# 4. Layer & phase comparison (Direct, Tor, plain onion, and ShadeNet with paired timing; default 20 repeats)
python3 shadebench.py phases \
  --target https://your-sink-host \
  --onion <controlled-node.onion> \
  --plain-onion socks5h://127.0.0.1:9055 \
  --slot-key <decimal> [--pace 0.5]

# 5. Strict-whitelist anonymized exit-provider snapshot from fleet pane.json
#    Requires --label-map, --label-salt-file (or SHADEBENCH_LABEL_SALT env var), or explicit --ephemeral-labels.
#    Exports coarse price bands, canonical UTC ISO-8601 timestamps, and allowlisted site keys only.
python3 shadebench.py providers --from-pane pane.json --anonymize \
  --label-map /private/path/labels.json
python3 shadebench.py providers --from-pane pane.json --anonymize \
  --label-salt-file /private/path/salt.txt

# 6. Re-render terminal summary, summary.json, and report.html strictly from saved data
python3 shadebench.py report runs/<timestamp>_dataplane/
```

Notes on measurement scope:
- **Canopy UX vs pinned diagnostics (common estimand):** `--routing canopy` (default when `--onion` is omitted) lets `shadenet proxy` pick exits and fail over across the full signed canopy. All three arms (`direct`, `tor`, `shadenet`) and paired diffs aggregate by round/block (`aggregation_unit: "block"`), while exit-conditioned diagnostics are reported separately under `observed_exits` (`distinct_count`, `attributed_ok`, `ambiguous_ok`, `unattributed_ok`, `total_ok`, `by_exit`). `--routing pinned` (default with `--onion`, or explicit with `--mode quick|full`) isolates single exits without failover (`aggregation_unit: "exit"`) and flags `pinned_no_failover` on paired diffs.
- **Warm vs cold Tor parity & separated XDG dirs:** `ShadeNetClient` isolates Arti into separate `0700` `<root>/state` (`XDG_STATE_HOME`) and `<root>/cache` (`XDG_CACHE_HOME`) directories while keeping canonical RLN slots pinned via `SHADENET_SLOT_STATE_DIR`. Note that `<root>/cache/shadenet` also retains ShadeNet's canopy and gateway health cache across warm launches. A block is labeled `tor_state_mode: "warm"` ONLY if `<root>/state/.arti_bootstrapped_ok` already existed before launch (written only after `arti_bootstrapped` is logged); an empty or previously failed `--warm-state-dir` is labeled `"cold"`. Use `shadebench prime-warm` to prime a directory ahead of time. Local ephemeral `TorManager` is `"cold"` (`observed`); external `TOR_SOCKS` is `"unknown"` unless `TOR_STATE_MODE=warm|cold` is set (`operator_declared`, and `TOR_IMPL=c_tor` is marked `operator_declared`). Per-block states are preserved and reported as `"mixed"` at run level if blocks differ.
- **Failed arm block conservation:** if an arm fails bootstrap or fails warm-up in a block, explicit `outcome="MISSING"` rows are emitted for every scheduled scored slot skipped in that block, and `meta.json` records `scheduled_blocks`, `slots_per_block`, and `scheduled_scored_rows` so failures never vanish from reliability denominators.
- **Scheduling & `--shuffle-workloads`:** latency probes (`fresh_10k`, `keepalive_10k`) run `parallel` across arms; bulk transfers (`dl_*`, `ul_*`, `fanout_4x100k`) run `serial_rotating` to prevent local bandwidth contention. `--shuffle-workloads` deterministically shuffles workload order per block from `(seed, block)` to eliminate fixed 6-ticket RLN book-boundary bias.
- **Admission stratification & pair-specific confounders:** ShadeNet workloads emit `by_admission_mode` (`book_open`, `book_open_and_ticket`, `ticket_spend`, `plain_tunnel`, `unknown`) with `retry_events` and `ambiguous_events`. Multi-gateway windows set `observed_gateway: null` and `gateway_ambiguous: true`. Confounders (`cold_vs_warm_tor_state`, `tor_state_unverified`, `pinned_no_failover`) and `pair_confounder_counts` are computed directly on each matched `(event_a, event_b)` pair rather than whole-arm sets; in `phases`, protocol isolation requires known equal `tor_state_mode` (`cold` or `warm`) on both matched arms and discloses `pinned_no_failover` under `scope_notes`.
- **End-to-end vs post-TTFB transfer rate:** `OK` downloads record end-to-end `down_mbps` (`bytes / total_s`), and record **post-TTFB transfer rate** (`transfer_down_mbps` = `bytes / (total_s - ttfb_s)`, `transfer_s`) ONLY when `payload_bytes >= 100_000`, `ttfb_s > 0`, `total_s > ttfb_s`, and `transfer_s >= 0.05` s (otherwise `null` with `transfer_excluded_reason`, counted in `transfer_excluded_count`). Never interpret post-TTFB transfer rate as pure link bandwidth.
- Single-request downloads (`fresh_10k`, `dl_*`, `fanout_*`, `phase_probe`) are SHA-256 content-verified against `sink.verify_download` after timing ends. Multi-URL HTTP/1.1 keep-alive series (`keepalive_10k`) are length-verified only.
- `--pace <seconds>` pauses between workload rounds (not between individual concurrent streams inside `fanout_4x100k`).
- Suites 1 (`client`) and 4 (`node`) in `METHODOLOGY.md` are planned and not yet implemented in the CLI.

## Output Layout

Every run writes a new directory under `runs/<timestamp>-<rand>_<suite>/` and seals raw files read-only on close (`0444` for public run artifacts, `0400` for private `client.log`):

- `meta.json` (`0444`): run UUID, timestamp, full git commit + dirty-tree source hash, basename-only binary provenance (`curl`, `tor`, `shadenet` + SHA-256; never local home-directory paths), `tor_impl_by_arm`, `tor_impl_source_by_arm`, `tor_state_mode_by_arm`, `tor_state_source_by_arm`, `tor_state_by_block`, `shadenet_version`, `tor_version`, `routing_mode`, `blocks`, `scheduled_blocks`, `slots_per_block`, `scheduled_scored_rows`, `shuffle_workloads`, `workload_orders`, redacted RPC URL, scenario config, node list, and explicit caveats.
- `state.json` (`0444`): run lifecycle state (`running`, `complete`, or `failed`), event count, and SHA-256 digests of sealed raw files. `shadebench report` verifies these digests and displays a warning banner if the run is incomplete, tampered, or missing a sealed file.
- `events.jsonl` (`0444`): one JSON record per attempt or unscored observation (`client_bootstrap`, `warmup`, `fanout_4x100k_stream`, `admission_window`) with `routing_mode`, `tor_impl`, `tor_impl_source`, `tor_state_mode`, `tor_state_source`, schedule metadata (`parallel` or `serial_rotating`, `start_skew_s`), verified `reuse_mode`, `admission_mode` (`book_open`, `book_open_and_ticket`, `ticket_spend`, `plain_tunnel`, `unknown`, `not_applicable`), `admission_source` (`admission_timing`, `v075_events`, or null), window-scoped `admission_timings` (`timing_correlation: "unverified"` unless request-ID correlated), `observed_gateways` (every exit seen in the window), `observed_gateway` (set only when there was exactly one), `gateway_ambiguous`, `budget_held` / `queue_waits`, direct-only `destination_ip`, `curl_peer_ip`, `exit_ip` (null unless directly observed), `down_mbps` / `transfer_s` / `transfer_down_mbps` / `transfer_excluded_reason`, curl timings, and exact outcome (`OK`, `TIMEOUT`, `MISSING`, `NODE_REFUSED`, `RPC_ERR`, `TRANSPORT_ERR`, `HTTP_BLOCK`, `OBSERVATION`).
- `client.log` (`0400`, **PRIVATE: DO NOT PUBLISH**): raw structured ShadeNet client debug logs. May contain RPC API keys and destination metadata; strip or withhold before publishing a run directory (reports will flag withheld logs explicitly in `integrity`).
- `summary.json` and `report.html`: deterministically rendered from saved files only.

## Bounded Simulation & Trace Conformance

The standalone `specs/` and `verify/` directories contain executable Quint models for bounded randomized simulation (`specs/benchmark_invariants.qnt`, `specs/slot_lease.qnt`), deterministic trace replay and mutation tests (`tests/test_formal_replay.py`), and a read-only conformance checker (`verify/check_run_trace.py`) that audits sealed runs for funnel conservation, tail-percentile sample gating, deterministic summary replay, protocol-isolation gating, and public artifact hygiene (zero home-directory paths, em dashes, secrets, or provider leaks):

```sh
python3 verify/check_run_trace.py runs/<timestamp>_dataplane/
```

## Tests

```sh
python3 -m pytest -q
# or stdlib only:
python3 -m unittest discover -s tests -v
```
