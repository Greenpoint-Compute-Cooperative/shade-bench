# shadebench

Reproducible multi-layer benchmark suite for ShadeNet.

Answer where time actually goes on a ShadeNet request, how fast and reliable the network is across real payloads, and how exit IP classes differ, without black-box wall times, arbitrary pass/fail headlines, or unverified claims.

Full design notes and schema details: [METHODOLOGY.md](METHODOLOGY.md).

## Safety Notice (RLN Slot State)

ShadeNet's client persists one RLN slot cursor per staked identity under `<state>/shade-tree/rln-slots/<commitment>.json`. Launching a client against a fresh state directory mid-epoch can reuse a nullifier and slash the staked member.

**SINGLE-MACHINE OPERATOR REQUIREMENT (CRITICAL):** NEVER use the same staked ShadeNet identity on another machine at the same time (or within the same epoch). Local file locks and process scans CANNOT detect another machine spending from the same identity, and concurrent cross-machine usage can slash your stake.

What `shadebench` enforces locally:
- Isolates Tor and cache state per run while pinning the canonical slot directory via `SHADENET_SLOT_STATE_DIR` / `SHADE_TREE_SLOT_STATE_DIR` under an exclusive `flock` lease.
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

# 3. Fleet dataplane benchmark
#    Direct + Tor only (no ShadeNet identity needed):
python3 shadebench.py dataplane --target https://your-sink-host --arms direct,tor
#    With ShadeNet arm (requires --slot-key <decimal>):
python3 shadebench.py dataplane --target https://your-sink-host --mode quick --slot-key <decimal> [--pace 0.5]
python3 shadebench.py dataplane --target https://your-sink-host --mode full --slot-key <decimal> [--pace 0.5]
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
- Single-request downloads (`fresh_10k`, `dl_*`, `fanout_*`, `phase_probe`) are SHA-256 content-verified against `sink.verify_download` after timing ends. Multi-URL HTTP/1.1 keep-alive series (`keepalive_10k`) are length-verified only.
- `--pace <seconds>` pauses between workload rounds (not between individual concurrent streams inside `fanout_4x100k`).
- Suites 1 (`client`) and 4 (`node`) in `METHODOLOGY.md` are planned and not yet implemented in the CLI.

## Output Layout

Every run writes a new directory under `runs/<timestamp>-<rand>_<suite>/` and seals raw files read-only on close (`0444` for public run artifacts, `0400` for private `client.log`):

- `meta.json` (`0444`): run UUID, timestamp, full git commit + dirty-tree source hash, binary provenance (`curl`, `tor`, `shadenet`), redacted RPC URL, scenario config, node list, and explicit caveats.
- `state.json` (`0444`): run lifecycle state (`running`, `complete`, or `failed`), event count, and SHA-256 digests of sealed raw files. `shadebench report` verifies these digests and displays a warning banner if the run is incomplete, tampered, or missing a sealed file.
- `events.jsonl` (`0444`): one JSON record per attempt or unscored observation (`client_bootstrap`, `warmup`, `fanout_4x100k_stream`, `admission_window`) with schedule metadata (`parallel` or `serial_rotating`, `start_skew_s`), verified `reuse_mode`, `admission_mode`, window-scoped `admission_timings` (`timing_correlation: "unverified"` unless request-ID correlated), `budget_held` / `queue_waits`, direct-only `destination_ip`, `curl_peer_ip`, `exit_ip` (null unless directly observed), curl timings, and exact outcome (`OK`, `TIMEOUT`, `MISSING`, `NODE_REFUSED`, `RPC_ERR`, `TRANSPORT_ERR`, `HTTP_BLOCK`, `OBSERVATION`).
- `client.log` (`0400`, **PRIVATE: DO NOT PUBLISH**): raw structured ShadeNet client debug logs. May contain RPC API keys and destination metadata; strip or withhold before publishing a run directory (reports will flag withheld logs explicitly in `integrity`).
- `summary.json` and `report.html`: deterministically rendered from saved files only.

## Tests

```sh
python3 -m unittest discover -s tests -v
```
