# shadebench Methodology

Status: Active benchmark specification (v0.2, updated 2026-12-29). Implemented CLI commands: `doctor`, `sink`, `prime-warm`, `dataplane`, `phases`, `providers`, `report`; planned suites: `client` (Suite 1) and `node` (Suite 4). Bounded simulation models and trace conformance checks live in the standalone `specs/` and `verify/` directories.

## 1. Purpose

Answer a concrete engineering question with reproducible data:

> Where does time go on a ShadeNet request, how fast and reliable is the network across workloads and exit classes, and what bottlenecks are in the client, the Tor onion layer, the node software, or the exit IP?

Every number must map to a layer of the system. No black-box wall times without attribution, no arbitrary pass/fail headlines, and no hiding failures inside latency averages.

Inspired by `flashbots/contender` and `dmarzzz/shade-tree-node/docs/exit-blocking-benchmark.md`:
- One CLI, declarative scenario config, immutable raw JSONL output, deterministic report generation from saved runs.
- Outcomes and latency are always reported separately.
- Every parameter (payload size, target host, request count, circuit/session reuse) has an explicit rationale below.

---

## 2. How One ShadeNet Request Works (What We Are Separating)

A single HTTPS request through ShadeNet crosses five distinct layers:

1. **Client bootstrap & state:** reading the on-chain member set via RPC, fetching the signed canopy directory from Elders, and bootstrapping Tor (embedded Arti in the Rust client; system C Tor in the JS client).
2. **Admission & proof (ShadeNet protocol):** allocating an RLN slot, generating a Groth16 membership proof (once per session book, amortized over `N` tickets, currently 6), or spending an existing session ticket (no proof).
3. **Tor onion transport:** dialing the gateway's `.onion` address over a 6-hop Tor rendezvous circuit and exchanging the admission envelope and ack.
4. **Gateway node work:** reading the envelope, cheap checks, Groth16 verification (on book open), spent-set admission, DNS lookup, and TCP connect to the upstream destination.
5. **Exit IP & upstream:** TLS handshake, sending the request, downloading the response, and whether the destination accepts or blocks the exit IP (CAPTCHA / 403 / JS challenge).

Comparing raw ShadeNet wall time directly against 3-hop Tor exit lumps all five layers together. `shadebench` measures them separately.

---

## 3. Outcome Taxonomy & Statistics

Every attempt records an exact outcome. Timeouts and errors are **never** folded into latency medians (no "failure = 90s" distortion).

- `OK`: full response received and content check passed.
- `TIMEOUT`: client or curl hit the per-attempt timeout (`90s` for latency, `100 KB`/`1 MB` download, `450 KB` upload, and fan-out probes; `120s` for `10 MB` download and `1 MB` upload; `60s` for warm-up except `>= 120s` for ShadeNet warm-up).
- `NODE_REFUSED`: gateway explicitly rejected the connection (`session-lost`, `root-not-recent`, `bad-target`, `rate-slashed`). Reason code is preserved.
- `RPC_ERR`: failure fetching member set or chain state.
- `TRANSPORT_ERR`: Tor circuit build failed, onion dial timed out, or local proxy returned 503 without a node refusal.
- `HTTP_BLOCK`: upstream returned 403, 429, CAPTCHA, or anti-bot JS challenge (tracked with `block_kind`: `access_denied`, `captcha`, `challenge`, `rate_limited`).

### Aggregation Rules
- **Fleet-median primary rule (the unit of analysis is never the raw request):** compute each unit's median over `OK` attempts first, then report the median across units (`p50`), `p95` (only when `n >= 20`), `p99` (only when `n >= 100`), and `min / max`. Pooled per-request distributions are also emitted alongside fleet metrics, never replacing the fleet median as primary. `summary.json` names the unit in `aggregation_unit`:
  - **`"block"` (canopy routing):** all arms and all paired diffs are grouped by block (`block-<n>`). The client chooses the exit, and Direct and Tor have no ShadeNet exit, so blocks are the only unit every arm shares. The estimate is what a canopy user sees in a typical block.
  - **`"exit"` (pinned routing, and older runs without a routing mode):** each block pins one exit, so all arms and paired diffs are grouped by that exit. The estimate is the typical exit.
  - The two estimates answer different questions and must not be compared as if they were one metric. `*_fleet` and `n_nodes*` field names are kept for compatibility and count whichever unit applies.
- **`observed_exits` is a diagnostic, not an estimate:** it covers scored `OK` ShadeNet requests: `distinct_count`, `attributed_ok` (exactly one exit seen), `ambiguous_ok` (several seen), `unattributed_ok` (none seen), `total_ok`, and `by_exit` (`n`, `p50`, `min`, `max` in seconds). `distinct_count` counts unambiguously observed exits only. In the run-level block, `n` counts all of an exit's attributed requests, while its times cover the single workload named in `latency_workload` (`latency_n` samples), because times of different payloads cannot be pooled. The client picked these exits, so the block does not rank them.
- **Missing slots stay in the denominator:** if an arm fails to bootstrap or fails its warm-up in a block, every scored slot it owed there is written as a `MISSING` event with the cause in `error`. Each arm therefore has the same number of scheduled scored rows per block, and `meta.json` records the expected total as `scheduled_scored_rows`. `MISSING` counts against `ok_rate`, is separate from attempted failures, and never enters a time.
- **For per-request distributions (client/transport/single-node):** report `n`, success rate (`ok / total`), `p50`, `p95` (`n >= 20`), `p99` (`n >= 100`), and `min / max` over `OK` attempts, always right next to the full outcome breakdown (`scheduled`, `attempted`, `completed`, `failed`, `missing`).
- **No silent retries:** `shadebench` never retries a failed attempt. Retries inside the client itself (if any) are counted from client debug logs.
- **Observed log-window classifications vs request-correlated verification:** socket reuse (`reuse_mode`: `new_connection`, `keepalive_reuse`, `unknown`) is verified per request directly from curl's `num_connects`. By contrast, `admission_mode` (`book_open`, `ticket_spend`, `book_open_and_ticket`, `unknown`, `not_applicable`) and `admission_timings` are parsed from the ShadeNet client's debug log over the attempt's time window. On clients emitting PR #532 `admission timing` lines, a single non-retried timing entry maps directly. A window with a client retry, several gateways, or several admissions of one kind is always `unknown`. On v0.7.5 clients that log `session book opened` and `ticket accepted` without `admission timing`, `_window()` infers `book_open`, `ticket_spend`, or `book_open_and_ticket` from non-preopened book-open and ticket-accept events in the window. `admission_source` says which evidence was used (`"admission_timing"`, `"v075_events"`, or `null` when the mode is unknown), and all window-parsed records carry `timing_correlation: "unverified"` unless upstream emits per-request correlation IDs; log-window observations are never represented as request-correlated evidence.
- **Admission-mode stratification (`by_admission_mode`):** ShadeNet workloads in `summary.json` always emit a `by_admission_mode` breakdown (`book_open`, `book_open_and_ticket`, `ticket_spend`, `plain_tunnel`, `unknown`) so Groth16 book-open latency is never blended invisibly with ticket-spend latency. Each mode carries `retry_events` and `ambiguous_events`, which show why windows ended up `unknown`. The `phases` suite lists every mode that occurred, including `unknown`. `book_open_and_ticket` is a known combined admission and is not counted as unverified.
- **Verified Tor implementation and state parity:** `tor_impl` is never hardcoded to `unknown`. ShadeNet records `tor_impl: "arti"` when `arti_bootstrapped` is observed in client logs or the binary is verified Rust `shadenet` (`>= 0.7.2`); the `tor` arm records `tor_impl: "c_tor"` when a local `tor` binary was launched or `TOR_IMPL=c_tor` is paired with a `Tor ...` version string. `tor_impl_source` is `"verified"` or, when only `TOR_IMPL` says so, `"operator_declared"`. Each arm records `tor_state_mode` per block (`"warm"`, `"cold"`, `"unknown"`, or `"none"` for direct; rules in Suite 3) with `tor_state_source` (`"observed"` / `"operator_declared"` / `"unknown"`). The run-level value in `arms_info` is `"mixed"` when blocks differ, with block counts in `tor_state_blocks`.
- **Pair-specific confounders:** state confounders are evaluated on the pairs that were actually matched, not on whole arms: `cold_vs_warm_tor_state` (a pair has one cold and one warm side), `tor_state_unverified` (a proxied side of a pair has unknown state), and `pinned_no_failover` (the ShadeNet side was pinned). `pair_confounder_counts` gives the number of affected pairs. A warm block with no matched partner therefore does not taint a comparison. Tor client, exit IP, schedule and admission-mode confounders are still judged over the compared arms, except for the ticket comparison in `phases`, which checks them on every pair.

---

## 4. The Five Benchmark Suites

### Suite 1: `client` (Protocol & Client Overhead)
**Runs on:** your laptop (needs a staked Sepolia membership).
**Question:** How much time and memory does the client itself spend before and during a request, and how do Rust and JS compare?

- **Cold start (`n = 5` runs, empty state dir each time):**
  - `member_set_fetch_ms`: full on-chain member sync over the configured RPC (plus warm incremental refresh time).
  - `directory_fetch_ms`: signed canopy fetch from Elders.
  - `tor_bootstrap_ms`: embedded Arti (Rust) vs system C Tor (JS) ready time.
- **Admission phase breakdown (`n = 20` connections across 3 healthy nodes):**
  - Uses PR #532 (`c02e381`) debug logs (`admission timing`) where available: `slot_ms`, `prove_ms`, `dial_ms`, `ack_ms`.
  - Split cleanly into **session book open** (with RLN proof) vs **session ticket spend** (no proof).
  - Measures client process peak RSS memory (MB).
- **State comparison (`fresh` vs `warm` Tor state):**
  - Tests with empty Arti state vs persisted Arti state (`guards.json` + `circuit_timeouts.json`), to surface guard/timeout-learning effects explicitly.
- **Clients compared:** Rust `0.7.5` (shipped), Rust `main` (`c02e381`, with PR #532 phase logs), and JS `0.7.5` on the same nodes and machine.

### Suite 2: `phases` (Isolating ShadeNet from Tor, Client + Node)
**Runs on:** your laptop against a single known controlled node (ours, unlisted, with `SHADE_TREE_TIMING_ECHO=1` enabled).
**Question:** Of the extra latency over direct clearnet, how much is Tor's 6-hop onion rendezvous vs ShadeNet's RLN/session layer?

Four arms run in parallel batches against the same fixed-region neutral target (default `--repeats 20` per arm):
1. **Direct clearnet** (baseline RTT & TLS).
2. **Regular 3-hop Tor exit** (standard Tor baseline).
3. **Plain Tor onion service (no RLN / no ShadeNet)** hosted on the exact same server & egress as the ShadeNet node (controls for 6-hop onion rendezvous + same exit IP).
4. **ShadeNet (Rust client + node with `SHADE_TREE_TIMING_ECHO=1`)** returning exact node-side phases (`read`, `checks`, `verify_wait`, `verify`, `admit`, `dns`, `connect`, `ack`, `total`) alongside client-side `slot_ms`, `prove_ms`, `dial_ms`, `ack_ms`.

*Why this matters:* comparing arm 4 to arm 3 isolates ShadeNet's true protocol tax. Comparing arm 3 to arm 2 isolates 6-hop onion routing from 3-hop exit routing. Note: C Tor vs Arti is still explicitly labeled so Tor implementation differences aren't hidden.

### Suite 3: `dataplane` (Fleet Latency, Throughput, and Agent Workloads)
**Runs on:** your laptop. Supports two explicit routing modes recorded as `routing_mode` in `meta.json`, `summary.json`, and every event:
- **Canopy UX mode (`--routing canopy`, default when `--onion` is omitted):** starts `shadenet proxy` without `--onion` (`onion=None, no_warm=False`) so the client uses the full signed canopy with automatic multi-exit failover across `--blocks N` / `--nodes N` independent blocks (default `5` when the `shadenet` arm is enabled, `1` otherwise). The actual exit gateway served per attempt is parsed from `client.log` (`tickets_accepted` / `admission_timings` / `session_books_opened`) into `observed_gateways`; `observed_gateway` and `node_onion` are set only when exactly one exit was seen (otherwise `null`; never fabricated). Run funnels, medians and paired diffs all use the block in this mode, whether or not an exit was identified.
- **Pinned per-exit diagnostic mode (`--routing pinned`, default when `--onion` is passed, or explicit `--routing pinned --mode quick|full`):** pins one exit per block with no automatic failover (`quick` samples `--nodes` exits, default `5`; `full` visits all listed canopy exits). Paired diffs automatically attach the `"pinned_no_failover"` confounder so single-exit diagnostics are never mistaken for live canopy UX.

**Warm vs cold Tor state parity:** `--warm-state` reuses a temporary Arti/cache directory across blocks within one run; `--warm-state-dir <path>` reuses a caller-managed persistent Arti/cache directory across runs while keeping `SHADENET_SLOT_STATE_DIR` strictly pinned to the canonical RLN slot directory (with all `SlotLease` stray-cursor checks intact).
- **Layout:** the directory holds `state/` (the client's `XDG_STATE_HOME`, with Arti guards and circuit timeouts) and `cache/` (its `XDG_CACHE_HOME`, with the canopy directory and health cache).
- **Warm means proven warm:** a launch is `"warm"` only if `state/.arti_bootstrapped_ok` existed before it. That marker is written after a launch on the directory logged a completed Arti bootstrap. An empty directory, or one left by a failed bootstrap, is `"cold"`, so the first block of an unprimed run is cold and the run reports `"mixed"`. `client_bootstrap` events record `tor_state_preexisting`.
- **Priming:** `shadebench prime-warm --warm-state-dir <path> --slot-key <decimal>` bootstraps Arti once so that a later run starts warm. It polls only the client's local status endpoint and sends no proxied request. The slot lease and epoch wait still apply, and it fails if a slot cursor moved.
- **What else is retained:** a warm directory also keeps `cache/`. A warm ShadeNet start therefore reuses the cached canopy and node health data as well as Tor state, and cold-to-warm differences cannot be credited to Tor alone.
- **The `tor` arm:** `"cold"` when `TorManager` launches a fresh C Tor. The state of an external `TOR_SOCKS` daemon cannot be observed, so it is `"unknown"` unless the operator sets `TOR_STATE_MODE=warm` or `TOR_STATE_MODE=cold`, which is reported as `"operator_declared"`.

**Scheduling (`parallel` vs `serial_rotating`) and `--shuffle-workloads`:**
- **Latency probes (`warmup`, `fresh_10k`, `keepalive_10k`)** execute in `parallel` across arms via a barrier so Direct, Tor, and ShadeNet observe the same network weather without sharing an RLN identity.
- **Bulk transfers (`dl_100k`, `dl_1m`, `dl_10m`, `ul_450k`, `ul_1m`, `fanout_4x100k`)** execute in `serial_rotating` order across arms (rotating starting arm per block and repeat) so bulk transfers never contend for local client bandwidth.
- **RLN session-book boundary mitigation (`--shuffle-workloads`):** because a session book holds 6 tickets, a fixed workload order causes the 7th tunnel (book renewal + Groth16 proof) to land deterministically on the same workload (`keepalive_10k_first`). Passing `--shuffle-workloads` deterministically shuffles workload order per block from `(seed, block)` (recorded in `meta.json` `workload_orders`), spreading book renewals evenly across workloads. Default is off for backward compatibility.

One unscored warm-up request runs first per block and arm so cold book-open behavior is logged separately from scored workloads.

Workloads and **why each exists**:
1. **Small fetch, fresh connection (`10 KB`, `n = 5` per block):** isolates per-connection setup (ticket dial + ack + TLS + TTFB) with negligible transfer time. Explicitly labeled as connection-setup latency, not bandwidth.
2. **Small fetch, reused HTTP/1.1 keep-alive (`10 KB`, `n = 10` sequential calls on 1 socket):** measures steady-state RTT once the ShadeNet tunnel and TLS session are already open (models sequential REST/RPC calls by an agent). First call (`keepalive_10k_first`) is scored separately from verified socket-reused calls (`keepalive_10k_reuse`, `num_connects == 0`), reconnected calls (`keepalive_10k_reconnect`), and unverified calls (`keepalive_10k_unknown`).
3. **Download throughput scaling (`100 KB`, `1 MB`, `10 MB`, `n = 2` per size per block):** separates latency-bound fetches (`100 KB`, typical HTML page) from sustained streaming bandwidth (`1 MB` and `10 MB`). Reports both setup-included end-to-end goodput (`down_mbps` = `bytes / total_s`) and the post-TTFB transfer rate (`transfer_down_mbps` = `bytes / transfer_s`, with `transfer_s = round(total_s - ttfb_s, 6)`), aggregated into `transfer_down_mbps_fleet` / `_pooled` and `transfer_s_fleet` / `_pooled`.
   - **Validity floors:** the rate needs at least `MIN_TRANSFER_BYTES = 100000` bytes and at least `MIN_TRANSFER_WINDOW_S = 0.05` seconds after the first byte. A smaller body can arrive in the same read as the first byte, and a shorter window is mostly timer noise. `OK` downloads that miss a floor or have no valid TTFB keep their latency and end-to-end goodput; they are counted in `transfer_excluded_count`, by cause in `transfer_excluded_reasons`.
   - **Selection effect:** the window floor removes the fastest transfers, so when many are excluded the remaining rate is biased low, most of all for `100 KB` on fast arms. Prefer `1 MB` and `10 MB`.
   - The rate still includes TCP slow start, Tor flow control and every hop. It is not a link capacity.
4. **Upload throughput / prompt POST (`450 KB` and `1 MB` POST, measured to TTFB and total, `n = 2` per block):** tests upstream pipe, which behaves differently from download over Tor. `450 KB` matches ~112k tokens (typical large LLM API request); `1 MB` tests sustained upload.
5. **Parallel fan-out (`4` concurrent `100 KB` GETs, `n = 2` rounds per block):** models a real browser or multi-fetch agent hitting multiple resources at once (tests ticket concurrency and head-of-line behavior), reporting round wall time and aggregate goodput over `round_wall_s`.

**Targets (single fixed-region neutral origin, IP-safe, no anti-bot scoring):**
- **Why not an anycast CDN (e.g. Cloudflare)?** Anycast routes Direct, Tor exits, and ShadeNet exits to different geographic edge POPs (confounding RTT) and Cloudflare frequently challenges Tor exit IPs.
- **Default target:** a tiny, open-source, single-region neutral byte/sink HTTPS server (included in `shadebench` so anyone can self-host or verify it, with `--target` configurable). It serves deterministic `GET /bytes/<n>` with `Cache-Control: no-store` and `POST /sink` returning 200 OK with byte count only (so upload time is never confounded by echoing 450 KB back). For single-request `/bytes/<n>` downloads (`fresh_10k`, `dl_*`, `fanout_*`, `phase_probe`), `shadebench` verifies both exact byte length and the payload SHA-256 digest against the deterministic sink generator after curl exits so truncated, altered, or proxy-error bodies are never scored as `OK`. Multi-URL HTTP/1.1 keep-alive series (`keepalive_10k`) are length-verified only and labeled accordingly.
- Every attempt records exact `target_url`, `curl_peer_ip`, `destination_ip` (direct arm only), `exit_ip` (`null` unless directly probed via `/ip` over that arm), `node_onion`, and `node_version` (`null` unless directly observed; directory metadata is stored separately) in `events.jsonl`.

### Suite 4: `node` (Node Software: JS 0.7.5 vs Rust `main` / 0.8.0 Preview)
**Runs on:** our own controlled servers only (unlisted nodes; never run load tests against other operators' nodes).
**Question:** How much faster, leaner, and more stable is the Rust node compared to the shipped JS 0.7.5 node?

- Two unlisted nodes on the **same server** and **same egress class**, one running `ghcr.io/dmarzzz/shadenet-node:0.7.5` (JS) and one running Rust `main` (`c02e381`, labeled `0.8.0-preview`, `SHADE_TREE_TIMING_ECHO=1`).
- Interleaved runs at concurrency `1`, `4`, and `16` simultaneous tunnels.
- Measured metrics:
  - Node-side phase timings (`verify`, `connect`, `total`) from structured node logs and `TIMING_ECHO`.
  - Memory (idle RSS MB and peak RSS MB under load) and CPU % sampled every 1s via `docker stats` / cgroups.
  - Throughput (Mbit/s), error rate, and container restarts / OOM events over a 15-minute soak.

### Suite 5: `providers` (Exit IP Classes, Direct vs Tunneled Speed, and Site Access)
**Runs on:** our fleet observability pipeline (imported into the public report as a timestamped snapshot; also runnable locally if you supply a proxy list).
**Question:** How much do exit IP classes and providers differ in real-world speed, stability, cost, and anti-bot acceptance?

- **Public anonymization & strict whitelist rules:** provider brand names are replaced with non-reversible private labels (`--label-map` for persistent sequential labels, `--label-salt-file` or `SHADEBENCH_LABEL_SALT` for salted HMAC-SHA256 labels, or explicit `--ephemeral-labels` using CSPRNG `secrets.SystemRandom` shuffling; unsalted hashes of provider IDs are never used). All timestamps (`generated_at`, `observed_at`) are parsed strictly as ISO-8601 and re-emitted in canonical UTC (`YYYY-MM-DDTHH:MM:SSZ`) or dropped to `null` if unparseable. Site-access keys are filtered against the explicit public `ALLOWED_SITE_KEYS` allowlist; unknown/internal site keys are dropped and counted in `dropped_unknown_site_keys`. Everything technically informative stays public:
  - **IP class:** declared type vs IP-database inferred type (`residential`, `ISP / business`, `datacenter`)
  - **Region / carrier tier** (whole-word matched into coarse buckets such as `US`, `CA`, `UK`, `EU`, `APAC`, `LATAM`, `MEA` and carrier tiers such as `cable_isp`, `telecom_isp`, `hosting_datacenter`)
  - **Cost:** coarse monthly price bands (`<$2`, `$2-$5`, `$5-$10`, `$10-$25`, `$25+`, `unknown`) in anonymized exports so exact catalog pricing cannot fingerprint a vendor (exact numeric prices are kept only when `--no-anonymize` is used privately)
  - **Direct-through-proxy speed:** small fetch latency (s) and 10 MB download throughput (Mbit/s), *clearly separated* from through-ShadeNet speed so the two methods are never mixed
  - **Through-ShadeNet speed:** cold and warm fetch latency (s) and download throughput (Mbit/s)
  - **Exit IP stability:** requires `>= 2` checks per node to classify a node as `stable` (single-check nodes and check-count-less boolean claims are reported as `insufficient_checks`, never `stable`); `check_match_rate` is computed strictly over `checks_with_known_matches` (never dividing unknown matches by `checks_total`), and `multi_check_nodes` counts all nodes with `>= 2` checks regardless of stable vs rotated outcome
  - **Site access matrix:** real Chromium page loads across allowlisted tiered destinations (open web vs mid-tier vs major anti-bot walls like Google/Cloudflare/Ticketmaster/Zillow), with confounded diagnostic probes (`reddit_deep_link`, `google_repeated_query`) separated and anti-bot responses separated from transport/runtime errors, run on sparse schedules (days 1, 3, 7, 14, 28, `K <= 2` loads/site/round, never retrying blocks) so the test does not burn the IPs it measures.

---

## 5. CLI Interface (Laptop-First)

Implemented commands (`doctor`, `sink`, `prime-warm`, `dataplane`, `phases`, `providers`, `report`):

```sh
# Check local prerequisites (tor, curl, shadenet binary, staked identity, neutral target reachability)
shadebench doctor --target https://your-sink-host

# Self-host neutral sink server
shadebench sink --host 0.0.0.0 --port 8787

# Run implemented suites (--slot-key is REQUIRED for shadenet arm)
shadebench phases --target https://your-sink-host --onion <controlled-node.onion> --plain-onion <control-proxy> --slot-key <decimal> [--pace 0.5]
shadebench dataplane --target https://your-sink-host --routing canopy --blocks 5 --shuffle-workloads --slot-key <decimal> [--warm-state-dir /path/to/arti-cache] [--pace 0.5]
shadebench prime-warm --warm-state-dir /path/to/arti-cache --slot-key <decimal>   # optional, before a warm run
shadebench dataplane --target https://your-sink-host --routing pinned --mode quick --nodes 5 --slot-key <decimal> [--pace 0.5]
shadebench dataplane --target https://your-sink-host --routing pinned --mode full --slot-key <decimal> [--pace 0.5]
shadebench dataplane --target https://your-sink-host --onion <node> --slot-key <decimal> [--pace 0.5] # implies --routing pinned
shadebench providers --from-pane pane.json --anonymize --label-map /private/labels.json
shadebench providers --from-pane pane.json --anonymize --label-salt-file /private/salt.txt              # or SHADEBENCH_LABEL_SALT env var

# Render terminal summary + static HTML report strictly from saved raw runs
shadebench report runs/<timestamp>_dataplane/

# Check sealed run invariants and public artifact hygiene (standalone conformance checker)
python3 verify/check_run_trace.py runs/<timestamp>_dataplane/
```

Planned suites not yet implemented in the CLI: `client` (Suite 1) and `node` (Suite 4).

**Bounded simulation & conformance (`specs/` and `verify/`):** this layer is bounded randomized simulation (Quint) and deterministic trace replay / mutation testing. It can find violations in the behavior it samples; it does not establish correctness for all behaviors. Quint simulates the models (`specs/benchmark_invariants.qnt`, `specs/slot_lease.qnt`), `tests/test_formal_replay.py` replays the sampled traces against the Python code and checks that injected mutants are caught, and the standalone checker (`verify/check_run_trace.py`) tests individual sealed runs for funnel conservation, tail percentile thresholds (`n >= 20` for p95, `n >= 100` for p99), fleet-vs-pooled sample bounds, protocol-isolation gating, deterministic replay of `summary.json` from sealed raw artifacts, and zero home-path, secret, em-dash, or provider-name leaks in public outputs.

**RLN slot-state safety & single-machine rule:** NEVER run the same staked identity on another machine simultaneously or within the same epoch; local locks cannot detect cross-machine nullifier reuse. Locally, `shadebench` isolates Tor and cache state per run (or inside an explicit `--warm-state-dir`) while pinning the canonical RLN slot directory (`SHADENET_SLOT_STATE_DIR` / `SHADE_TREE_SLOT_STATE_DIR`) under an exclusive `flock` lease. It requires `--slot-key <decimal>` for ShadeNet runs, enforces a minimum `shadenet` client version gate (`>= 0.7.2`, rejecting older leaf-keyed binaries), supports `--allowed-binary-sha256` binary allowlisting, enforces an epoch-wait (`65s` > Sepolia 60s) on first launch while holding the lease, supports per-round `--pace <seconds>` pacing, refuses interfering `config.toml` keys (`preopen_books`, `cache_dir`), never creates/copies/resets/deletes slot cursors, refuses ambiguous/corrupt/concurrent slot state, and verifies monotonic cursor progress on shutdown. (Note: upstream v0.7.5 `/_shadenet/status` does not yet expose `identityCommitment` pre-spend; identity mismatches on v0.7.5 are caught at shutdown before any second lease.)

Every run writes a new, sealed directory (`0444` on public raw files after close, `0400` on private `client.log`):
- `meta.json` (`0444`): run UUID, timestamp, full git commit and source tree hash, basename-only binary provenance (`curl`, `tor`, `shadenet` plus SHA-256; never local home-directory paths), verified `tor_impl_by_arm`, `tor_state_mode_by_arm`, `shadenet_version`, `tor_version`, `routing_mode`, `blocks`, `shuffle_workloads`, `workload_orders`, OS/arch, redacted RPC URL, scenario config, and pinned node list (empty in `canopy` mode).
- `state.json` (`0444`): `running` / `complete` / `failed`, event count, and SHA-256 hashes of sealed raw artifacts. Reports verify every digest in `state.json` and display a warning banner for incomplete, failed, tampered, or log-withheld runs.
- `events.jsonl` (`0444`): one JSON record per attempt or unscored observation (`client_bootstrap`, `warmup`, `fanout_4x100k_stream`, `admission_window`) with exact UTC timestamps, `arm`, `routing_mode`, verified `tor_impl` and `tor_state_mode`, `target_url`, `curl_peer_ip`, `destination_ip` (direct arm only), `exit_ip` (null unless directly observed), `observed_gateways`, `observed_gateway`, `node_onion`, `node_version` (null unless directly observed; directory metadata kept separate), verified `reuse_mode` (`new_connection` / `keepalive_reuse` / `unknown`), `admission_mode` (`book_open` / `ticket_spend` / `book_open_and_ticket` / `unknown` / `not_applicable`), `admission_source` (`"admission_timing"` / `"v075_events"` / `null`), window-scoped `admission_timings` (`timing_correlation: "unverified"` until upstream emits per-request IDs), `budget_held` / `queue_waits`, curl timings, `down_mbps` / `transfer_s` / `transfer_down_mbps`, schedule (`parallel` / `serial_rotating`, `start_skew_s`), and outcome classification (`OK`, `TIMEOUT`, `MISSING`, `NODE_REFUSED`, `RPC_ERR`, `TRANSPORT_ERR`, `HTTP_BLOCK`, `OBSERVATION`).
- `client.log` (`0400`, **PRIVATE: DO NOT PUBLISH**): raw client debug logs for local auditability; may contain RPC API keys and destination hostnames.
- `report.html` + `summary.json`: generated purely from `meta.json` + `events.jsonl` (or `providers.json`). Includes top-level `routing_mode`, `by_admission_mode` stratification on ShadeNet workloads, `aggregation_unit`, `arms_info`, `observed_exits`, post-TTFB transfer metrics with `transfer_excluded_count` alongside end-to-end `down_mbps`, and pair-specific confounders on paired diffs. Paired arm differences require strict integer `(block, repeat, call_index)` keys, and `protocol_isolation` claims require `>= 20` qualifying pairs (`n_pairs >= 20`) where every pair has verified `timing_correlation == "verified"`, matched verified non-unknown `tor_impl` family, equal and known `tor_state_mode` on both sides (`cold` or `warm`, never `unknown`), matched verified non-null `exit_ip`, `parallel` schedule, and verified `ticket_spend` mode. `phases` always pins one exit, which limits what the claim covers but does not mix two effects, so `pinned_no_failover` is disclosed in `scope_notes` next to the claim instead of blocking it. Because current live suites do not yet emit per-request `exit_ip` or request-ID-verified `timing_correlation`, live `phases` runs currently report descriptive paired differences only rather than claiming protocol isolation.

---

## 6. Explicit Caveats & Non-Goals

Every public report will print these directly alongside the numbers:
1. **Single vantage point:** laptop/VPS runs reflect one client location and ISP; Tor guard selection and latency vary by geography and time of day.
2. **Fleet colocation:** many current Sepolia preview nodes share a small number of host servers and proxy providers; `N` nodes are not `N` independent geographic operators.
3. **Different exit IPs across arms:** Direct, regular Tor, and ShadeNet exit from different IPs and may hit different CDN edge servers (except in Suite 2's controlled plain-onion vs ShadeNet comparison).
4. **Arti vs C Tor:** Rust ShadeNet uses embedded Arti while regular Tor control and JS ShadeNet use C Tor. Where they differ, we label the Tor client explicitly instead of pretending they are identical.
5. **Testnet RPC noise:** Sepolia public RPC endpoints throttle unpredictably; cold-start RPC sync times are isolated in Suite 1 and never mixed into data-plane throughput.
6. **IP-reputation ethics:** speed/throughput suites only hit neutral hosts; site-access tests never retry blocks and run on low-frequency schedules.
7. **Research preview:** numbers reflect Sepolia v0.7.5 (and `main` preview where labeled), not mainnet production.
