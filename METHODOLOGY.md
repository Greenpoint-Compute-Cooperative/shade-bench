# shadebench Methodology

Status: Active benchmark specification (v0.1, updated 2026-12-28). Implemented CLI commands: `doctor`, `sink`, `dataplane`, `phases`, `providers`, `report`; planned suites: `client` (Suite 1) and `node` (Suite 4).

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
- `TIMEOUT`: client or curl hit the per-attempt timeout (`60s` for latency/API probes, `120s` for 10 MB throughput).
- `NODE_REFUSED`: gateway explicitly rejected the connection (`session-lost`, `root-not-recent`, `bad-target`, `rate-slashed`). Reason code is preserved.
- `RPC_ERR`: failure fetching member set or chain state.
- `TRANSPORT_ERR`: Tor circuit build failed, onion dial timed out, or local proxy returned 503 without a node refusal.
- `HTTP_BLOCK`: upstream returned 403, 429, CAPTCHA, or anti-bot JS challenge (tracked with `block_kind`: `access_denied`, `captcha`, `challenge`, `rate_limited`).

### Aggregation Rules
- **Unit of analysis for fleet metrics is the node, not the raw request:** compute per-node median first, then report median, p95, and min/max across nodes (prevents fast or slow individual nodes from skewing pooled numbers).
- **For per-request distributions (client/transport/single-node):** report `n`, success rate (`ok / total`), `p50`, `p95`, `p99`, and `min / max` over `OK` attempts, always right next to the full outcome breakdown.
- **No silent retries:** `shadebench` never retries a failed attempt. Retries inside the client itself (if any) are counted from client debug logs.
- **Observed log-window classifications vs request-correlated verification:** socket reuse (`reuse_mode`: `new_connection`, `keepalive_reuse`, `unknown`) is verified per request directly from curl's `num_connects`. By contrast, `admission_mode` (`book_open`, `ticket_spend`, `unknown`, `not_applicable`) and `admission_timings` are parsed from the ShadeNet client's debug log over the attempt's time window and explicitly tagged `timing_correlation: "unverified"` unless upstream emits per-request correlation IDs; log-window observations are never represented as request-correlated proof.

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

Four arms run in parallel batches against the same fixed-region neutral target (`n = 15` per arm):
1. **Direct clearnet** (baseline RTT & TLS).
2. **Regular 3-hop Tor exit** (standard Tor baseline).
3. **Plain Tor onion service (no RLN / no ShadeNet)** hosted on the exact same server & egress as the ShadeNet node (controls for 6-hop onion rendezvous + same exit IP).
4. **ShadeNet (Rust client + node with `SHADE_TREE_TIMING_ECHO=1`)** returning exact node-side phases (`read`, `checks`, `verify_wait`, `verify`, `admit`, `dns`, `connect`, `ack`, `total`) alongside client-side `slot_ms`, `prove_ms`, `dial_ms`, `ack_ms`.

*Why this matters:* comparing arm 4 to arm 3 isolates ShadeNet's true protocol tax. Comparing arm 3 to arm 2 isolates 6-hop onion routing from 3-hop exit routing. Note: C Tor vs Arti is still explicitly labeled so Tor implementation differences aren't hidden.

### Suite 3: `dataplane` (Fleet Latency, Throughput, and Agent Workloads)
**Runs on:** your laptop (`--quick` samples 5 random canopy nodes, ~10 min; `--full` tests all listed canopy nodes).
**Question:** What latency, bandwidth, and reliability does a user actually get across the live canopy on real payloads?

On each tested node, **Direct, 3-hop Tor, and ShadeNet run in parallel** (the three arms do not share an RLN identity, so parallel execution controls for time-of-day network weather without RLN slot contention). One unscored warm-up request opens the ShadeNet session book first and its cold-open timing/outcome is logged separately from warm ticket-spend and keep-alive requests.

Workloads and **why each exists**:
1. **Small fetch, fresh connection (`10 KB`, `n = 5` per node):** isolates per-connection setup (ticket dial + ack + TLS + TTFB) with negligible transfer time. Explicitly labeled as connection-setup latency, not bandwidth.
2. **Small fetch, reused HTTP/1.1 keep-alive (`10 KB`, `n = 10` sequential calls on 1 socket):** measures steady-state RTT once the ShadeNet tunnel and TLS session are already open (models sequential REST/RPC calls by an agent). First call scored separately from calls 2 to 10.
3. **Download throughput scaling (`100 KB`, `1 MB`, `10 MB`, `n = 2` per size per node):** separates latency-bound fetches (`100 KB`, ~a typical HTML page) from sustained streaming bandwidth (`1 MB` and `10 MB`, reported in **Mbit/s** and total seconds).
4. **Upload throughput / prompt POST (`450 KB` and `1 MB` POST, measured to TTFB and total, `n = 2` per node):** tests upstream pipe, which behaves differently from download over Tor. `450 KB` matches ~112k tokens (~median LLM API request size in our own agent logs); `1 MB` tests sustained upload.
5. **Parallel fan-out (`4` concurrent `100 KB` GETs, `n = 2` rounds per node):** models a real browser or multi-fetch agent hitting multiple resources at once (tests ticket concurrency and head-of-line behavior).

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

Implemented commands (`doctor`, `sink`, `dataplane`, `phases`, `providers`, `report`):

```sh
# Check local prerequisites (tor, curl, shadenet binary, staked identity, neutral target reachability)
shadebench doctor --target https://your-sink-host

# Self-host neutral sink server
shadebench sink --host 0.0.0.0 --port 8787

# Run implemented suites (--slot-key is REQUIRED for shadenet arm)
shadebench phases --target https://your-sink-host --onion <controlled-node.onion> --plain-onion <control-proxy> --slot-key <decimal> [--pace 0.5]
shadebench dataplane --target https://your-sink-host --mode quick --slot-key <decimal> [--pace 0.5]   # 5 random nodes
shadebench dataplane --target https://your-sink-host --mode full --slot-key <decimal> [--pace 0.5]    # all listed canopy nodes
shadebench dataplane --target https://your-sink-host --onion <node> --slot-key <decimal> [--pace 0.5] # pin one specific node
shadebench providers --from-pane pane.json --anonymize --label-map /private/labels.json
shadebench providers --from-pane pane.json --anonymize --label-salt-file /private/salt.txt              # or SHADEBENCH_LABEL_SALT env var

# Render terminal summary + static HTML report strictly from saved raw runs
shadebench report runs/<timestamp>_dataplane/
```

Planned suites not yet implemented in the CLI: `client` (Suite 1) and `node` (Suite 4).

**RLN slot-state safety & single-machine rule:** NEVER run the same staked identity on another machine simultaneously or within the same epoch; local locks cannot detect cross-machine nullifier reuse. Locally, `shadebench` isolates Tor and cache state per run while pinning the canonical RLN slot directory (`SHADENET_SLOT_STATE_DIR` / `SHADE_TREE_SLOT_STATE_DIR`) under an exclusive `flock` lease. It requires `--slot-key <decimal>` for ShadeNet runs, enforces a minimum `shadenet` client version gate (`>= 0.7.2`, rejecting older leaf-keyed binaries), supports `--allowed-binary-sha256` binary allowlisting, enforces an epoch-wait (`65s` > Sepolia 60s) on first launch while holding the lease, supports per-round `--pace <seconds>` pacing, refuses interfering `config.toml` keys (`preopen_books`, `cache_dir`), never creates/copies/resets/deletes slot cursors, refuses ambiguous/corrupt/concurrent slot state, and verifies monotonic cursor progress on shutdown. (Note: upstream v0.7.5 `/_shadenet/status` does not yet expose `identityCommitment` pre-spend; identity mismatches on v0.7.5 are caught at shutdown before any second lease.)

Every run writes a new, sealed directory (`0444` on public raw files after close, `0400` on private `client.log`):
- `meta.json` (`0444`): run UUID, timestamp, full git commit and source tree hash, binary provenance (`curl`, `tor`, `shadenet`), OS/arch, redacted RPC URL, scenario config, full node list.
- `state.json` (`0444`): `running` / `complete` / `failed`, event count, and SHA-256 hashes of sealed raw artifacts. Reports verify every digest in `state.json` and display a warning banner for incomplete, failed, tampered, or log-withheld runs.
- `events.jsonl` (`0444`): one JSON record per attempt or unscored observation (`client_bootstrap`, `warmup`, `fanout_4x100k_stream`, `admission_window`) with exact UTC timestamps, `arm`, `target_url`, `curl_peer_ip`, `destination_ip` (direct arm only), `exit_ip` (null unless directly observed), `node_onion`, `node_version` (null unless directly observed; directory metadata kept separate), verified `reuse_mode` (`new_connection` / `keepalive_reuse` / `unknown`), `admission_mode` (`book_open` / `ticket_spend` / `unknown` / `not_applicable`), window-scoped `admission_timings` (`timing_correlation: "unverified"` until upstream emits per-request IDs), `budget_held` / `queue_waits`, curl timings, schedule (`parallel` / `serial_rotating`, `start_skew_s`), and outcome classification (`OK`, `TIMEOUT`, `MISSING`, `NODE_REFUSED`, `RPC_ERR`, `TRANSPORT_ERR`, `HTTP_BLOCK`, `OBSERVATION`).
- `client.log` (`0400`, **PRIVATE: DO NOT PUBLISH**): raw client debug logs for local auditability; may contain RPC API keys and destination hostnames.
- `report.html` + `summary.json`: generated purely from `meta.json` + `events.jsonl` (or `providers.json`). Paired arm differences require strict integer `(block, repeat, call_index)` keys, and `protocol_isolation` claims require `>= 20` qualifying pairs (`n_pairs >= 20`) where every pair has verified `timing_correlation == "verified"`, matched verified non-unknown `tor_impl` family, matched verified non-null `exit_ip`, `parallel` schedule, and verified `ticket_spend` mode. Because current live suites do not yet emit per-request `exit_ip` or request-ID-verified `timing_correlation`, live `phases` runs currently report descriptive paired differences only rather than claiming protocol isolation.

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
