// @covered_files: shadebench/stats.py shadebench/report.py shadebench/core.py shadebench/suites/dataplane.py shadebench/suites/phases.py shadebench/provenance.py
module benchmark_invariants {
  pure val MIN_N_P95 = 20
  pure val MIN_N_P99 = 100
  var s: {routing_mode:str, unitName:str, preexisting:bool, tor_state_mode:str, peer:str,
    admission:str, tickets:int, books:int, unknowns:int, bytes:int, millis:int, valid:bool, op:str, batch:int, node:int, scheduled:int, attempted:int, missing:int, ok:int,
    failed:int, observations:int, latency:int, throughput:int, nodes:Set[int], node1:int, node2:int, node3:int,
    p95_emitted:bool, p99_emitted:bool, n_pairs:int, timing_verified:bool,
    tor_impl_matched:bool, exit_ip_matched:bool, parallel_schedule:bool, ticket_spend_only:bool,
    protocol_isolation:bool, published:bool, home:int, labels:int, secrets:int}
  action init = s' = {routing_mode:"canopy", unitName:"block", preexisting:false, tor_state_mode:"unknown", peer:"unknown",
    admission:"unknown", tickets:0, books:0, unknowns:0, bytes:0, millis:0, valid:false, op:"init", batch:0, node:0, scheduled:0, attempted:0, missing:0, ok:0,
    failed:0, observations:0, latency:0, throughput:0, nodes:Set(), node1:0, node2:0, node3:0, p95_emitted:false,
    p99_emitted:false, n_pairs:0, timing_verified:false, tor_impl_matched:false,
    exit_ip_matched:false, parallel_schedule:false, ticket_spend_only:false,
    protocol_isolation:false, published:false, home:1, labels:1, secrets:1}
  action ingest = {
    nondet outcome = Set("OK","TIMEOUT","NODE_REFUSED","TRANSPORT_ERR","RPC_ERR","HTTP_BLOCK","MISSING","OBSERVATION").oneOf()
    nondet mode = Set("book_open","ticket_spend","unknown").oneOf()
    nondet sizeBytes = Set(99999,100000).oneOf()
    nondet ms = Set(49,50).oneOf()
    nondet id = 1.to(3).oneOf()
    nondet amount = Set(1,19,20,99,100).oneOf()
    val k = if(outcome == "OK") amount else 1
    val obs = if(outcome == "OBSERVATION") 1 else 0
    val miss = if(outcome == "MISSING") 1 else 0
    val good = if(outcome == "OK") k else 0
    s' = {...s, op:outcome, admission:mode, bytes:sizeBytes, millis:ms,
      valid:good > 0 and sizeBytes >= 100000 and ms >= 50,
      tickets:s.tickets+(if(mode == "ticket_spend") good else 0),
      books:s.books+(if(mode == "book_open") good else 0),
      unknowns:s.unknowns+(if(mode == "unknown") good else 0), batch:k, node:id, scheduled:s.scheduled+k-obs,
      attempted:s.attempted+k-obs-miss, missing:s.missing+miss, ok:s.ok+good,
      failed:s.failed+k-obs-miss-good, observations:s.observations+obs,
      latency:s.latency+good, throughput:s.throughput+good,
      node1:s.node1+(if(id == 1) good else 0), node2:s.node2+(if(id == 2) good else 0),
      node3:s.node3+(if(id == 3) good else 0),
      nodes:if(good > 0) s.nodes.union(Set(id)) else s.nodes,
      p95_emitted:s.ok+good >= MIN_N_P95, p99_emitted:s.ok+good >= MIN_N_P99}
  }
  action compare = {
    nondet n = Set(1,19,20,21).oneOf()
    nondet issue = 0.to(8).oneOf()
    nondet warm = Set(true,false).oneOf()
    val local = if(issue == 6) "unknown" else if(warm) "warm" else "cold"
    s' = {...s, op:"compare", preexisting:warm, tor_state_mode:local,
      peer:if(issue == 7) (if(warm) "cold" else "warm") else local,
      routing_mode:if(issue == 8) "pinned" else "canopy", unitName:if(issue == 8) "exit" else "block", n_pairs:n, timing_verified:issue != 1, tor_impl_matched:issue != 2,
      exit_ip_matched:issue != 3, parallel_schedule:issue != 4, ticket_spend_only:issue != 5,
      protocol_isolation:n >= 20 and (issue == 0 or issue == 8)}
  }
  action redact = s' = {...s, op:"redact", home:0, labels:0, secrets:0}
  action publish = all {s.home+s.labels+s.secrets == 0, s' = {...s, op:"publish", published:true}}
  action step = any {ingest, compare, redact, publish}
  // Each node contributes one median regardless of the number of OK samples.
  val inv_fleet_weight = s.node1+s.node2+s.node3 == s.ok and s.nodes.size() ==
    (if(s.node1 > 0) 1 else 0)+(if(s.node2 > 0) 1 else 0)+(if(s.node3 > 0) 1 else 0)
  val inv_non_ok_excluded = s.latency == s.ok and s.throughput == s.ok and s.nodes.size() <= s.ok
  val inv_funnel_conservation = s.scheduled == s.attempted+s.missing and s.attempted == s.ok+s.failed
  val inv_tail_gating = (not(s.p95_emitted) or s.ok >= 20) and (not(s.p99_emitted) or s.ok >= 100)
  val inv_weight = (s.routing_mode == "canopy") == (s.unitName == "block")
  val inv_warm = s.preexisting or s.tor_state_mode != "warm"
  val inv_partition = s.tickets+s.books+s.unknowns == s.ok
  val inv_floor = not(s.valid) or (s.bytes >= 100000 and s.millis >= 50)
  val inv_state = not(s.protocol_isolation) or (s.tor_state_mode != "unknown" and s.peer == s.tor_state_mode)
  val witness_pinned = s.routing_mode == "pinned"
  val witness_mismatch = s.peer != s.tor_state_mode
  val witness_rate = s.valid
  val witness_strata = s.tickets > 0 and s.books > 0
  val inv_protocol_isolation_sound = not(s.protocol_isolation) or (s.n_pairs >= 20 and s.timing_verified and s.tor_impl_matched and s.exit_ip_matched and s.parallel_schedule and s.ticket_spend_only)
  val inv_publish_clean = not(s.published) or (s.home == 0 and s.labels == 0 and s.secrets == 0)
  val witness_tail = s.p99_emitted and s.p95_emitted
  val witness_pair = s.protocol_isolation
  val witness_publish = s.published
  val witness_mixed = s.nodes.size() > 1 and s.failed > 0
}
