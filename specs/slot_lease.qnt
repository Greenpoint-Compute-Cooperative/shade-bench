// @covered_files: shadebench/slot_state.py
// One identity, atomic stop includes the wrapper's isolated directory check.
module slot_lease {
  var s: {op:str, lease_held:bool, canonical:str, isolated:str, cursor_exists:bool,
    allow_first_use:bool, first_lease_done:bool, epoch:int, floor_epoch:int, floor_slot:int,
    cursor_epoch:int, cursor_slot:int, epoch_waited:bool, other_client_active:bool,
    poisoned:bool, stray_slot_dir:bool, running:bool, spent_pairs:Set[(int,int)], spends:int}
  action init = {
    nondet existsAlready = Set(true,false).oneOf()
    s' = {op:"init", lease_held:false, canonical:"canonical", isolated:"warm",
      cursor_exists:existsAlready, allow_first_use:not(existsAlready), first_lease_done:false,
      epoch:1, floor_epoch:0, floor_slot:0, cursor_epoch:if(existsAlready) 1 else 0,
      cursor_slot:0, epoch_waited:false, other_client_active:false, poisoned:false,
      stray_slot_dir:false, running:false, spent_pairs:if(existsAlready) Set() else Set((1,0)), spends:if(existsAlready) 0 else 1}
  }
  action acquire_ok = all {not(s.lease_held or s.poisoned or s.other_client_active or s.stray_slot_dir),
    s.canonical != s.isolated, s.cursor_exists or (s.allow_first_use and not(s.first_lease_done)),
    s' = {...s, op:"acquire", lease_held:true, first_lease_done:true,
      floor_epoch:s.cursor_epoch, floor_slot:s.cursor_slot}}
  action wait_epoch_ok = all {s.lease_held, not(s.epoch_waited),
    s' = {...s, op:"wait", epoch_waited:true, epoch:s.epoch+1}}
  action start_client = all {s.lease_held, s.epoch_waited, not(s.running),
    s' = {...s, op:"start", running:true}}
  val slot = if(s.cursor_epoch == s.epoch) s.cursor_slot else 0
  action spend_slot = all {s.running, not(s.other_client_active),
    s' = {...s, op:"spend", cursor_exists:true, cursor_epoch:s.epoch, cursor_slot:slot+1,
      spends:s.spends+1, spent_pairs:s.spent_pairs.union(Set((s.epoch,slot)))}}
  action stop_verify_ok = all {s.running, s.cursor_exists, not(s.stray_slot_dir),
    s' = {...s, op:"verify", running:false, lease_held:false}}
  action fault_cursor_regressed = all {s.running, s.floor_epoch > 0,
    s' = {...s, op:"regress", cursor_epoch:0, cursor_slot:0, poisoned:true, running:false, lease_held:false}}
  action fault_stray_cursor = all {s.running,
    s' = {...s, op:"stray", stray_slot_dir:true, poisoned:true, running:false, lease_held:false}}
  action fault_other_client_appeared = all {s.lease_held, s.cursor_exists, not(s.running),
    s' = {...s, op:"other", other_client_active:true, lease_held:false}}
  // The competing client writes through the canonical cursor after lease release.
  action other_spend = all {s.other_client_active, not(s.lease_held),
    s' = {...s, op:"other_spend", cursor_epoch:s.epoch, cursor_slot:slot+1,
      spends:s.spends+1, spent_pairs:s.spent_pairs.union(Set((s.epoch,slot)))}}
  action prime = all {not(s.lease_held or s.other_client_active or s.poisoned),
    s' = {...s, op:"non_spending"}}
  action advance_epoch = all {not(s.poisoned), s' = {...s, op:"advance", epoch:s.epoch+1, other_client_active:false}}
  action attempt_acquire_while_poisoned = all {s.poisoned, s' = {...s, op:"blocked", lease_held:false}}
  action step = any {prime, other_spend, acquire_ok, wait_epoch_ok, start_client, spend_slot, stop_verify_ok,
    fault_cursor_regressed, fault_stray_cursor, fault_other_client_appeared, advance_epoch, attempt_acquire_while_poisoned}
  val inv_no_nullifier_reuse = s.spent_pairs.size() == s.spends
  val inv_monotonic_cursor = s.op != "verify" or s.cursor_epoch > s.floor_epoch or (s.cursor_epoch == s.floor_epoch and s.cursor_slot >= s.floor_slot)
  val inv_exclusive_spend = s.op != "spend" or (s.lease_held and not(s.other_client_active))
  val inv_epoch_wait_enforced = s.op != "spend" or s.epoch_waited
  val inv_poisoned_blocks_acquire = not(s.poisoned and s.lease_held)
  val inv_no_stray_verified = s.op != "verify" or not(s.stray_slot_dir)
  val witness_spend = s.op == "spend" and s.allow_first_use
  val witness_other = s.op == "other_spend"
  val witness_prime = s.op == "non_spending" and not(s.cursor_exists)
  val witness_verify = s.op == "verify"
  val witness_poison = s.poisoned and s.op == "blocked"
}
