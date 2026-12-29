"""Bounded model replay. SHADEBENCH_ITF_DIR may hold previously generated traces."""
import json
import os
from pathlib import Path
import subprocess
from statistics import median

import pytest
from shadebench.suites import dataplane as dp
from verify import check_run_trace as tc
from shadebench import core, report, slot_state as slots, stats

ROOT = Path(__file__).resolve().parents[1]
MUTANT = os.getenv('SHADEBENCH_MUTANT')


def decode(d):
    if '#bigint' in d:
        return int(d['#bigint'])
    if '#tup' in d:
        return tuple(d['#tup'])
    if '#set' in d:
        return set(d['#set'])
    return d


def traces(name, tmp):
    cached = os.getenv('SHADEBENCH_ITF_DIR')
    base = Path(cached) if cached else tmp
    if not cached:
        subprocess.run(['quint', 'run', f'specs/{name}.qnt', '--backend=typescript', '--mbt',
                        '--max-steps=25', '--max-samples=200', '--seed=42', '--n-traces=32',
                        '--verbosity=1', f'--out-itf={base}/{name}_{{seq}}.json'],
                       check=True, timeout=90, cwd=ROOT)
        if os.getenv("SHADEBENCH_SAVE_ITF"):
            for p in base.glob(name + "_*.json"):
                (Path(os.environ["SHADEBENCH_SAVE_ITF"]) / p.name).write_bytes(p.read_bytes())
    files = sorted(base.glob(name + '_*.json'))
    assert files
    for path in files:
        doc = json.loads(path.read_text(), object_hook=decode)
        assert doc['#meta']['status'] == 'ok' and doc['states'][0]['s']['op'] == 'init'
        yield [row['s'] for row in doc['states']]


def test_slot_replay(tmp_path, monkeypatch):
    lease = slots.SlotLease
    if MUTANT == 'skip_epoch_wait':
        monkeypatch.setattr(lease,'wait_epoch',lambda *args: None)
    seen = set()
    if MUTANT == 'allow_cursor_regression':
        monkeypatch.setattr(slots, '_check_forward', lambda *args: None)
    if MUTANT == 'ignore_poisoned_failure':
        original = lease.acquire
        def bypass(*args, **kwargs):
            lease.failure = None
            return original(*args, **kwargs)
        monkeypatch.setattr(lease, 'acquire', staticmethod(bypass))
    if MUTANT == 'skip_stray_cursor_check':
        exists = Path.exists
        monkeypatch.setattr(Path, 'exists', lambda p: p.name != 'rln-slots' and exists(p))
    for i, trace in enumerate(traces('slot_lease', tmp_path)):
        monkeypatch.setattr(lease, 'guard', slots.SlotRunGuard())
        monkeypatch.setattr(lease, 'failure', None)
        root = tmp_path / str(i)
        directory = root / trace[0]['canonical']
        warm = root / trace[0]['isolated']
        directory.mkdir(parents=True)
        warm.mkdir()
        cursor = directory / '7.json'
        env = {'SHADENET_SLOT_STATE_DIR': str(directory)}
        def acquire():
            return lease.acquire(env, warm, 'offline', '7', trace[0]['allow_first_use'])
        held = None
        spent = set(trace[0]['spent_pairs'])
        monkeypatch.setattr(slots, 'other_clients', lambda *args: [99] if state['other_client_active'] else [])
        try:
            for state in trace:
                op = state['op']
                seen.add(op)
                pair = state['cursor_epoch'], state['cursor_slot']
                if op in ('init', 'spend', 'other_spend', 'regress') and state['cursor_exists']:
                    cursor.write_text(json.dumps(dict(version=1, epoch=pair[0], nextSlot=pair[1])))
                if op == 'non_spending':
                    prime = lease.acquire(env,warm,'offline','7',trace[0]['allow_first_use'],non_spending=True)
                    prime.release()
                    assert cursor.exists() == state['cursor_exists']
                elif op == 'other_spend':
                    spent.add((pair[0],pair[1]-1))
                elif op == 'acquire':
                    held = acquire()
                    assert held.directory == directory
                    with pytest.raises(slots.SlotStateError):
                        acquire().release()
                elif op == 'wait':
                    held.wait_epoch(0)
                    assert '7' in lease.guard.waited
                elif op == 'start':
                    held.check_concurrency()
                    assert set(held.child_env().values()) == {str(directory)}
                elif op == 'spend':
                    held.check_concurrency()
                    assert '7' in lease.guard.waited and pair[0] == state['epoch']
                    spent.add((pair[0], pair[1]-1))
                    assert slots.read_cursors(directory)['7.json'] == pair
                elif op == 'other':
                    with pytest.raises(slots.SlotStateError):
                        held.check_concurrency()
                    held.release()
                    held = None
                elif op in ('verify', 'regress', 'stray'):
                    if op == 'stray':
                        (warm / 'shade-tree' / 'rln-slots').mkdir(parents=True)
                    client = object.__new__(core.ShadeNetClient)
                    client.proc = client.log_fh = None
                    client._lease = held
                    client.state_dir = client.warm_state_dir = warm
                    if op == 'verify':
                        client.stop()
                        assert lease.guard.floor['7.json'] == pair
                    else:
                        with pytest.raises(slots.SlotStateError):
                            client.stop()
                    held = None
                elif op == 'blocked':
                    with pytest.raises(slots.SlotStateError, match='earlier slot check'):
                        acquire().release()
                else:
                    assert op in ('init', 'advance')
                assert bool(held) == state['lease_held'] and bool(lease.failure) == state['poisoned']
                assert spent == state['spent_pairs'] and len(spent) == state['spends']
        finally:
            if held:
                held.release()
    assert {'regress','stray','other','blocked','spend','verify'} <= seen


def compare(s):
    rows = []
    for i in range(s['n_pairs']):
        for arm in ('shadenet', 'plain_onion'):
            a = arm == 'shadenet'
            rows.append(dict(arm=arm, workload='probe', outcome='OK', repeat=i, block=1, call_index=1,
                             round_wall_s=2 if a else 1, schedule='parallel' if s['parallel_schedule'] else 'serial',
                             tor_state_mode=s['tor_state_mode'] if a else s['peer'], routing_mode=s['routing_mode'],
                             tor_impl='arti' if a or s['tor_impl_matched'] else 'c-tor',
                             exit_ip='192.0.2.1' if a or s['exit_ip_matched'] else '192.0.2.2',
                             timing_correlation='verified' if s['timing_verified'] else 'unknown',
                             admission_mode='ticket_spend' if s['ticket_spend_only'] else 'book_open'))
    # Stats names this paired_differences; the claim itself belongs to report.
    paired_arm_diffs = stats.paired_differences
    delta = paired_arm_diffs(rows[::2], rows[1::2], lambda e: e['round_wall_s'])
    assert delta['n_pairs'] == s['n_pairs'] and delta['diff']['p50'] == 1
    assert report.summarize_phases({}, rows)['protocol_isolation']['supported'] == s['protocol_isolation']


def tamper(root):
    root.mkdir()
    meta = dict(suite='dataplane',arms=['shadenet'],scheduled_blocks=1,workloads={'fresh_10k':{'rounds':1}})
    boot = dict(arm='shadenet',workload='client_bootstrap',block=1,tor_state_preexisting=False,outcome='TIMEOUT')
    missing = dict(arm='shadenet',workload='fresh_10k',block=1,repeat=1,call_index=0,outcome='MISSING')
    def seal(rows):
        (root/'meta.json').write_text(json.dumps(meta))
        (root/'events.jsonl').write_text(''.join(json.dumps(r)+'\n' for r in rows))
        hashes = {k:tc.sha(root/k) for k in ['meta.json','events.jsonl']}
        (root/'state.json').write_text(json.dumps(dict(events=len(rows),state='complete',sha256=hashes)))
        report.generate_report(root,write_files=True,print_terminal=False)
    seal([boot,missing])
    assert tc.check(root)['private_seal_verified']
    (root/'report.html').write_text(tc.PUBLIC_HTML)
    def publish():
        hashes = {p.name:tc.sha(p) for p in root.iterdir() if p.name!='state.json'}
        (root/'state.json').write_text(json.dumps(dict(events=2,state='complete',published_sha256=hashes,redacted=True)))
    publish()
    assert tc.check(root,published=True)['private_seal_verified'] is False
    (root/'report.html').write_text('fake')
    with pytest.raises(tc.Failure,match='sealed file'):
        tc.check(root,published=True)
    publish()
    with pytest.raises(tc.Failure,match='report.html'):
        tc.check(root,published=True)
    seal([boot,missing])
    (root/'report.html').write_text('fake')
    with pytest.raises(tc.Failure,match='report.html'):
        tc.check(root)
    for rows,reason in [([boot],'scheduled slots'),([boot,dict(missing,tor_state_mode='warm')],'cold labeled'),([boot,dict(missing,note=chr(8212))],'punctuation')]:
        seal(rows)
        with pytest.raises(tc.Failure,match=reason):
            tc.check(root)


def test_benchmark_replay(tmp_path, monkeypatch):
    if MUTANT=='swap_mean_for_median':
        percentile = stats.percentile
        monkeypatch.setattr(stats,'percentile',lambda xs,p: sum(xs)/len(xs) if p==50 and xs else percentile(xs,p))
    if MUTANT=='drop_state_confounder':
        monkeypatch.setattr(stats,'pair_state_confounders',lambda counts: [])
    if MUTANT=='unfloor_transfer_rate':
        monkeypatch.setattr(dp,'MIN_TRANSFER_WINDOW_S',0)
    if MUTANT=='allow_cold_labeled_warm':
        original = tc.audit_schedule
        monkeypatch.setattr(tc,'audit_schedule',lambda m,rs: original(m,[dict(e,tor_state_preexisting=True) for e in rs]))
    tamper(tmp_path/'run')
    assert stats.summarize_values([1,2,100])['p50']==2
    assert 'cold_vs_warm_tor_state' in stats.pair_state_confounders(dict(cold_vs_warm_pairs=1,tor_state_unverified_pairs=0,pinned_pairs=0,different_tor_impl_pairs=0))
    leak = tmp_path/'leak.json'
    for part in ('home','Users','root'):
        raw = '/'+part+'/user/name'
        leak.write_text(json.dumps(raw))
        with pytest.raises(tc.Failure):
            tc.hygiene([leak])
        leak.write_text(json.dumps(core.strip_local_paths(raw)))
        assert tc.hygiene([leak])==1
    for raw in (chr(8212),'Bearer '+'x'*24,'0.12.34.56','2001:db8::1','a'*56+'.onion'):
        leak.write_text(json.dumps(raw))
        with pytest.raises(tc.Failure):
            tc.hygiene([leak])
    for retries in (0,1):
        parsed = dict(admission_timings=[{'kind':'ticket'}],client_retries=retries)
        assert dp._window_admission_mode(parsed)[0]==('unknown' if retries else 'ticket_spend')
    for size,ms in [(99999,50),(100000,49),(100000,50)]:
        window,_ = dp._transfer_window(size,1+ms/1000,1)
        assert (dp._mbps(size,window) if window else None)==(16 if size>=100000 and ms>=50 else None)
    if MUTANT == 'fold_timeout_into_latency':
        fleet = stats.fleet_aggregate
        monkeypatch.setattr(stats, 'fleet_aggregate', lambda rows, fn: fleet([
            dict(e, outcome='OK') if e['outcome']=='TIMEOUT' else e for e in rows], fn))
    if MUTANT in ('emit_p95_small_n','emit_p99_small_n'):
        summarize = stats.summarize_values
        def early(xs, **kwargs):
            result = summarize(xs, **kwargs)
            if 0 < len(xs) < 20:
                result[MUTANT.split('_')[1]] = max(xs)
            return result
        monkeypatch.setattr(stats, 'summarize_values', early)
    if MUTANT == 'false_protocol_isolation':
        phases = report.summarize_phases
        monkeypatch.setattr(report, 'summarize_phases', lambda *args: dict(phases(*args), protocol_isolation={'supported':True}))
    seen = set()
    for trace in traces('benchmark_invariants', tmp_path):
        rows = []
        for s in trace:
            op = s['op']
            seen.add(op)
            if op == 'compare':
                compare(s)
            elif op not in ('init','redact','publish'):
                value = (0,1,2,100)[s['node']] if op == 'OK' else 999
                rows.extend([dict(outcome=op, node_id=str(s['node']), latency=value, throughput=value*10)] * s['batch'])
            if s['published']:
                assert not (s['home'] or s['labels'] or s['secrets'])
            counts = stats.outcome_counts(rows)
            for n in (1,2,3):
                assert s[f"node{n}"] == sum(e["outcome"]=="OK" and e["node_id"]==str(n) for e in rows)
            for key in ('scheduled','attempted','ok','missing','failed','observations'):
                assert counts[key] == s[key]
            for key, factor in [('latency',1),('throughput',10)]:
                agg = stats.fleet_aggregate(rows, lambda e: e[key])
                medians = {str(n):(0,1,2,100)[n]*factor for n in s['nodes']}
                assert agg['per_node_medians'] == medians
                assert agg['fleet']['p50'] == (median(medians.values()) if medians else None)
                assert agg['pooled'] == stats.summarize_values([e[key] for e in rows if e['outcome']=='OK'])
                assert agg['pooled']['n'] == s[key]
                for tail in ('p95','p99'):
                    assert (agg['pooled'][tail] is not None) == s[tail+'_emitted']
    assert {'TIMEOUT','OK','MISSING','OBSERVATION','compare','publish'} <= seen
