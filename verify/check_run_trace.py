"""Read-only conformance checks for sealed runs and public outputs."""
import argparse
import ipaddress
import math
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from shadebench import report, stats, OUTCOMES
from collections import defaultdict
from statistics import median
from shadebench.suites.providers import load_label_map


class Failure(Exception):
    pass


def require(condition, reason):
    if not condition:
        raise Failure(reason)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def files(directory):
    if not directory.is_dir():
        raise FileNotFoundError
    paths = []
    for p in directory.rglob('*'):
        require(not p.is_symlink(), 'symlink in target')
        if p.is_file():
            paths.append(p)
    if not paths:
        raise RuntimeError('empty target')
    return sorted(paths)


SECRET = re.compile(r'-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|(?:gh[pousr]_|github_pat_|sk-[a-z]*-?|AKIA)[\w-]{16,}|'
                    r'(?i:bearer\s+[\w.-]{16,}|(?:password|api[_-]?key|secret|token)["\']?\s*[:=]\s*["\']?[\w+/=-]{16,})')


CREDENTIAL = re.compile(r'''(?ix)\bbearer\s+\S+|\w+://[^/\s@]+:[^/\s@]+@|\b(?:password|secret|api[_-]?(?:key|token)|token)["']?\s*[:=]\s*["']?[^\s"',}]+''')
ADDRESS = re.compile(r'(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)|(?<![\w:])[\da-f:]*:[\da-f:]*:[\da-f:]*(?![\w:])', re.I)
VERSIONS = {'tor_version','shadenet_version','curl','python','release','shadebench_version'}


PUBLIC_HTML = '<!doctype html><title>Redacted benchmark</title><a href="summary.json">Redacted summary</a> | <a href="state.json">Published digests</a>'


def hygiene(paths, label_map=None, public=True, source=False):
    labels = load_label_map(label_map) if label_map else {}
    if label_map and not labels:
        raise ValueError('empty label map')
    if not paths:
        raise RuntimeError('empty target')
    for path in paths:
        require(not path.is_symlink(), 'unsafe link')
        text = path.read_bytes().decode('utf8', 'replace')
        def scan(value, key='', addresses=True):
            if isinstance(value, dict):
                for k,v in value.items():
                    scan(k)
                    scan(v,k)
                    if k.lower() in {'secret','password','api_key','api_token','token'} and v:
                        raise Failure('secret field')
            elif isinstance(value,list):
                for v in value:
                    scan(v)
            elif isinstance(value,str):
                for pattern, reason in [(r'/(?:home|Users|root)/','local path'), (chr(8212),'punctuation'), (SECRET,'secret'), (SECRET if source else CREDENTIAL,'credential')]:
                    require(not re.search(pattern,value), f'{reason} in {path.name}')
                for label in labels:
                    require(label.casefold() not in value.casefold(), 'provider leak')
                if public and addresses:
                    require(not re.search(r'[a-z2-7]{56}\.onion',value,re.I),'onion leak')
                    if key in VERSIONS and re.fullmatch(r'(?:Tor version |curl |shadenet )?\d+(?:\.\d+){1,3}[.\w+-]*',value):
                        return
                    for token in ADDRESS.findall(value):
                        try:
                            ip = ipaddress.ip_address(token)
                        except ValueError:
                            continue
                        require(str(ip) in ('127.0.0.1','::1','0.0.0.0'),'address in '+path.name)
        scan(path.name)
        structured = path.suffix in ('.json','.jsonl')
        scan(text, addresses=not structured)
        if structured:
            for line in text.splitlines() if path.suffix=='.jsonl' else [text]:
                scan(json.loads(line,object_pairs_hook=unique))
    return len(paths)


def walk(obj):
    if isinstance(obj, list):
        for item in obj:
            walk(item)
    elif isinstance(obj, dict):
        if 'scheduled' in obj and 'attempted' in obj:
            require(obj['scheduled'] == obj['attempted'] + obj['missing'] and
                    obj['attempted'] == obj['ok'] + obj['failed'], 'funnel')
        for tail, minimum in [('p95',20),('p99',100)]:
            if obj.get(tail) is not None:
                require(obj.get('n',0) >= minimum, tail+' below threshold')
        if obj.get('protocol_isolation_supported'):
            require(obj['n_pairs'] >= 20 and not obj['confounders'] and
                    obj['mode_filter_a'] == 'ticket_spend', 'confounded comparison')
        for key, value in obj.items():
            if key.endswith('_pooled') and value and 'outcomes' in obj:
                fleet = obj[key[:-6]+'fleet']
                require(fleet['n'] <= value['n'] <= obj['outcomes']['ok'], 'fleet sample count')
            walk(value)


def unique(pairs):
    require(len(dict(pairs)) == len(pairs), 'duplicate JSON key')
    return dict(pairs)


def audit_schedule(meta, rows):
    cold = set()
    actual = Counter()
    for e in rows:
        key = e.get('block'),e.get('arm')
        w = e.get('workload','')
        if e.get('tor_state_preexisting') is False:
            cold.add(key)
        require(key not in cold or e.get('tor_state_mode')!='warm','cold labeled warm')
        if e.get('outcome')!='OBSERVATION' and e.get('scored',True) and w not in report._NON_SCORED_WORKLOADS and w!='warmup':
            actual['keepalive_10k' if w.startswith('keepalive_10k_') else w,key[1]] += 1
    if 'scheduled_blocks' not in meta:
        return
    config = meta.get('config') or {}
    specs = meta.get('workloads_spec') or config.get('workloads') or meta.get('workloads') or config
    require(isinstance(specs,dict) and specs and meta.get('arms'),'missing workload config')
    expected = Counter()
    for w,spec in specs.items():
        n = int(spec.get('rounds',spec.get('repeats',1))) * (int(spec['calls']) if w=='keepalive_10k' else 1)
        for arm in meta['arms']:
            expected[w,arm] = n * meta['scheduled_blocks']
    require(actual==expected,'scheduled slots missing')


def admission(e):
    mode = e.get('admission_mode')
    if mode is None:
        return e.get('reuse_mode') if e.get('reuse_mode') in stats.ADMISSION_MODES else 'unknown'
    return {'ticket':'ticket_spend','session':'book_open','tunnel':'plain_tunnel'}.get(mode,mode)


def audit_strata(entry, ok, phases):
    by = defaultdict(list)
    for e in ok:
        v = report._extract_total_s(e)
        if v is not None:
            by[admission(e)].append(v*1000 if phases else v)
    strata = entry['by_admission_mode']
    field = 'total_ms' if phases else 'latency_s_pooled'
    require(by.keys() <= strata.keys() and sum(s['n'] for s in strata.values())==entry[field]['n'],'strata partition')
    for mode,s in strata.items():
        xs = by[mode]
        d = s[field]
        require(s['n']==d['n']==len(xs) and (d['p95'] is not None)==(len(xs)>=20),'stratum size')
        for key,fn in [('p50',median),('min',min),('max',max)]:
            require(d[key]==(round(fn(xs),1 if phases else 4) if xs else None),'stratum '+key)


def transfer(e):
    c = e.get('curl') or {}
    size,t,f = (c.get(k) for k in ('size_download','total_s','ttfb_s'))
    if not all(type(v) in (int,float) and math.isfinite(v) for v in (size,t,f)) or size<100000 or f<=0:
        return None
    window = round(t-f,6)
    if window<0.05:
        return None
    return size*8/window/1000000


def audit_pairs(summary, groups, phases):
    for work, data in ([(None,summary)] if phases else summary['workloads'].items()):
        for pair in data['paired_deltas_ms' if phases else 'paired_diffs_s'].values():
            if not pair:
                continue
            sides = []
            for side in 'ab':
                indexed = defaultdict(list)
                mode = pair.get('mode_filter_'+side)
                for e in groups[work,pair['arm_'+side]]:
                    key = tuple(e.get(k) for k in ('block','repeat','call_index'))
                    if e['outcome']=='OK' and all(type(i) is int for i in key) and (not mode or admission(e)==mode) and report._extract_total_s(e) is not None:
                        indexed[key].append(e)
                sides.append(indexed)
            a,b = sides
            matches = [(a[k][0],b[k][0]) for k in a.keys() & b.keys() if len(a[k])==len(b[k])==1]
            require(len(matches)==pair['n_pairs'],'matched pairs')
            for name,field,test in [
                ('cold_vs_warm_tor_state','cold_vs_warm_pairs',lambda p:{e.get('tor_state_mode') for e in p}=={'cold','warm'}),
                ('tor_state_unverified','tor_state_unverified_pairs',lambda p:any(e['arm']!='direct' and e.get('tor_state_mode') in (None,'','unknown') for e in p)),
                ('pinned_no_failover','pinned_pairs',lambda p:any(e['arm']=='shadenet' and e.get('routing_mode')=='pinned' for e in p))]:
                n = sum(map(test,matches))
                require(pair['pair_confounder_counts'][field]==n and (not n or name in pair['confounders'] + pair.get('scope_notes',[])),name)


def audit_samples(summary, rows):
    """Rebuild distributions without fleet_aggregate or report's filtering loop."""
    phases = summary['suite'] == 'phases'
    groups = defaultdict(list)
    for e in rows:
        if e['outcome'] == 'OBSERVATION' or e.get('workload') in report._NON_SCORED_WORKLOADS:
            continue
        if phases and (e.get('workload') == 'warmup' or e.get('scored') is False):
            continue
        key = None if phases else report._effective_workload(e)
        groups[key, e['arm']].append(e)
    canopy = summary.get('routing_mode')=='canopy'
    if not phases:
        require(summary.get('aggregation_unit')==('block' if canopy else 'exit'),'missing or incorrect aggregation unit; regenerate derived report')
        exits = summary.get('observed_exits')
        if canopy or exits:
            eligible = [e for (w,a),es in groups.items() if a=='shadenet' and w!='warmup' for e in es if e['outcome']=='OK' and e.get('scored',True)]
            ambiguous = [e for e in eligible if e.get('gateway_ambiguous') or len(set(e.get('observed_gateways') or []))>1]
            attributed = sum(bool(e.get('observed_gateway')) for e in eligible if e not in ambiguous)
            require(exits and exits['total_ok']==len(eligible) and exits['ambiguous_ok']==len(ambiguous) and exits['attributed_ok']==attributed and exits['unattributed_ok']==len(eligible)-attributed-len(ambiguous),'exit partition')
    audit_pairs(summary,groups,phases)
    pairs = defaultdict(list)
    for (work, arm), events in groups.items():
        entry = (summary if phases else summary['workloads'][work])['arms'][arm]
        counts = entry['outcomes']
        ok = [e for e in events if e['outcome']=='OK']
        require(len(events)==counts['scheduled'] and len(ok)==counts['ok'] and
                counts['missing']==sum(e['outcome']=='MISSING' for e in events), 'raw funnel mismatch')
        if arm=='shadenet':
            audit_strata(entry,ok,phases)
        if phases:
            for name, extract in [('total_ms',report._extract_total_s),('ttfb_ms',report._extract_ttfb_s),('tls_ms',report._extract_tls_s)]:
                values = [v*1000.0 for e in ok if (v:=extract(e)) is not None]
                if values or entry[name] is not None:
                    require(entry[name]==stats.summarize_values(values,digits=1), 'phase distribution')
            for e in ok:
                key = tuple(e.get(k) for k in ('block','repeat','call_index'))
                if arm=='shadenet' and report._effective_admission_mode(e)!='ticket_spend':
                    continue
                if all(type(n) is int for n in key) and report._extract_total_s(e) is not None:
                    pairs[arm,key].append(e)
            continue
        for name in ('latency_s','ttfb_s','down_mbps','up_mbps','transfer_down_mbps'):
            if entry.get(name+'_pooled') is None:
                continue
            digits = 3 if name.endswith('mbps') else 4
            nodes = defaultdict(list)
            samples = []
            for e in ok:
                if name=='transfer_down_mbps':
                    value = None if report._queued(e) else transfer(e)
                    if 'transfer_down_mbps' not in e and 'transfer_s' not in e:
                        value = None  # legacy, never recorded
                elif name=='latency_s':
                    value = report._extract_total_s(e)
                elif name=='ttfb_s':
                    value = report._extract_ttfb_s(e)
                else:
                    value = None if report._queued(e) else stats._finite_float(e.get(name))
                if value is not None:
                    nodes[e.get('block') if canopy else str(e.get('node_onion') or e.get('node_id') or 'single')].append(value)
                    samples.append(value)
            if name=='transfer_down_mbps':
                require(entry['transfer_excluded_count']==sum(not report._queued(e) for e in ok)-len(samples),'transfer exclusions')
            medians = [round(median(v),digits) for v in nodes.values()]
            for suffix,values in [('_fleet',medians),('_pooled',samples)]:
                require(entry[name+suffix]==stats.summarize_values(values,digits=digits), 'fleet/pooled mismatch')
    if summary.get('protocol_isolation',{}).get('supported'):
        n = 0
        for (arm,key), left in pairs.items():
            right = pairs.get(('plain_onion',key),[])
            if arm!='shadenet' or len(left)!=1 or len(right)!=1:
                continue
            a,b = left[0],right[0]
            family = report._tor_impl_family(a.get('tor_impl'))
            require(a.get('tor_state_mode')==b.get('tor_state_mode') and a.get('tor_state_mode') in ('cold','warm'),'unverified state')
            require(family not in ('none','unknown') and family==report._tor_impl_family(b.get('tor_impl')) and
                    a.get('exit_ip')==b.get('exit_ip') and isinstance(a.get('exit_ip'),str) and
                    a['exit_ip'].strip().lower() not in ('','unknown') and a.get('timing_correlation')=='verified' and
                    a.get('admission_mode')=='ticket_spend' and a.get('schedule')==b.get('schedule')=='parallel',
                    'confounded matched pair')
            n += 1
        require(n>=20 and n==summary['paired_deltas_ms']['shadenet_ticket_over_plain_onion_ms']['n_pairs'], 'pair count')


def check(run, site=None, labels=None, published=False):
    def load(name):
        return json.loads((run/name).read_text(), object_pairs_hook=unique)
    state = load('state.json')
    hashes = state['published_sha256' if published else 'sha256']
    if published:
        require({'summary.json','report.html'} <= hashes.keys(), 'unsealed public outputs')
    require((run/'report.html').is_file(), 'missing report.html')
    require(state['state']=='complete' and {'events.jsonl','meta.json'} <= hashes.keys(), 'incomplete seal')
    for name, digest in hashes.items():
        p = run/name
        require(p.resolve().is_relative_to(run.resolve()) and not p.is_symlink() and
                p.is_file() and sha(p)==digest, 'sealed file mismatch')
    meta = load('meta.json')
    require(meta['suite'] in ('phases','dataplane','providers'), 'unknown suite')
    rows = [json.loads(line, object_pairs_hook=unique) for line in (run/'events.jsonl').read_text().splitlines()]
    if not rows and meta['suite'] != 'providers':
        raise RuntimeError('empty events')
    require(len(rows)==state['events'], 'event count')
    if meta['suite']=='providers':
        require('providers.json' in hashes, 'unsealed providers')
    else:
        for row in rows:
            require(row.get('outcome') in {*OUTCOMES,'MISSING','OBSERVATION'}, 'invalid outcome')
            if meta.get('arms') and row['outcome']!='OBSERVATION':
                require(row['arm'] in meta['arms'], 'undeclared arm')
    summary = load('summary.json')
    walk(summary)
    if meta['suite']!='providers':
        if meta.get('routing_mode'):
            require(summary.get('routing_mode')==meta['routing_mode'],'routing mode')
        audit_schedule(meta, rows)
        audit_samples(summary, rows)
    # Recompute every field, including pair-level reasons, from the sealed inputs.
    expected = report.generate_report(run, write_files=False, print_terminal=False)
    if published:
        require(summary['integrity']==dict(state='complete',verified=True,log_withheld=False,warnings=[]),'invalid source integrity claim')
        expected['integrity'] = summary['integrity']
        html = PUBLIC_HTML
    else:
        require(expected['integrity']['verified'], 'integrity failure')
        html = report.render_html_report(expected)
    require((run/'report.html').read_bytes()==html.encode(), 'report.html mismatch')
    require(json.dumps(summary,sort_keys=True,allow_nan=False)==json.dumps(expected,sort_keys=True,allow_nan=False),
            'summary differs from sealed event replay')
    if summary.get('protocol_isolation',{}).get('supported'):
        pair = summary['paired_deltas_ms']['shadenet_ticket_over_plain_onion_ms']
        require(pair['protocol_isolation_supported'] and not summary['protocol_isolation']['reasons'], 'false isolation')
    hygiene(files(run),labels,public=published)
    if site:
        hygiene(files(site),labels)
    return {'events':len(rows),'sealed':len(hashes),'mode':'published' if published else 'raw',
            'private_seal_verified':not published,
            'checks_run':['digests','replay','html','hygiene'] + (['provider_label_map'] if labels else []),
            'checks_skipped':[] if labels else ['provider_label_map']}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('run_dir',type=Path)
    parser.add_argument('--site-dir',type=Path)
    parser.add_argument('--label-map',type=Path)
    parser.add_argument('--json',action='store_true')
    parser.add_argument('--published',action='store_true')
    args = parser.parse_args()
    try:
        info = check(args.run_dir,args.site_dir,args.label_map,args.published)
        code = 0
    except (Failure, KeyError, json.JSONDecodeError) as exc:
        info = {'reason':str(exc) if isinstance(exc,Failure) else 'malformed input'}
        code = 1
    except Exception as exc:
        info = {'reason':type(exc).__name__}
        code = 2
    info.setdefault('checks_skipped',[] if args.label_map else ['provider_label_map'])
    info.setdefault('mode','published' if args.published else 'raw')
    info.setdefault('private_seal_verified',False)
    info['verdict'] = ['PASSED','FAILED','INFRA_FAIL'][code]
    print(json.dumps(info) if args.json else info)
    sys.exit(code)
