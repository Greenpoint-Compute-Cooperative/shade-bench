"""Bounded safety gates. Content checksums are not signatures."""
import argparse
import ast
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from check_run_trace import ROOT, Failure, files, hygiene, require, sha

ANCHORS = Path('verify/spec-anchors.json')
LATEST = Path('.verify/receipts/latest.json')
REPLAY = 'tests/test_formal_replay.py'
MUTANTS = ('allow_cursor_regression','ignore_poisoned_failure','skip_stray_cursor_check',
           'fold_timeout_into_latency','emit_p95_small_n','false_protocol_isolation',
           'swap_mean_for_median','skip_epoch_wait','emit_p99_small_n','drop_state_confounder',
           'unfloor_transfer_rate','allow_cold_labeled_warm')
MODELS = {'slot_lease':'no_nullifier_reuse monotonic_cursor exclusive_spend epoch_wait_enforced poisoned_blocks_acquire no_stray_verified',
          'benchmark_invariants':'fleet_weight non_ok_excluded funnel_conservation tail_gating protocol_isolation_sound publish_clean'}


def command(argv, **env):
    clean = {k:v for k,v in os.environ.items() if k not in ('SHADEBENCH_MUTANT','SHADEBENCH_ITF_DIR',
             'SHADEBENCH_SAVE_ITF','PYTEST_ADDOPTS','PYTEST_CURRENT_TEST')}
    p = subprocess.run(argv, env={**clean,**env}, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                       text=True, timeout=240)
    if p.returncode < 0:
        raise RuntimeError('terminated')
    return p.returncode,p.stdout


def git(*args):
    rc,out = command(['git',*args])
    if rc or not out:
        raise RuntimeError('git unavailable')
    return out.strip()


def watched():
    names = git('ls-files','-co','--exclude-standard','-z').rstrip('\0').split('\0')
    return sorted(Path(n) for n in names if not n.startswith('.verify/') and Path(n).exists())


def digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True).encode()).hexdigest()


def snapshot():
    paths = watched()
    for directory in (args.run_dir,args.site_dir):
        if directory:
            paths.extend(files(directory))
    if args.label_map:
        paths.append(args.label_map)
    return dict(head=git('rev-parse','HEAD'),tree=digest([(str(p),sha(p)) for p in paths]),
                run=bool(args.run_dir),site=bool(args.site_dir),labels=bool(args.label_map))


def check_hygiene():
    return hygiene(watched(), args.label_map, public=False, source=True) + (hygiene(files(args.site_dir),args.label_map) if args.site_dir else 0)


def specs():
    paths = sorted(Path('specs').glob('*.qnt'))
    if not paths:
        raise RuntimeError('no models')
    require(set(MODELS) <= {p.stem for p in paths},'missing model')
    for path in paths:
        src = re.sub(r'//[^\n]*|/\*.*?\*/','',path.read_text(),flags=re.S)
        inv = re.findall(r'\bval\s+(inv_\w+)\s*=',src)
        witnesses = re.findall(r'\bval\s+(witness_\w+)\s*=',src)
        require(inv and witnesses and all('inv_'+n in inv for n in MODELS.get(path.stem,'').split()), 'missing invariant or witness')
        require(not re.search(r'\bval\s+inv\w*\s*=\s*\(*\s*true\b|\bassume\b[^\n]*\bfalse\b',src),'vacuous model')
        for expr in re.findall(r'val\s+inv_\w+\s*=\s*(.*?)(?=\n\s*(?:val|action|}))',src,re.S):
            flat = re.sub(r'[\s()]','',expr)
            require(not re.fullmatch(r'([\w.]+)(?:==|>=|<=|implies)\1|notfalse|true',flat)
                    and not re.search(r'\bor\s+true\b|false\s+implies|\btrue\s+or\b',expr),'trivial invariant')
        yield path,inv,witnesses


def anti_vacuity():
    models = list(specs())
    count = 0
    for path in Path('tests').rglob('*.py'):
        tree = ast.parse(path.read_text())
        def checked(fn):
            return any(isinstance(a,ast.Assert) or isinstance(a,ast.Call) and re.fullmatch(r'self\.assert\w+|pytest\.raises',ast.unparse(a.func)) for a in ast.walk(fn))
        helpers = {fn.name for fn in ast.walk(tree) if isinstance(fn,ast.FunctionDef) and checked(fn)}
        for node in ast.walk(tree):
            if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)):
                for dec in node.decorator_list:
                    text = ast.unparse(dec)
                    if re.search(r'\bmark\.skip(if)?\b',text):
                        require(re.search(r'#\d+|[A-Z]+-\d+',text),'unticketed skip')
            if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef)) and node.name.startswith('test_'):
                count += 1
                assertions = [a.test for a in ast.walk(node) if isinstance(a,ast.Assert)]
                require(checked(node) or any(isinstance(a,ast.Call) and ast.unparse(a.func).removeprefix('self.') in helpers for a in ast.walk(node)), 'no assertion: '+node.name)
                require(not assertions or not all(isinstance(a,ast.Constant) and a.value is True for a in assertions),'constant test')
    if not count:
        raise RuntimeError('no tests')
    return dict(models=len(models),tests=count)


def spec_drift(refresh=False):
    result = {}
    for path,_,_ in specs():
        names = re.findall(r'(?m)^// @covered_files:\s*(.+)$',path.read_text())
        require(len(names)==1,'missing coverage')
        covered = names[0].split()
        require(all(Path(n).resolve().is_relative_to(ROOT/'shadebench') for n in covered),'invalid coverage')
        result[path.name] = {n:sha(Path(n)) for n in covered}
    if refresh:
        ANCHORS.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    require(json.loads(ANCHORS.read_text())==result,'anchor mismatch')
    return result


def quint_models():
    results = {}
    for path,inv,witnesses in specs():
        rc,_ = command(['quint','typecheck',str(path)])
        require(rc==0,'typecheck '+path.name)
        rc,out = command(['quint','run',str(path),'--backend=typescript','--max-samples=200',
                          '--max-steps=25','--seed=42','--verbosity=1','--invariant='+' and '.join(inv),
                          '--witnesses',*witnesses])
        require(rc==0 and '[ok] No violation found' in out,'simulation '+path.name)
        hits = {k:int(v) for k,v in re.findall(r'(witness_\w+) was witnessed in (\d+) trace',out)}
        require(all(hits.get(w,0)>0 for w in witnesses),'unreachable witness')
        results[path.name] = dict(invariants=inv,hits=hits)
    return results


def suite(replay=False, mutant='', **env):
    rc,out = command([sys.executable,'-m','pytest','-q','--tb=short','--color=no',*([REPLAY] if replay else [])],
                     SHADEBENCH_MUTANT=mutant,**env)
    if rc not in (0,1) or not out.strip() or 'TimeoutExpired' in out or 'CalledProcessError' in out:
        raise RuntimeError('pytest infrastructure')
    counts = {k:0 for k in ('passed','failed','skipped')}
    counts.update({k:int(v) for v,k in re.findall(r'(\d+) (passed|failed|skipped)\b',out.strip().splitlines()[-1])})
    if mutant:
        case = 'slot' if mutant in MUTANTS[:3] or mutant=='skip_epoch_wait' else 'benchmark'
        require(rc==1 and counts==dict(passed=1,failed=1,skipped=0) and
                f'FAILED {REPLAY}::test_{case}_replay' in out and
                ('AssertionError' in out or 'DID NOT RAISE' in out or 'E   assert ' in out), 'missing expected kill: '+mutant)
    else:
        require(rc==0 and counts['passed']>0 and not counts['failed'] and (not replay or counts['passed']==2),'pytest '+str(counts))
    return counts


def mutant_kills():
    with tempfile.TemporaryDirectory() as tmp:
        result = {'clean':suite(True,SHADEBENCH_SAVE_ITF=tmp)}
        for name in MUTANTS:
            result[name] = suite(True,name,SHADEBENCH_ITF_DIR=tmp)
        return result


def run_conformance():
    argv = [sys.executable,'verify/check_run_trace.py',str(args.run_dir),'--json']
    for flag,path in [('--site-dir',args.site_dir),('--label-map',args.label_map)]:
        if path:
            argv.extend([flag,str(path)])
    rc,out = command(argv)
    if rc not in (0,1):
        raise RuntimeError('run checker')
    info = json.loads(out)
    require(not rc and info['verdict']=='PASSED','nonconforming run')
    return info


def main():
    gates = dict(hygiene=check_hygiene,anti_vacuity=anti_vacuity,spec_drift=spec_drift,
                 quint_models=quint_models,pytest_suite=suite,mutant_kills=mutant_kills)
    if args.run_dir:
        gates['run_conformance'] = run_conformance
    if args.verify_receipt:
        doc = json.loads(args.verify_receipt.read_text())
        checksum = doc.pop('checksum')
        require(checksum==digest(doc) and doc['inputs']==snapshot() and doc['verdict']=='PASSED' and
                list(doc['gates'])==list(gates) and all(g['status']=='PASSED' and g['summary'] for g in doc['gates'].values()),'invalid or stale receipt')
        print('PASSED')
        return 0
    doc = {'gates':{}}
    code = 0
    try:
        if args.refresh_anchors:
            spec_drift(True)
        doc['inputs'] = snapshot()
    except Exception:
        code = 2
    for name,fn in gates.items():
        start = time.monotonic()
        try:
            summary = fn()
            status = 'PASSED'
        except Failure as exc:
            status,summary,code = 'FAILED',str(exc),max(code,1)
        except Exception as exc:
            status,summary,code = 'INFRA_FAIL',type(exc).__name__,2
        doc['gates'][name] = dict(status=status,seconds=round(time.monotonic()-start,3),summary=summary)
        print(name,status,summary,flush=True)
    try:
        if snapshot()!=doc['inputs']:
            code = 2
    except Exception:
        code = 2
    doc['verdict'] = ['PASSED','FAILED','INFRA_FAIL'][code]
    doc['checksum'] = digest(doc)
    LATEST.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=LATEST.parent,mode='w',delete=False) as tmp:
        json.dump(doc,tmp,indent=2)
    os.replace(tmp.name,LATEST)
    print(doc['verdict'],doc['checksum'])
    return code


if __name__=='__main__':
    parser = argparse.ArgumentParser()
    for name in ('site-dir','run-dir','label-map','verify-receipt'):
        parser.add_argument('--'+name,type=lambda p:Path(p).resolve())
    parser.add_argument('--refresh-anchors',action='store_true')
    args = parser.parse_args()
    os.chdir(ROOT)
    try:
        sys.exit(main())
    except Failure as exc:
        print('FAILED',exc)
        sys.exit(1)
    except Exception as exc:
        print('INFRA_FAIL',type(exc).__name__)
        sys.exit(2)
