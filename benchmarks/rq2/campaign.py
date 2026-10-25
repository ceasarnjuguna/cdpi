"""Version 2.1 controller: independent objectives and tri-state equivalence."""
import argparse
from collections import Counter
from dataclasses import fields, is_dataclass
from enum import Enum
import hashlib
import json
import os
from pathlib import Path
import random
import signal
import statistics
import subprocess
import sys
import time
import traceback

ROOT = Path(__file__).resolve().parent
ARCHITECTURES = ('two_pass', 'smt_only')
EXECUTION_AUTHORISED = False


def plain(value):
    if is_dataclass(value):return {f.name:plain(getattr(value,f.name)) for f in fields(value)}
    if isinstance(value,Enum):return value.value
    if isinstance(value,dict):return {str(k):plain(v) for k,v in value.items()}
    if isinstance(value,(list,tuple)):return [plain(v) for v in value]
    return value


def write(path, value):
    with Path(path).open('x') as f:json.dump(plain(value),f,indent=2,sort_keys=True);f.write('\n')


def aggregate(records, planned, size):
    """Never report a survivor-only median as the planned sample's median."""
    timed=[r for r in records if r.get('phase')=='timed']
    observed=[r['wall_seconds'] for r in timed if r.get('wall_seconds') is not None]
    complete=len(timed)==planned and len(observed)==planned
    statuses=Counter(r['status'] for r in timed)
    clean=complete and all(r['status']=='ok' for r in timed)
    applicable=size<=100
    conclusive=(False if any(r['status']=='undecided' for r in timed) else
                True if len(timed)==planned and all(r['status'] in
                    ('ok','invalid_witness','semantic_mismatch') for r in timed) else None)
    return {'planned_runs':planned,'recorded_runs':len(timed),'observed_latencies':observed,
            'status_counts':dict(statuses),'missing_runs':max(0,planned-len(timed)),
            'censored_runs':sum(r.get('censored',False) for r in timed),
            'median_seconds':statistics.median(observed) if complete else None,
            'min_seconds':min(observed) if complete else None,
            'max_seconds':max(observed) if complete else None,
            'latency_summary_status':'complete' if complete else 'censored_or_missing',
            'observed_only_median_diagnostic':statistics.median(observed) if observed else None,
            'verification_only_median_seconds':statistics.median(r['verification_seconds'] for r in timed) if complete else None,
            'objective_applicable':applicable,
            'performance_met':all(t<5.0 for t in observed) if applicable and complete else None,
            'verification_conclusive':conclusive,
            'objective_met':bool(clean and all(t<5.0 for t in observed)) if applicable else None,
            'unobserved_latency_bound':None,
            'censoring_note':'The 120s process limit includes startup/post-processing; it is not an exact bound on verification latency. Incomplete primary medians are unavailable, never survivor-only.'}


def comparison(left, right):
    decided=left.get('status')=='ok' and right.get('status')=='ok'
    comparable=decided and all(r.get('finding_signatures') is not None for r in (left,right))
    match=left['finding_signatures']==right['finding_signatures'] if comparable else None
    return {'findings_match':match,'conclusive':comparable,
            'semantic_mismatch':match is False or any(r.get('status')=='semantic_mismatch' for r in (left,right)),
            'witnesses_valid':(not left.get('witness_errors') and not right.get('witness_errors')) if comparable else None}


def summarise_records(plan, records, protocol):
    """Rebuild comparisons from raw records; unavailable is not disagreement."""
    indexed={}
    for record in records:
        key=(record['workload'],record['phase'],record['repetition'],record['architecture'])
        if key in indexed:raise ValueError(f'duplicate raw execution: {key}')
        indexed[key]=record
    comparisons=[];summaries=[]
    for entry in plan:
        for phase,count in [('warmup',protocol['warmups_per_architecture']),('timed',protocol['timed_runs_per_architecture'])]:
            for repeat in range(count):
                pair=[indexed.get((entry['id'],phase,repeat,architecture),{}) for architecture in ARCHITECTURES]
                comparisons.append({'workload':entry['id'],'phase':phase,'repetition':repeat,**comparison(*pair)})
        relevant=[c for c in comparisons if c['workload']==entry['id']]
        timed=[c for c in relevant if c['phase']=='timed']
        agreement=(False if any(c['semantic_mismatch'] for c in relevant) else
                   True if all(c['findings_match'] is True and c['conclusive'] and c['witnesses_valid'] is True for c in timed) else None)
        for architecture in ARCHITECTURES:
            group=[r for r in records if r['workload']==entry['id'] and r['architecture']==architecture]
            item={'workload':entry['id'],'architecture':architecture,'size_per_domain':entry['size_per_domain'],
                  'density':entry['density'],'scenario':entry['scenario'],'seed':entry['seed'],
                  **aggregate(group,protocol['timed_runs_per_architecture'],entry['size_per_domain'])}
            own=item['objective_met']
            item['architecture_objective_met']=own
            item['architecture_agreement']=agreement
            if item['objective_applicable']:
                item['objective_met']=False if own is False or agreement is False else agreement
            summaries.append(item)
    return summaries, comparisons


def regenerate_summary(directory, output):
    """Read completed raw files only; never execute or overwrite an experiment."""
    directory=Path(directory);output=Path(output)
    execution=json.loads((directory/'execution-plan.json').read_text())
    records=[json.loads(p.read_text()) for p in sorted(directory.glob('record-*.json'))]
    summaries,comparisons=summarise_records(execution['workloads'],records,execution['protocol'])
    output.mkdir(parents=True,exist_ok=False)
    write(output/'comparisons.json',comparisons);write(output/'summary.json',summaries)
    return summaries


def run_process(command, directory, deadline_seconds, environment=None):
    """One process group per workload/architecture/execution; no shared timeout."""
    directory=Path(directory);directory.mkdir(parents=True,exist_ok=False)
    started=time.monotonic()
    with (directory/'process.log').open('x') as log:
        child=subprocess.Popen(command,stdout=log,stderr=subprocess.STDOUT,
                               env={**os.environ,**(environment or {})},start_new_session=True)
        try:
            code=child.wait(timeout=deadline_seconds)
            state={'status':'completed' if code==0 else 'process_error','exit_code':code,'censored':False}
        except subprocess.TimeoutExpired:
            os.killpg(child.pid,signal.SIGKILL);child.wait()
            state={'status':'process_timeout','exit_code':child.returncode,'censored':True}
    state.update(command=command,deadline_seconds=deadline_seconds,process_elapsed_seconds=time.monotonic()-started)
    write(directory/'process.json',state)
    return state


def worker(path, architecture, out):
    from core import execute, finding_signatures
    path=Path(path).resolve();out=Path(out).resolve()
    if not path.is_relative_to(ROOT/'workloads') or not out.is_relative_to(ROOT):
        raise PermissionError('v2 worker requires versioned external workload and output paths')
    manifest=json.loads((path/'manifest.json').read_text())
    for name,digest in manifest['input_sha256'].items():
        if hashlib.sha256((path/name).read_bytes()).hexdigest()!=digest:
            raise ValueError('workload hash mismatch')
    try:
        result=execute(path,architecture)
        result['finding_signatures']=finding_signatures(result['verdict'])
        observed=sorted({f.category for f in result['verdict'].conflicts})
        result['expected_categories_match']=observed==manifest['expected_categories']
        result['status']=('undecided' if result['verdict'].undecided else
                          'invalid_witness' if result['witness_errors'] else
                          'semantic_mismatch' if not result['expected_categories_match'] else 'ok')
    except Exception:
        result={'architecture':architecture,'status':'error','traceback':traceback.format_exc()}
    result.update(workload=path.name,size_per_domain=manifest['size_per_domain'],density=manifest['density'],
                  scenario=manifest['scenario'],seed=manifest['seed'],input_sha256=manifest['input_sha256'],censored=False)
    write(out/'result.json',result)


def execute_plan(plan, output, protocol):
    """Not called during preparation. Future authorisation must update the gate."""
    if not EXECUTION_AUTHORISED or not protocol.get('execution_authorised'):
        raise PermissionError('RQ2 performance execution awaits researcher authorisation')
    output=Path(output).resolve()
    if not output.is_relative_to(ROOT):raise PermissionError('external v2 output required')
    output.mkdir(exist_ok=False)
    from core import REPO
    source=json.loads((ROOT/'source-fingerprint.json').read_text())
    if any(hashlib.sha256((REPO/n).read_bytes()).hexdigest()!=h for n,h in source['files'].items()):
        raise RuntimeError('accepted working-tree source changed')
    plan=list(plan)
    random.Random(protocol['order_seed']).shuffle(plan)
    write(output/'execution-plan.json',{'protocol':protocol,'workloads':plan})
    started=time.monotonic();records=[];comparisons=[];stop_semantic=False
    for index,entry in enumerate(plan):
        path=ROOT/'workloads'/entry['id']
        for phase,count in [('warmup',protocol['warmups_per_architecture']),('timed',protocol['timed_runs_per_architecture'])]:
            for repeat in range(count):
                order=list(ARCHITECTURES)
                if (index+repeat)%2:order.reverse()
                pair={}
                for position,architecture in enumerate(order):
                    metadata={'architecture':architecture,'phase':phase,'repetition':repeat,'position':position,
                              'workload':entry['id'],'size_per_domain':entry['size_per_domain'],'density':entry['density'],
                              'scenario':entry['scenario'],'seed':entry['seed'],'input_sha256':entry['input_sha256'],
                              'source_fingerprint_sha256':hashlib.sha256((ROOT/'source-fingerprint.json').read_bytes()).hexdigest(),
                              'environment_sha256':hashlib.sha256((ROOT/'environment.json').read_bytes()).hexdigest(),
                              'benchmark_manifest_sha256':hashlib.sha256((ROOT/'BENCHMARK-SHA256SUMS').read_bytes()).hexdigest()}
                    remaining=protocol['campaign_deadline_seconds']-(time.monotonic()-started)
                    if stop_semantic or remaining<protocol['process_deadline_seconds']:
                        record={**metadata,'status':'not_run_semantic_gate' if stop_semantic else 'not_run_campaign_deadline','censored':True}
                    else:
                        d=output/entry['id']/f'{phase}-{repeat}-{architecture}'
                        command=[sys.executable,'-B',str(Path(__file__).resolve()),'worker','--path',str(path),'--architecture',architecture,'--out',str(d)]
                        state=run_process(command,d,protocol['process_deadline_seconds'],{'PYTHONDONTWRITEBYTECODE':'1'})
                        record={**metadata,**state}
                        if (d/'result.json').exists():
                            record.update(json.loads((d/'result.json').read_text()))
                            record['process_status']=state['status']
                            if state['status']!='completed':record.update(status=state['status'],censored=state['censored'])
                        elif state['status']=='completed':record.update(status='error',error='child returned without complete result')
                    records.append(record);pair[architecture]=record
                    write(output/f'record-{len(records):05d}.json',record)
                compared=comparison(pair['two_pass'],pair['smt_only'])
                comparisons.append({'workload':entry['id'],'phase':phase,'repetition':repeat,**compared})
                if compared['semantic_mismatch']:stop_semantic=True
    summaries,comparisons=summarise_records(plan,records,protocol)
    write(output/'comparisons.json',comparisons);write(output/'summary.json',summaries)
    return summaries


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command',choices=('plan','worker','run','summarise'))
    parser.add_argument('--path');parser.add_argument('--architecture',choices=ARCHITECTURES);parser.add_argument('--out')
    args=parser.parse_args()
    if args.command=='summarise':
        regenerate_summary(args.path,args.out)
    elif args.command=='worker':
        if not EXECUTION_AUTHORISED:raise PermissionError('benchmark worker disabled pending authorisation')
        worker(args.path,args.architecture,args.out)
    elif args.command=='plan':
        protocol=json.loads((ROOT/'protocol.json').read_text())
        plan=json.loads((ROOT/'workload-plan.json').read_text())['workloads']
        print(json.dumps({'protocol':protocol,'prepared_workloads':len(plan),'campaign_executed':False},indent=2))
    else:
        protocol=json.loads((ROOT/'protocol.json').read_text())
        plan=json.loads((ROOT/'workload-plan.json').read_text())['workloads']
        selected=[e for e in plan if e['size_per_domain'] in protocol['primary_sizes']]
        execute_plan(selected,args.out,protocol)


if __name__=='__main__':main()
