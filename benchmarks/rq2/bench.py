"""Permanent-evidence harness. Full campaign requires a separate explicit review gate."""
import argparse
import csv
import dataclasses
from datetime import datetime, timezone
import hashlib
import importlib.metadata
import json
import math
import os
from pathlib import Path
import platform
import random
import statistics
import subprocess
import sys
import time
import traceback

from core import REPO, ROOT, execute, compare
from workloads import generate, SEEDS


def plain(value):
    if dataclasses.is_dataclass(value):
        return {field.name: plain(getattr(value,field.name)) for field in dataclasses.fields(value)}
    if isinstance(value, dict):
        return {str(key): plain(item) for key,item in value.items()}
    if isinstance(value,(tuple,list)):
        return [plain(item) for item in value]
    return value


def write_json(path,value):
    with Path(path).open('x') as handle:
        json.dump(plain(value),handle,indent=2,sort_keys=True)
        handle.write('\n')


def snapshot():
    def git(*args):
        return subprocess.check_output(['git','-C',str(REPO),*args]).decode()
    names=git('ls-files','-z','--','src','tests','scripts','results','README.md','requirements.txt',
              '.gitignore','docs','spike','manual_experiment','corpus/dev').split('\0')
    names+=git('ls-files','--others','--exclude-standard','-z','--','src','tests','scripts','results','corpus/dev').split('\0')
    return {'commit':git('rev-parse','HEAD').strip(),'branch':git('branch','--show-current').strip(),
            'status':git('status','--short','--untracked-files=all'),
            'tracked_diff_sha256':hashlib.sha256(git('diff','--binary').encode()).hexdigest(),
            'staged_diff_sha256':hashlib.sha256(git('diff','--cached','--binary').encode()).hexdigest(),
            'files':{name:hashlib.sha256((REPO/name).read_bytes()).hexdigest() for name in sorted(set(names)) if name}}


def prepare():
    write_json(ROOT/'repository-before.json',snapshot())
    hardware={}
    try:
        proc=subprocess.run(['/usr/sbin/system_profiler','SPHardwareDataType','-json'],capture_output=True,text=True,timeout=20)
        with (ROOT/'logs'/'hardware-query.log').open('x') as handle:
            handle.write(proc.stderr)
        hardware=[{key:item[key] for key in ('machine_name','machine_model','chip_type','physical_memory','number_processors') if key in item}
                  for item in json.loads(proc.stdout).get('SPHardwareDataType',[])]
    except Exception as error:
        hardware={'unavailable':str(error)}
    write_json(ROOT/'environment.json',{'date_utc':datetime.now(timezone.utc).isoformat(),
               'python':sys.version,'executable':sys.executable,'platform':platform.platform(),
               'architecture':platform.machine(),'hardware':hardware,
               'dependencies':dict(sorted((dist.metadata['Name'],dist.version) for dist in importlib.metadata.distributions()))})
    entries=generate(ROOT/'workloads')
    write_json(ROOT/'workload-plan.json',{'workloads':entries,'repeats':5,'warmups_per_architecture':1,
               'order_seed':51019,'full_campaign_executed':False,
               'five_second_objective':'strictly <5s; only workloads with <=100 written entries in each domain; conclusive results required'})
    print('Prepared',len(entries),'inputs; NO scaling verification executed during preparation.',flush=True)


def checked_output(path):
    path=Path(path).resolve()
    if not path.is_relative_to(ROOT):
        raise PermissionError('all evidence must be in this permanent external workspace')
    return path


def write_line(handle,value):
    handle.write(json.dumps(plain(value),sort_keys=True)+'\n')
    handle.flush()


def worker(path,out,repeats,warmups,order_seed):
    out=checked_output(out)
    if repeats<5 or warmups<1:
        raise ValueError('minimum five timed runs and one warmup per architecture')
    first=['two_pass','smt_only']
    if random.Random(order_seed).randrange(2):
        first.reverse()
    comparisons=[]
    manifest_path=Path(path)/'manifest.json'
    manifest=json.loads(manifest_path.read_text()) if manifest_path.exists() else None
    with (out/'raw.jsonl').open('x') as handle:
        for phase,count in [('warmup',warmups),('timed',repeats)]:
            for repetition in range(count):
                order=first if repetition%2==0 else list(reversed(first))
                pair={}
                for position,architecture in enumerate(order):
                    try:
                        record=execute(path,architecture)
                        record.update(phase=phase,repetition=repetition,position=position,
                                      workload=str(Path(path)),status='ok')
                        if record['verdict'].undecided:
                            record['status']='undecided'
                        if record['witness_errors']:
                            record['status']='invalid_witness'
                        if manifest is not None:
                            observed=sorted({f.category for f in record['verdict'].conflicts})
                            record['expected_categories']=manifest['expected_categories']
                            record['expected_categories_match']=observed==manifest['expected_categories']
                            if not record['expected_categories_match']:
                                record['status']='semantic_mismatch'
                        pair[architecture]=record
                    except Exception:
                        record={'architecture':architecture,'phase':phase,'repetition':repetition,
                                'position':position,'workload':str(Path(path)),status_key():'error',
                                'traceback':traceback.format_exc()}
                    write_line(handle,record)
                if len(pair)==2:
                    comparisons.append({'phase':phase,'repetition':repetition,**compare(pair['two_pass'],pair['smt_only'])})
    write_json(out/'comparisons.json',comparisons)


def status_key():
    return 'status'


def percentile(values,p):
    values=sorted(values)
    if not values:
        return None
    index=(len(values)-1)*p
    lo=math.floor(index)
    hi=math.ceil(index)
    return values[lo]+(values[hi]-values[lo])*(index-lo)


def aggregate(records,planned):
    result={}
    for architecture in ('two_pass','smt_only'):
        group=[record for record in records if record.get('phase')=='timed' and record.get('architecture')==architecture]
        complete=[record for record in group if 'wall_seconds' in record]
        times=[record['wall_seconds'] for record in complete]
        bad=[record for record in group if record.get('status')!='ok']
        item={'planned_runs':planned,'recorded_runs':len(group),'completed_timed_measurements':len(times),
              'failed_or_inconclusive_runs':len(bad),'missing_or_censored_runs':planned-len(group),
              'latency_sample_includes_inconclusive':True,
              'latency_sample_excludes_unmeasured_process_failures':True,
              'status_counts':dict(__import__('collections').Counter(record.get('status') for record in group)),
              'median_seconds':statistics.median(times) if times else None,
              'mean_seconds':statistics.mean(times) if times else None,
              'p95_seconds':percentile(times,.95),'p95_method':'linear interpolation at (n-1)*0.95',
              'min_seconds':min(times) if times else None,'max_seconds':max(times) if times else None}
        for metric in ('parse_seconds','verification_seconds','graph_seconds','enumeration_seconds','smt_seconds',
                       'solver_check_seconds','encoding_and_orchestration_seconds','candidate_checks','z3_queries'):
            values=[record[metric] for record in complete]
            item['median_'+metric]=statistics.median(values) if values else None
        if complete:
            op=complete[0]['onprem_explicit_rules']; cp=complete[0]['cloud_written_entries']
            applicable=op<=100 and cp<=100
            item.update(onprem_explicit_rules=op,cloud_written_entries=cp,
                        objective_applicable=applicable,
                        median_under_five_seconds=(item['median_seconds']<5) if applicable else None,
                        all_runs_under_five_seconds=(all(t<5 for t in times) and len(times)==planned) if applicable else None,
                        objective_met=(len(times)==planned and not bad and max(times)<5) if applicable else None)
        result[architecture]=item
    return result


def run_workloads(entries,out,repeats=5,per_worker_seconds=60,total_seconds=240):
    out=checked_output(out)
    out.mkdir(exist_ok=False)
    started=time.monotonic()
    rng=random.Random(51019)
    entries=list(entries)
    rng.shuffle(entries)
    write_json(out/'execution-plan.json',{'entries':entries,'repeats':repeats,'warmups':1,
               'per_workload_process_limit_seconds':per_worker_seconds,'overall_limit_seconds':total_seconds})
    summary=[]
    for index,entry in enumerate(entries):
        directory=out/entry['id']; directory.mkdir()
        remaining=total_seconds-(time.monotonic()-started)
        state={'id':entry['id'],'path':entry['path']}
        if remaining<=0:
            state['status']='not_run_overall_budget'
        else:
            command=[sys.executable,'-B',str(Path(__file__).resolve()),'worker','--path',entry['path'],
                     '--out',str(directory),'--repeats',str(repeats),'--order-seed',str(51019+index)]
            state['command']=command
            with (directory/'process.log').open('x') as log:
                try:
                    proc=subprocess.run(command,stdout=log,stderr=subprocess.STDOUT,
                         env={**os.environ,'PYTHONDONTWRITEBYTECODE':'1'},timeout=min(per_worker_seconds,remaining))
                    state.update(status='completed' if proc.returncode==0 else 'process_error',exit_code=proc.returncode)
                except subprocess.TimeoutExpired:
                    state['status']='process_timeout'
        records=[]
        if (directory/'raw.jsonl').exists():
            for line in (directory/'raw.jsonl').read_text().splitlines():
                try:
                    records.append(json.loads(line))
                except json.JSONDecodeError:
                    state['partial_record_retained']=True
        comparisons=json.loads((directory/'comparisons.json').read_text()) if (directory/'comparisons.json').exists() else []
        item={'id':entry['id'],'process':state,'statistics':aggregate(records,repeats),
              'comparisons':comparisons,
              'comparison_failures':[record for record in comparisons if not all(record[key] for key in ('findings_match','categories_match','conclusive','witnesses_valid'))]}
        write_json(directory/'summary.json',item)
        summary.append(item)
        print(entry['id'],state['status'],{a:(v['median_seconds'],v['status_counts']) for a,v in item['statistics'].items()},flush=True)
    write_json(out/'summary.json',summary)
    return summary


def devcheck():
    out=ROOT/'development-validation'; out.mkdir(exist_ok=False)
    all_records=[]
    for name in ('A01','B02','C01','D01','D02'):
        path=REPO/'corpus'/'dev'/f'pair_{name}'
        left=execute(path,'two_pass'); right=execute(path,'smt_only')
        comparison=compare(left,right)
        record={'pair_id':name,'two_pass':left,'smt_only':right,'comparison':comparison}
        write_json(out/f'{name}.json',record)
        all_records.append(record)
        print(name,comparison,'queries',left['z3_queries'],right['z3_queries'],flush=True)
    write_json(out/'summary.json',all_records)
    if not all(all(record['comparison'][key] for key in ('findings_match','categories_match','conclusive','witnesses_valid')) for record in all_records):
        raise SystemExit('development validation has discrepancies; retain evidence and do not broaden the experiment')


def integrity():
    before=json.loads((ROOT/'repository-before.json').read_text())
    after=snapshot()
    write_json(ROOT/'repository-after.json',after)
    write_json(ROOT/'integrity.json',{'repository_unchanged':before==after,'checksummed_files':len(before['files'])})
    if before!=after:
        raise SystemExit('repository changed during experiment')
    print('Repository unchanged:',len(before['files']),'files',flush=True)


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('command',choices=('prepare','devcheck','smoke','worker','integrity'))
    parser.add_argument('--path'); parser.add_argument('--out'); parser.add_argument('--repeats',type=int,default=5)
    parser.add_argument('--order-seed',type=int,default=51019)
    args=parser.parse_args()
    if args.command=='prepare': prepare()
    elif args.command=='devcheck': devcheck()
    elif args.command=='integrity': integrity()
    elif args.command=='worker':
        # This CLI intentionally cannot execute large workloads before review.
        path=Path(args.path).resolve()
        if not path.is_relative_to(ROOT/'workloads'):
            raise PermissionError('worker requires external synthetic workload')
        manifest=json.loads((path/'manifest.json').read_text())
        if manifest['size_per_domain']>25:
            raise PermissionError('large-workload execution is disabled pending methodology review')
        worker(path,args.out,args.repeats,1,args.order_seed)
    else:
        plan=json.loads((ROOT/'workload-plan.json').read_text())
        entries=[entry for entry in plan['workloads'] if entry['size_per_domain'] in (10,25) and entry['seed']==SEEDS[0]]
        summary=run_workloads(entries,ROOT/'smoke-results')
        if any(item['process']['status']!='completed' or item['comparison_failures']
               or any(stats['missing_or_censored_runs'] or stats['failed_or_inconclusive_runs']
                      for stats in item['statistics'].values()) for item in summary):
            raise SystemExit('Smoke data retained, but comparative acceptance FAILED; review diagnostics before any broader run')


if __name__=='__main__':
    raise SystemExit('Legacy controller disabled in v2; use the approved campaign.py protocol.')
