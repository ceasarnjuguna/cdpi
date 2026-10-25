"""Functional fairness, accounting and deadline tests; no timing campaign."""
import sys
import hashlib
import json
from unittest.mock import patch

import pytest

import campaign
import core
from cdpi.engine import smt_pass
from test_benchmark import write_pair


def test_each_architecture_reuses_one_fresh_production_encoding(tmp_path, monkeypatch):
    path=write_pair(tmp_path/'pair',scenario='boundary')
    contexts=[]
    original=smt_pass.EncodingContext
    class Observed(original):
        def __init__(self,*args,**kwargs):
            super().__init__(*args,**kwargs);contexts.append(self)
    monkeypatch.setattr(smt_pass,'EncodingContext',Observed)
    monkeypatch.setattr(core.engine,'EncodingContext',Observed)
    original_confirm=smt_pass.confirm_candidate
    used=[]
    def confirm(*args,**kwargs):
        used.append(kwargs['encoding']);return original_confirm(*args,**kwargs)
    monkeypatch.setattr(smt_pass,'confirm_candidate',confirm)
    monkeypatch.setattr(core.engine,'confirm_candidate',confirm)
    for architecture in ('two_pass','smt_only','smt_only'):
        used.clear();before=len(contexts)
        core.execute(path,architecture)
        assert len(contexts)==before+1 and len(used)>1
        assert all(context is contexts[-1] for context in used)
    assert len({id(context) for context in contexts})==3


def test_baseline_membership_builds_are_shared_not_per_obligation(tmp_path):
    path=write_pair(tmp_path/'pair',scenario='boundary')
    original=smt_pass._member
    counts=[]
    for architecture in ('two_pass','smt_only'):
        with patch.object(smt_pass,'_member',wraps=original) as member:
            result=core.execute(path,architecture)
        counts.append(member.call_count)
        assert member.call_count < result['z3_queries']
    assert counts[0]==counts[1]


def record(status='ok',wall=1.):
    return {'phase':'timed','status':status,'wall_seconds':wall,'verification_seconds':wall/2,'censored':False}


def test_timeout_is_retained_without_survivor_only_primary_median():
    rows=[record() for _ in range(9)]+[{'phase':'timed','status':'process_timeout','censored':True}]
    result=campaign.aggregate(rows,10,100)
    assert result['recorded_runs']==10 and result['censored_runs']==1
    assert result['median_seconds'] is None and not result['objective_met']
    assert result['observed_only_median_diagnostic']==1.
    assert result['unobserved_latency_bound'] is None


@pytest.mark.parametrize('status',['undecided','error','semantic_mismatch'])
def test_incomplete_or_invalid_results_cannot_pass_objective(status):
    rows=[record(status)]+[record() for _ in range(9)]
    assert campaign.aggregate(rows,10,50)['objective_met'] is False


def test_threshold_is_strict_and_large_workloads_are_exploratory():
    assert campaign.aggregate([record(wall=5.)]*10,10,100)['objective_met'] is False
    assert campaign.aggregate([record()]*10,10,150)['objective_met'] is None


def test_unknown_is_not_misreported_as_semantic_disagreement():
    result=campaign.comparison({'status':'undecided','finding_signatures':[]},
                               {'status':'ok','finding_signatures':[['B',['a','b']]]})
    assert not result['conclusive'] and not result['semantic_mismatch']


def test_deadline_kills_an_independent_process(tmp_path):
    state=campaign.run_process([sys.executable,'-B','-c','import time;time.sleep(10)'],tmp_path/'deadline',.05)
    assert state['status']=='process_timeout' and state['censored']
    assert state['process_elapsed_seconds']<3


def test_campaign_gate_blocks_without_running_any_process(tmp_path, monkeypatch):
    monkeypatch.setattr(campaign,'run_process',lambda *a,**k:pytest.fail('execution occurred'))
    with pytest.raises(PermissionError,match='authorisation'):
        campaign.execute_plan([],tmp_path/'never-created',{'execution_authorised':False})
    assert not (tmp_path/'never-created').exists()


@pytest.mark.parametrize('mode',['complete','mismatch','deadline'])
def test_mocked_controller_keeps_all_planned_records(tmp_path,monkeypatch,mode):
    # No verification or timing subprocess is launched by this orchestration test.
    monkeypatch.setattr(campaign,'ROOT',tmp_path)
    monkeypatch.setattr(core,'REPO',tmp_path/'repo')
    monkeypatch.setattr(campaign,'EXECUTION_AUTHORISED',True)
    (tmp_path/'repo').mkdir();(tmp_path/'repo/source.py').write_text('frozen\n')
    (tmp_path/'source-fingerprint.json').write_text(json.dumps({'files':{'source.py':hashlib.sha256(b'frozen\n').hexdigest()}}))
    (tmp_path/'environment.json').write_text('{}')
    (tmp_path/'BENCHMARK-SHA256SUMS').write_text('test fixture')
    calls=[]
    def fake_process(command,directory,deadline,environment):
        calls.append(command);directory.mkdir(parents=True)
        architecture=command[command.index('--architecture')+1]
        signature='other' if mode=='mismatch' and architecture=='smt_only' else 'same'
        (directory/'result.json').write_text(json.dumps({'status':'ok','wall_seconds':1.,'verification_seconds':.5,
            'finding_signatures':[['B',[signature]]],'witness_errors':[],'censored':False}))
        return {'status':'completed','exit_code':0,'censored':False}
    monkeypatch.setattr(campaign,'run_process',fake_process)
    protocol={'execution_authorised':True,'order_seed':51019,'warmups_per_architecture':1,
              'timed_runs_per_architecture':2,'campaign_deadline_seconds':0 if mode=='deadline' else 1000,
              'process_deadline_seconds':120}
    entry={'id':'n025-test','size_per_domain':25,'density':'sparse','scenario':'boundary','seed':6892,'input_sha256':{}}
    summaries=campaign.execute_plan([entry],tmp_path/'output',protocol)
    assert len(list((tmp_path/'output').glob('record-*.json')))==6
    if mode=='complete':
        assert len(calls)==6 and all(s['objective_met'] for s in summaries)
    else:
        assert len(calls)==(2 if mode=='mismatch' else 0)
        assert all(not s['objective_met'] and s['median_seconds'] is None for s in summaries)
