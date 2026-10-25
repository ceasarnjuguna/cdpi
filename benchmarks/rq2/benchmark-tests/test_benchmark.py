"""Functional validation of screening independence, coverage and measurement rules."""
import dataclasses
import hashlib
import json
from pathlib import Path
from unittest.mock import patch

import pytest
import z3
import networkx as nx
from cdpi.cpm import CPMRule
from cdpi.engine import graph_pass, smt_pass

from core import ROOT, Obligation, baseline, enumerate_obligations, load_pair, execute, compare, witness_errors
from workloads import payload, SIZES, SCENARIOS, DENSITIES
from bench import aggregate, percentile, worker


def write_pair(path,size=10,scenario='clean',density='sparse',seed=6892):
    path.mkdir()
    config,export,manifest=payload(size,scenario,density,seed)
    (path/'cisco.cfg').write_text(config)
    (path/'aws_export.json').write_text(json.dumps(export))
    (path/'manifest.json').write_text(json.dumps(manifest))
    return path


@pytest.mark.parametrize('size',SIZES)
@pytest.mark.parametrize('scenario',SCENARIOS)
@pytest.mark.parametrize('density',DENSITIES)
def test_generator_counts_unique_and_repeatable(size,scenario,density):
    left=payload(size,scenario,density,6892)
    assert left==payload(size,scenario,density,6892)
    config,export,manifest=left
    assert sum(line.strip().startswith(('permit ','deny ')) for line in config.splitlines())==size
    assert len(export['SecurityGroups'][0]['IpPermissions'])==size
    assert manifest['unique_acl_entries']==size
    assert manifest['unique_aws_entries']==size
    assert len(export['SecurityGroups'][0]['IpPermissionsEgress'])==0
    assert payload(size,scenario,density,19019)!=left


@pytest.mark.parametrize('scenario',SCENARIOS)
@pytest.mark.parametrize('density',DENSITIES)
def test_conclusive_findings_and_witnesses_match(tmp_path,scenario,density):
    path=write_pair(tmp_path/'pair',scenario=scenario,density=density)
    two=execute(path,'two_pass'); smt=execute(path,'smt_only')
    result=compare(two,smt)
    assert all(result[key] for key in ('findings_match','categories_match','conclusive','witnesses_valid'))
    expected=payload(10,scenario,density,6892)[2]['expected_categories']
    assert sorted({f.category for f in two['verdict'].conflicts})==expected
    assert two['onprem_explicit_rules']==smt['cloud_written_entries']==10
    assert two['onprem_cpm_rules']==11 and two['cloud_cpm_rules']==12
    assert smt['z3_queries']>=two['z3_queries']


def test_baseline_never_calls_graph_or_prescreens_disjoint_rules(tmp_path):
    onprem,cloud=load_pair(write_pair(tmp_path/'pair'))
    with patch.object(graph_pass,'find_candidates',side_effect=AssertionError('graph screening used')), \
         patch.object(graph_pass,'build_policy_graph',side_effect=AssertionError('graph construction used')), \
         patch.object(nx,'DiGraph',side_effect=AssertionError('NetworkX used')), \
         patch.object(CPMRule,'overlaps_space',side_effect=AssertionError('prescreen predicate used')):
        verdict,_=baseline(onprem,cloud)
    assert verdict.conflicts==()
    # 10 default-deny comparisons plus ALL 10 explicit shadow checks.
    assert verdict.graph_candidates==20


def test_unknown_retained_and_not_called_clean(tmp_path,monkeypatch):
    path=write_pair(tmp_path/'pair')
    monkeypatch.setattr(smt_pass,'_check',lambda solver:z3.unknown)
    two=execute(path,'two_pass'); smt=execute(path,'smt_only')
    assert len(two['verdict'].undecided)==two['z3_queries']>0
    assert len(smt['verdict'].undecided)==smt['z3_queries']==20
    assert compare(two,smt)['conclusive'] is False
    assert smt['solver_results']=={'unknown':20}


def test_drift_alias_equals_implicit_deny_query(tmp_path,monkeypatch):
    onprem,cloud=load_pair(write_pair(tmp_path/'pair'))
    c=next(r for p in cloud for r in p.rules if r.action.value=='permit')
    deny=onprem[0].rules[-1]
    formulas=[]
    def capture(solver):
        formulas.append(z3.And(solver.assertions()))
        return solver.check()
    monkeypatch.setattr(smt_pass,'_check',capture)
    permits=tuple(r for p in cloud for r in p.rules if r.action.value=='permit')
    smt_pass.confirm_candidate(Obligation('boundary',onprem[0],c,deny),permits)
    smt_pass.confirm_candidate(Obligation('drift',onprem[0],c,None),permits)
    proof=z3.Solver(); proof.add(z3.Xor(*formulas))
    assert proof.check()==z3.unsat


def test_concrete_witness_validation_rejects_corruption(tmp_path):
    path=write_pair(tmp_path/'pair',scenario='boundary')
    result=execute(path,'two_pass')
    verdict=result['verdict']; first=verdict.conflicts[0]
    corrupted=dataclasses.replace(first,witness=dataclasses.replace(first.witness,port=1))
    bad=dataclasses.replace(verdict,conflicts=(corrupted,))
    onprem,cloud=load_pair(path)
    assert witness_errors(bad,onprem,cloud)


def test_sealed_guard_without_accessing_actual_partition():
    with pytest.raises(PermissionError):
        load_pair(ROOT/'synthetic-guard'/'heldout'/'pair')


def test_percentile_and_failure_accounting():
    assert percentile([1,2,3,4,5],.95)==pytest.approx(4.8)
    records=[{'architecture':'two_pass','phase':'timed','status':'error'}]
    output=aggregate(records,5)['two_pass']
    assert output['failed_or_inconclusive_runs']==1
    assert output['missing_or_censored_runs']==4
    assert output['median_seconds'] is None


def test_obligation_count_includes_disjoint_denies(tmp_path):
    onprem,cloud=load_pair(write_pair(tmp_path/'pair',scenario='boundary'))
    obligations=enumerate_obligations(onprem,cloud)
    assert len(obligations)==50  # 10*(3 written denies+1 default deny)+10 shadows.
    assert any(not item.cloud_rule.overlaps_space(item.onprem_rule)
               for item in obligations if item.kind=='boundary')


def test_minimum_repetition_protocol(tmp_path):
    with pytest.raises(ValueError):
        worker(tmp_path,tmp_path,4,1,1)


def memory_pair(lines, ingress=(), egress=(), binding='in', extra_groups=()):
    from cdpi.parsers.aws import AwsSgParser
    from cdpi.parsers.cisco import CiscoAclParser
    config=('ip access-list extended MEMORY\n'+'\n'.join(' '+line for line in lines)
            +'\n!\ninterface GigabitEthernet0/1\n ip access-group MEMORY '+binding+'\n!\n')
    group={'GroupId':'sg-memory','IpPermissions':list(ingress),'IpPermissionsEgress':list(egress)}
    return CiscoAclParser(config).policies(), AwsSgParser({'SecurityGroups':[group,*extra_groups]}).policies()


def permission(proto,lo,hi,cidr='10.0.0.0/24'):
    return {'IpProtocol':proto,'FromPort':lo,'ToPort':hi,'IpRanges':[{'CidrIp':cidr}]}


def assert_memory_match(onprem,cloud,categories):
    import cdpi.engine as engine
    from core import finding_signatures
    two=engine.verify_policies(onprem,cloud)
    smt,_=baseline(onprem,cloud)
    assert finding_signatures(two)==finding_signatures(smt)
    assert sorted({f.category for f in two.conflicts})==categories
    assert not two.undecided and not smt.undecided
    assert witness_errors(two,onprem,cloud)==witness_errors(smt,onprem,cloud)==[]
    return two,smt


def test_shadow_union_of_two_partial_covers():
    onprem,cloud=memory_pair([
        'permit tcp 10.0.0.0 0.0.0.127 172.16.1.0 0.0.0.255 eq 443',
        'permit tcp 10.0.0.128 0.0.0.127 172.16.1.0 0.0.0.255 eq 443',
        'deny tcp 10.0.0.0 0.0.0.255 172.16.1.0 0.0.0.255 eq 443'],
        [permission('tcp',443,443)])
    two,_=assert_memory_match(onprem,cloud,['C'])
    assert len(two.conflicts[0].rules)==3


def test_any_acl_udp_and_multiple_cloud_groups():
    onprem,cloud=memory_pair(['permit ip any 172.16.1.0 0.0.0.255'],
         [permission('tcp',0,65535)], extra_groups=[{
             'GroupId':'sg-second','IpPermissions':[permission('udp',53,53)],'IpPermissionsEgress':[]}])
    assert_memory_match(onprem,cloud,[])


def test_cloud_egress_without_governing_acl_is_not_compared():
    onprem,cloud=memory_pair(['permit tcp any 172.16.1.0 0.0.0.255 eq 443'],
                             egress=[permission('tcp',22,22)])
    assert_memory_match(onprem,cloud,[])


def test_egress_drift_scope_and_concrete_witness():
    onprem,cloud=memory_pair(['permit tcp 172.16.1.0 0.0.0.255 10.0.0.0 0.0.0.255 eq 443'],
                            egress=[permission('tcp',22,22)],binding='out')
    assert_memory_match(onprem,cloud,['D'])


def test_b_over_d_reporting_preference():
    onprem,cloud=memory_pair(['deny tcp any 172.16.1.0 0.0.0.255 eq 3306',
                             'permit tcp 10.0.0.0 0.0.0.255 172.16.1.0 0.0.0.255 eq 443'],
                            [permission('tcp',443,3306)])
    assert_memory_match(onprem,cloud,['B'])


def metric_record(size=10,status='undecided'):
    record={'architecture':'two_pass','phase':'timed','status':status,'wall_seconds':.2,
            'onprem_explicit_rules':size,'cloud_written_entries':size}
    for metric in ('parse_seconds','verification_seconds','graph_seconds','enumeration_seconds','smt_seconds',
                   'solver_check_seconds','encoding_and_orchestration_seconds','candidate_checks','z3_queries'):
        record[metric]=.1
    return record


def test_inconclusive_measurements_are_included_but_never_pass_objective():
    output=aggregate([metric_record() for _ in range(5)],5)['two_pass']
    assert output['median_seconds']==.2
    assert output['completed_timed_measurements']==5
    assert output['failed_or_inconclusive_runs']==5
    assert output['objective_met'] is False


def test_five_second_objective_not_extended_above_100_per_domain():
    output=aggregate([metric_record(150,'ok') for _ in range(5)],5)['two_pass']
    assert output['objective_applicable'] is False
    assert output['objective_met'] is None
    assert output['median_under_five_seconds'] is None


def test_large_execution_gate(monkeypatch,tmp_path):
    import bench,sys
    path=ROOT/'workloads'/'n100-sparse-clean-s6892'
    monkeypatch.setattr(sys,'argv',['bench.py','worker','--path',str(path),'--out',str(tmp_path)])
    with pytest.raises(PermissionError,match='disabled pending'):
        bench.main()


def test_observation_seam_restored_on_exception():
    from core import observe_checks
    original=smt_pass._check
    with pytest.raises(RuntimeError):
        with observe_checks():
            raise RuntimeError('test observation cleanup')
    assert smt_pass._check is original


def test_smoke_rejects_comparative_disagreement(monkeypatch):
    import bench,sys
    monkeypatch.setattr(sys,'argv',['bench.py','smoke'])
    monkeypatch.setattr(bench,'run_workloads',lambda *a,**k:[{
        'process':{'status':'completed'},'comparison_failures':[{'findings_match':False}],
        'statistics':{}}])
    with pytest.raises(SystemExit,match='acceptance FAILED'):
        bench.main()


def test_smoke_accepts_only_complete_qualified_comparisons(monkeypatch):
    import bench,sys
    monkeypatch.setattr(sys,'argv',['bench.py','smoke'])
    monkeypatch.setattr(bench,'run_workloads',lambda *a,**k:[{
        'process':{'status':'completed'},'comparison_failures':[],
        'statistics':{'two_pass':{'missing_or_censored_runs':0,'failed_or_inconclusive_runs':0}}}])
    bench.main()
