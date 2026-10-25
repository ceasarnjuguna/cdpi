"""Unsupported portless edits fail explicitly; valid source edits still work."""
import pytest
from cdpi.cpm import Action,CPMRule,Direction,Domain,Protocol
from cdpi.engine import verify_policies
from cdpi.parsers.aws import AwsSgParser
from cdpi.parsers.cisco import CiscoAclParser
from cdpi.synth import synth_pass,reverify,synthesise_b_repair,synthesise_d_repair,emit_aws_security_group


def policies(acl,protocol,source='10.0.0.0/24'):
    cfg='ip access-list extended TEST\n'+'\n'.join(' '+r for r in acl)+'\n!\ninterface GigabitEthernet0/1\n ip access-group TEST in\n!\n'
    p={'IpProtocol':protocol,'IpRanges':[{'CidrIp':source}]}
    if protocol=='icmp':p.update(FromPort=-1,ToPort=-1)
    return CiscoAclParser(cfg).policies(),AwsSgParser({'SecurityGroups':[{'GroupId':'sg-test','IpPermissions':[p]}]}).policies()


@pytest.mark.parametrize('protocol',[Protocol.ANY,Protocol.ICMP])
def test_unrepresentable_portless_optimizer_result_has_no_partial_edits(protocol):
    r=CPMRule(frozenset({'10.0.0.0/24'}),frozenset({'0.0.0.0/0'}),protocol,0,65535,Action.PERMIT,Direction.INGRESS,Domain.CLOUD,0,'grant')
    status,edits,seconds=synth_pass._optimise_tightening([r],22,22,[frozenset()],60000)
    assert status==synth_pass.STATUS_UNSUPPORTED and edits==() and seconds>=0


def test_all_traffic_boundary_repair_is_explicit_unsupported_not_a_crash():
    op,cl=policies(['deny tcp any 172.16.0.0 0.0.0.255 eq 22',
                    'permit tcp 10.0.0.0 0.0.0.255 172.16.0.0 0.0.0.255 range 20 22'],'-1')
    original=verify_policies(op,cl)
    target=next(f for f in original.conflicts if f.category=='B')
    repair=synthesise_b_repair(op,cl,target)
    assert repair.status=='unsupported' and repair.repaired_cloud_policy is None and not repair.edits
    assert 'not representable' in repair.reason and repair.corrective_cpm().startswith('UNSUPPORTED:')
    outcome=reverify(op,cl,repair,target,original)
    assert not outcome.resolved and not outcome.target_conflict_gone and outcome.failure_tag=='semantic'


def test_generic_icmp_removal_repair_is_valid_and_emits():
    op,cl=policies(['deny icmp any 172.16.0.0 0.0.0.255'],'icmp')
    original=verify_policies(op,cl);target=next(f for f in original.conflicts if f.category=='B')
    repair=synthesise_b_repair(op,cl,target)
    assert repair.status=='synthesised' and len(repair.removed)==1
    out=reverify(op,cl,repair,target,original)
    assert out.resolved and out.patched_verdict.verified_conflict_free
    assert emit_aws_security_group(repair.repaired_cloud_policy)


def test_generic_icmp_source_only_repair_preserves_full_port_abstraction():
    op,cl=policies(['permit icmp 10.0.0.0 0.0.0.127 172.16.0.0 0.0.0.255'],'icmp')
    original=verify_policies(op,cl);target=next(f for f in original.conflicts if f.category=='D')
    repair=synthesise_d_repair(op,cl,target)
    assert repair.status=='synthesised' and len(repair.narrowed)==1
    rule=repair.narrowed[0].repaired_rule()
    assert rule.protocol is Protocol.ICMP and (rule.port_start,rule.port_end)==(0,65535)
    assert {str(n) for n in rule.src}=={'10.0.0.0/25'}
    assert reverify(op,cl,repair,target,original).resolved
    assert emit_aws_security_group(repair.repaired_cloud_policy)
