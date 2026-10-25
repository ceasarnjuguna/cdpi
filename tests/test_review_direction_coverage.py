"""Out-of-scope cloud permits remain visible without changing RQ1 scoring."""
import pytest
import z3

from cdpi.engine import smt_pass, verify_policies
from cdpi.eval import harness
from cdpi.parsers.aws import AwsSgParser
from cdpi.parsers.cisco import CiscoAclParser


def policies(binding='in', cloud_direction='IpPermissionsEgress', both=False):
    def acl(name, direction):
        return (f'ip access-list extended {name}\n permit ip any any\n!\n'
                f'interface GigabitEthernet0/{name}\n ip access-group {name} {direction}\n!\n')
    text = acl('ONE', binding) + (acl('TWO', 'out' if binding == 'in' else 'in') if both else '')
    permission = {'IpProtocol': 'tcp', 'FromPort': 443, 'ToPort': 443,
                  'IpRanges': [{'CidrIp': '10.0.0.0/24'}]}
    return (CiscoAclParser(text).policies(),
            AwsSgParser({'SecurityGroups': [{'GroupId': 'sg-test', cloud_direction: [permission]}]}).policies())


@pytest.mark.parametrize('binding,field', [('in', 'IpPermissionsEgress'), ('out', 'IpPermissions')])
def test_unmatched_cloud_direction_is_counted_not_claimed_fully_compared(binding, field):
    onprem, cloud = policies(binding, field)
    verdict = verify_policies(onprem, cloud)
    assert verdict.conflict_present is False and verdict.verified_conflict_free
    assert verdict.uncompared_cloud_permits == 1 and verdict.comparison_scope == 'partial'
    assert not verdict.fully_compared_conflict_free
    assert not verdict.undecided and verdict.graph_candidates == 0


def test_corresponding_acl_restores_direction_coverage():
    onprem, cloud = policies(both=True)
    verdict = verify_policies(onprem, cloud)
    assert verdict.uncompared_cloud_permits == 0 and verdict.comparison_scope == 'direction-matched'
    assert verdict.verified_conflict_free and verdict.fully_compared_conflict_free


def test_partial_scope_does_not_redefine_original_RQ1_true_negative():
    onprem, cloud = policies()
    verdict = verify_policies(onprem, cloud, 'fixture')
    score = harness.score_pair({'pair_id': 'fixture', 'category': 'A', 'conflict_present': False}, verdict)
    assert score.outcome == 'TN'
    assert score.as_row()['uncompared_cloud_permits'] == 1
    assert score.as_row()['comparison_scope'] == 'partial'
    metrics = harness.metrics_from_scores([score])
    assert metrics.tn == 1 and metrics.partially_compared_pairs == 1
    assert metrics.inconclusive_pairs == 0


def test_direction_coverage_does_not_hide_solver_unknown(monkeypatch):
    onprem, cloud = policies(cloud_direction='IpPermissions')
    monkeypatch.setattr(smt_pass, '_check', lambda solver: z3.unknown)
    verdict = verify_policies(onprem, cloud)
    assert verdict.uncompared_cloud_permits == 0 and verdict.undecided
    assert not verdict.verified_conflict_free and not verdict.fully_compared_conflict_free
