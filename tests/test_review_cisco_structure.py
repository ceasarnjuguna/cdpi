"""Missing/orphan ACL entries cannot silently become a deny-all policy."""
import pytest

from cdpi.cpm import Action
from cdpi.engine import smt_pass
from cdpi.engine.smt_pass import Witness
from cdpi.parsers import UnsupportedPolicyError
from cdpi.parsers.cisco import CiscoAclParser


def named(body, bound=True):
    return ('ip access-list extended TEST\n' + body + '\n!\n' +
            ('interface GigabitEthernet0/1\n ip access-group TEST in\n!\n' if bound else ''))


@pytest.mark.parametrize('body', ['', ' remark description', ' 10 remark description'])
@pytest.mark.parametrize('bound', [True, False])
def test_empty_and_remark_only_acl_rejected(body, bound):
    with pytest.raises(UnsupportedPolicyError, match='no filtering entries'):
        CiscoAclParser(named(body, bound)).policies()


@pytest.mark.parametrize('entry', ['permit ip any any', 'deny ip any any',
                                 '10 deny tcp any any eq 22', 'remark orphan'])
def test_unindented_entry_rejected_even_with_another_valid_acl(entry):
    config = named(' permit tcp any any eq 443') + entry + '\n'
    with pytest.raises(UnsupportedPolicyError, match='orphaned or unindented'):
        CiscoAclParser(config).policies()


def test_indented_entry_under_unrelated_parent_rejected():
    config = named(' permit ip any any') + 'interface GigabitEthernet0/2\n deny ip any any\n'
    with pytest.raises(UnsupportedPolicyError, match='orphaned or unindented'):
        CiscoAclParser(config).policies()


@pytest.mark.parametrize('config', [named(' deny tcp any any eq 22'),
                                   'access-list 101 deny tcp any any eq 22\n'])
def test_deliberate_deny_only_acl_retains_explicit_and_implicit_deny(config):
    policy = CiscoAclParser(config).policies()[0]
    assert len(policy.rules) == 2
    assert all(rule.action is Action.DENY for rule in policy.rules)
    assert smt_pass._first_match(policy, Witness('10.0.0.1', '172.16.1.1', 'tcp', 22)) is policy.rules[0]
    assert smt_pass._first_match(policy, Witness('10.0.0.1', '172.16.1.1', 'tcp', 443)) is policy.rules[1]
    assert 'implicit deny' in policy.rules[1].source_ref


def test_valid_indented_entries_keep_first_match_semantics():
    policy = CiscoAclParser(named(' permit tcp any any eq 443\n deny ip any any')).policies()[0]
    assert [r.action for r in policy.rules] == [Action.PERMIT, Action.DENY, Action.DENY]
    assert smt_pass._first_match(policy, Witness('10.0.0.1', '172.16.1.1', 'tcp', 443)) is policy.rules[0]
