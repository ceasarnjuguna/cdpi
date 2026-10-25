"""Native syntax must be translated exactly or rejected explicitly."""
import pytest
from cdpi.cpm import Action
from cdpi.parsers import UnsupportedPolicyError
from cdpi.parsers.cisco import CiscoAclParser


def cisco(lines):
    return 'ip access-list extended TEST\n' + '\n'.join(' ' + s for s in lines) + '\n!\ninterface GigabitEthernet0/1\n ip access-group TEST in\n!\n'


def test_cisco_sequences_follow_numeric_first_match_order_and_roundtrip():
    from cdpi.engine import smt_pass
    from cdpi.synth import emit_cisco_acl, semantically_equal
    from cdpi.engine.smt_pass import Witness
    p = CiscoAclParser(cisco(['30 permit ip any any', '10 deny tcp any any eq 22', '20 remark audit note'])).policies()[0]
    assert [r.action for r in p.rules] == [Action.DENY, Action.PERMIT, Action.DENY]
    assert [r.order for r in p.rules] == [0, 1, 2]
    assert '10 deny' in p.rules[0].source_ref
    assert smt_pass._first_match(p, Witness('10.0.0.1', '172.16.0.1', 'tcp', 22)) is p.rules[0]
    assert semantically_equal(CiscoAclParser(emit_cisco_acl(p)).policies()[0], p)


@pytest.mark.parametrize('suffix,interval', [('eq ssh',(22,22)),('range 20 22',(20,22)),('lt 22',(0,21)),('gt 22',(23,65535)),('lt 1',(0,0)),('gt 65534',(65535,65535))])
def test_cisco_exact_destination_intervals(suffix, interval):
    p = CiscoAclParser(cisco(['permit tcp any any ' + suffix + ' log'])).policies()[0]
    assert (p.rules[0].port_start, p.rules[0].port_end) == interval


@pytest.mark.parametrize('line', [
    'permit tcp any any eq 22 443', 'permit tcp any any neq 22',
    'permit tcp any any eq 22 established', 'permit tcp any any ack',
    'permit tcp any any eq 443 time-range NIGHT', 'permit tcp any eq 22 any',
    'permit tcp any gt 1024 any', 'permit icmp any any echo',
    'permit ip any any eq 443', 'permit tcp any any lt 0',
    'permit tcp any any gt 65535', 'permit tcp any any range 20',
    'permit tcp any any eq made-up-port', 'permit tcp any any eq 65536',
    'permit tcp host any', 'evaluate REFLEXIVE',
])
def test_cisco_unrepresented_predicates_are_explicit_errors(line):
    with pytest.raises(UnsupportedPolicyError, match='Cisco ACL TEST'):
        CiscoAclParser(cisco([line])).policies()


@pytest.mark.parametrize('lines', [['10 permit ip any any','deny ip any any'], ['10 permit ip any any','10 deny ip any any']])
def test_cisco_ambiguous_sequences_rejected(lines):
    with pytest.raises(UnsupportedPolicyError, match='sequence'):
        CiscoAclParser(cisco(lines)).policies()


@pytest.mark.parametrize('config', ['ip access-list standard TEST\n permit any\n',
    'ipv6 access-list TEST\n permit ipv6 any any\n','access-list 1 permit any\n','hostname no-acl\n'])
def test_cisco_unsupported_acl_families_and_missing_acl_rejected(config):
    with pytest.raises(UnsupportedPolicyError):CiscoAclParser(config).policies()


def test_cisco_conflicting_bindings_rejected_instead_of_last_one_winning():
    text = cisco(['permit ip any any']) + 'interface GigabitEthernet0/2\n ip access-group TEST out\n!\n'
    with pytest.raises(UnsupportedPolicyError, match='multiple directions'):CiscoAclParser(text).policies()


def test_cisco_undefined_binding_rejected():
    with pytest.raises(UnsupportedPolicyError, match='undefined'):
        CiscoAclParser(cisco(['permit ip any any']).replace('ip access-group TEST in','ip access-group MISSING in')).policies()


def aws(permission):
    from cdpi.parsers.aws import AwsSgParser
    return AwsSgParser({'SecurityGroups':[{'GroupId':'sg-test','IpPermissions':[permission]}]}).policies()


def permission(**updates):
    return {'IpProtocol':'tcp','FromPort':22,'ToPort':443,'IpRanges':[{'CidrIp':'10.0.0.0/24'}],**updates}


@pytest.mark.parametrize('protocol,expected', [(6,'tcp'),('17','udp'),('1','icmp'),('-1','ip')])
def test_aws_numeric_protocols_are_exact(protocol, expected):
    fields={'IpProtocol':protocol}
    if expected=='icmp':fields.update(FromPort=-1,ToPort=-1)
    r=aws(permission(**fields))[0].rules[0]
    assert r.protocol.value==expected
    assert (r.port_start,r.port_end)==((0,65535) if expected in ('icmp','ip') else (22,443))


@pytest.mark.parametrize('fields', [
    {'IpProtocol':'gre'},{'IpProtocol':'58'},{'IpProtocol':'icmp','FromPort':8,'ToPort':-1},
    {'Ipv6Ranges':[{'CidrIpv6':'::/0'}]},{'PrefixListIds':[{'PrefixListId':'pl-x'}]},
    {'UserIdGroupPairs':[{'GroupId':'sg-unresolved'}]}, {'FromPort':None}, {'FromPort':-1},
    {'ToPort':65536},{'FromPort':True},{'Condition':'not-modelled'},
    {'IpRanges':[]},{'IpRanges':[{'CidrIp':'::/0'}]},
])
def test_aws_unsupported_constructs_are_not_ignored_or_widened(fields):
    with pytest.raises(UnsupportedPolicyError,match='AWS sg-test'):
        aws(permission(**fields))


def test_aws_missing_transport_ports_are_explicit_errors():
    p=permission();del p['ToPort']
    with pytest.raises(UnsupportedPolicyError,match='FromPort/ToPort'):aws(p)


@pytest.mark.parametrize('payload',[{}, {'SecurityGroups':[]},{'SecurityGroups':[{}]}, {'SecurityGroups':[{'GroupId':'x'},{'GroupId':'x'}]}])
def test_aws_missing_or_ambiguous_groups_are_explicit_errors(payload):
    from cdpi.parsers.aws import AwsSgParser
    with pytest.raises(UnsupportedPolicyError):AwsSgParser(payload).policies()
