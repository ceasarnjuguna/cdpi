"""O1 unit tests: CPM invariants and both translation functions.

These tests are the work-plan's 'working parsers with unit tests'
deliverable and become part of the pytest harness extended in O2.
"""

import ipaddress
import json

import pytest

from cdpi.cpm import (Action, CPMPolicy, CPMRule, Direction, Domain,
                      Protocol)
from cdpi.parsers.cisco import CiscoAclParser
from cdpi.parsers.aws import AwsSgParser


# ---------------------------------------------------------------- CPM --
def _rule(**kw):
    base = dict(src={"10.0.0.0/24"}, dst={"10.1.0.0/24"},
                protocol=Protocol.TCP, port_start=443, port_end=443,
                action=Action.PERMIT, direction=Direction.INGRESS,
                domain=Domain.ONPREM)
    base.update(kw)
    return CPMRule(**base)


def test_cpm_seven_fields_present():
    r = _rule()
    assert {f for f in ("src", "dst", "protocol", "port_start",
                        "port_end", "action", "direction", "domain")
            } <= set(r.__dataclass_fields__)


def test_cpm_rejects_bad_port_range():
    with pytest.raises(ValueError):
        _rule(port_start=500, port_end=80)


def test_cpm_icmp_must_span_all_ports():
    with pytest.raises(ValueError):
        _rule(protocol=Protocol.ICMP, port_start=80, port_end=80)


def test_cpm_overlap_predicate():
    a = _rule()
    b = _rule(src={"10.0.0.128/25"}, action=Action.DENY,
              domain=Domain.CLOUD)
    c = _rule(src={"192.168.0.0/24"})
    assert a.overlaps_space(b)
    assert not a.overlaps_space(c)


def test_policy_domain_consistency():
    with pytest.raises(ValueError):
        CPMPolicy(name="x", domain=Domain.CLOUD, rules=(_rule(),))


# -------------------------------------------------------------- Cisco --
CISCO_CFG = """
hostname edge-rtr-1
!
ip access-list extended HYBRID-EDGE
 permit tcp 10.0.0.0 0.0.0.255 10.1.0.0 0.0.0.255 eq 443
 deny tcp any 10.1.0.0 0.0.0.255 eq 22
 permit ip host 10.0.0.5 any
!
interface GigabitEthernet0/1
 ip access-group HYBRID-EDGE in
!
"""


def test_cisco_parse_counts_and_implicit_deny():
    pols = CiscoAclParser(CISCO_CFG).policies()
    assert len(pols) == 1
    p = pols[0]
    assert p.name == "HYBRID-EDGE" and p.domain == Domain.ONPREM
    assert len(p.rules) == 4                      # 3 lines + implicit deny
    assert p.rules[-1].action == Action.DENY
    assert "implicit deny" in p.rules[-1].source_ref


def test_cisco_wildcard_host_any_and_ports():
    p = CiscoAclParser(CISCO_CFG).policies()[0]
    r0, r1, r2 = p.rules[0], p.rules[1], p.rules[2]
    assert ipaddress.ip_network("10.0.0.0/24") in r0.src
    assert (r0.port_start, r0.port_end) == (443, 443)
    assert r0.action == Action.PERMIT and r0.direction == Direction.INGRESS
    assert ipaddress.ip_network("0.0.0.0/0") in r1.src        # any
    assert (r1.port_start, r1.port_end) == (22, 22)
    assert r1.action == Action.DENY
    assert ipaddress.ip_network("10.0.0.5/32") in r2.src      # host
    assert r2.protocol == Protocol.ANY


def test_cisco_first_match_order_preserved():
    p = CiscoAclParser(CISCO_CFG).policies()[0]
    assert [r.order for r in p.rules] == [0, 1, 2, 3]


# ---------------------------------------------------------------- AWS --
AWS_JSON = json.dumps({"SecurityGroups": [{
    "GroupId": "sg-0abc123",
    "GroupName": "web-tier",
    "IpPermissions": [
        {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
         "IpRanges": [{"CidrIp": "10.0.0.0/24"}],
         "UserIdGroupPairs": [{"GroupId": "sg-0def456"}]},
    ],
    "IpPermissionsEgress": [
        {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
    ],
}]})


def test_aws_parse_translation_with_resolved_peer():
    pols = AwsSgParser(AWS_JSON, sg_membership={"sg-0def456": ["10.9.0.0/28"]}).policies()
    assert len(pols) == 1
    p = pols[0]
    assert p.domain == Domain.CLOUD
    ingress = [r for r in p.rules
               if r.direction == Direction.INGRESS
               and r.action == Action.PERMIT]
    assert len(ingress) == 2                       # CIDR peer + SG-ref peer
    cidr_rule = next(r for r in ingress if "10.0.0.0/24" in r.source_ref)
    resolved = next(r for r in ingress if "sg-ref" in r.source_ref)
    assert (cidr_rule.port_start, cidr_rule.port_end) == (443, 443)
    assert ipaddress.ip_network("10.9.0.0/28") in resolved.src
    assert "(widened)" not in resolved.source_ref


def test_aws_sg_reference_resolves_when_membership_known():
    pols = AwsSgParser(AWS_JSON,
                       sg_membership={"sg-0def456": ["10.9.0.0/28"]}
                       ).policies()
    ingress = [r for r in pols[0].rules
               if r.direction == Direction.INGRESS
               and r.action == Action.PERMIT]
    resolved = next(r for r in ingress if "sg-ref" in r.source_ref)
    assert ipaddress.ip_network("10.9.0.0/28") in resolved.src
    assert "(widened)" not in resolved.source_ref


def test_aws_implicit_default_deny_materialised():
    p = AwsSgParser(AWS_JSON, sg_membership={"sg-0def456": ["10.9.0.0/28"]}).policies()[0]
    denies = [r for r in p.rules if r.action == Action.DENY]
    assert {d.direction for d in denies} == {Direction.INGRESS,
                                             Direction.EGRESS}


def test_aws_protocol_minus_one_is_any_full_range():
    p = AwsSgParser(AWS_JSON, sg_membership={"sg-0def456": ["10.9.0.0/28"]}).policies()[0]
    egress = next(r for r in p.rules
                  if r.direction == Direction.EGRESS
                  and r.action == Action.PERMIT)
    assert egress.protocol == Protocol.ANY
    assert (egress.port_start, egress.port_end) == (0, 65535)
