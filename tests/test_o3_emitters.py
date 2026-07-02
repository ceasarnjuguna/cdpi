"""O3 reverse-emitter tests: repaired CPM -> native syntax, round trip.

Fixtures are hand-crafted configuration pairs (no corpus content) driven
through the real O1.2 parsers, the real O2 engine, and the real O3 repair
passes, so every emitted artefact comes from a genuine synthesised repair.
Coverage per the emitter brief:

  * a Category B removal repair emitted as describe-security-groups JSON,
    re-parsed and confirmed semantically identical, with the correct
    revoke-only delta;
  * a Category D source narrowing whose /24 -> /25 must survive the
    conversion both ways (in the SG JSON, and through the Cisco wildcard
    grammar);
  * a Category C reorder emitted as a full replacement IOS ACL with rule
    order preserved and the materialised implicit deny consistent;
  * deliberately unrepresentable emissions and a corrupted round trip, all
    failing loudly with EmissionError;
  * spike-runner wiring: a resolved finding's CSV row references the
    emitted artefact on disk.
"""

import importlib.util
import ipaddress
import json
from pathlib import Path

import pytest

from cdpi.cpm import (Action, CPMPolicy, CPMRule, Direction, Domain,
                      Protocol, PORT_MAX, PORT_MIN)
from cdpi.engine import verify_policies
from cdpi.parsers.aws import AwsSgParser
from cdpi.parsers.cisco import CiscoAclParser
from cdpi.synth import (EmissionError, MOVE_REORDER, emit_aws_delta,
                        emit_aws_security_group, emit_cisco_acl,
                        semantically_equal, synthesise_b_repair,
                        synthesise_c_repair, synthesise_d_repair)
from cdpi.synth import emitters                    # module, for monkeypatch

_SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"


def _load_script(name):
    spec = importlib.util.spec_from_file_location(name, _SCRIPTS / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# =============================================================== fixtures ==
def _cisco_cfg(acl_lines):
    body = "\n".join(f" {line}" for line in acl_lines)
    return ("hostname edge-fixture\n!\n"
            "ip access-list extended HYBRID-FIX\n"
            f"{body}\n!\n"
            "interface GigabitEthernet0/1\n"
            " ip access-group HYBRID-FIX in\n!\n")


def _sg_export(ingress):
    """`ingress`: list of (protocol, from_port, to_port, cidr, description)."""
    perms = [{"IpProtocol": proto, "FromPort": lo, "ToPort": hi,
              "UserIdGroupPairs": [], "Ipv6Ranges": [], "PrefixListIds": [],
              "IpRanges": [{"Description": desc, "CidrIp": cidr}]}
             for proto, lo, hi, cidr, desc in ingress]
    return {"SecurityGroups": [{
        "GroupId": "sg-fixture01", "GroupName": "cdpi-fixture",
        "Description": "emitter test fixture",
        "VpcId": "vpc-fixture", "OwnerId": "000000000000",
        "Tags": [{"Key": "Project", "Value": "cdpi"}],
        "IpPermissions": perms,
        "IpPermissionsEgress": [{
            "IpProtocol": "-1", "UserIdGroupPairs": [], "Ipv6Ranges": [],
            "PrefixListIds": [],
            "IpRanges": [{"Description": "default egress allow-all",
                          "CidrIp": "0.0.0.0/0"}]}],
    }]}


def _policies(acl_lines, ingress):
    onprem = CiscoAclParser(_cisco_cfg(acl_lines)).policies()
    cloud = AwsSgParser(_sg_export(ingress)).policies()
    return onprem, cloud


def _finding(verdict, category):
    found = [f for f in verdict.conflicts if f.category == category]
    assert found, f"fixture did not produce a Category {category} finding"
    return found[0]


REMOVE_ACL = ["deny tcp any 172.16.1.0 0.0.0.255 eq 3306",
              "permit tcp 10.0.0.0 0.0.0.255 172.16.1.0 0.0.0.255 eq 443"]
REMOVE_SG = [("tcp", 3306, 3306, "0.0.0.0/0", "CONFLICT mysql"),
             ("tcp", 443, 443, "10.0.0.0/24", "https")]

# on-prem permits tcp/443 from a /25 (wildcard 0.0.0.127); cloud from the /24.
DRIFT_CIDR_ACL = ["permit tcp 10.0.0.0 0.0.0.127 172.16.1.0 0.0.0.255 eq 443"]
DRIFT_CIDR_SG = [("tcp", 443, 443, "10.0.0.0/24", "https, source too wide")]

SHADOW_DENY_ACL = ["permit tcp 10.0.0.0 0.0.0.255 172.16.1.0 0.0.0.255 range 1 1024",
                   "deny tcp 10.0.0.0 0.0.0.255 172.16.1.0 0.0.0.255 eq 143"]
SHADOW_CLOUD_CLEAN = [("tcp", 443, 443, "10.0.0.0/24", "https only")]


def _wide():
    return frozenset({ipaddress.ip_network("0.0.0.0/0")})


def _onprem_rule(order, src, dst, action=Action.PERMIT, lo=443, hi=443,
                 ref="HYBRID-FIX:manual"):
    return CPMRule(src=src, dst=dst, protocol=Protocol.TCP,
                   port_start=lo, port_end=hi, action=action,
                   direction=Direction.INGRESS, domain=Domain.ONPREM,
                   order=order, source_ref=ref)


def _materialised_deny(order):
    return CPMRule(src=_wide(), dst=_wide(), protocol=Protocol.ANY,
                   port_start=PORT_MIN, port_end=PORT_MAX, action=Action.DENY,
                   direction=Direction.INGRESS, domain=Domain.ONPREM,
                   order=order, source_ref="HYBRID-FIX: implicit deny")


# ==================================== Category B removal, AWS round trip ==
def test_b_removal_round_trip_and_delta():
    onprem, cloud = _policies(REMOVE_ACL, REMOVE_SG)
    verdict = verify_policies(onprem, cloud, "EB")
    repair = synthesise_b_repair(onprem, cloud, _finding(verdict, "B"))
    assert len(repair.removed) == 1

    template = _sg_export(REMOVE_SG)["SecurityGroups"][0]
    shaped = emit_aws_security_group(repair.repaired_cloud_policy, template)

    # round trip: the emitted artefact re-parses to the repaired CPM
    reparsed = AwsSgParser(shaped).policies()
    assert len(reparsed) == 1
    assert semantically_equal(reparsed[0], repair.repaired_cloud_policy)

    # the removed permit is gone from the artefact; the kept one survives
    dumped = json.dumps(shaped)
    assert "3306" not in dumped
    assert '"10.0.0.0/24"' in dumped
    # template metadata carried over; GroupId is the policy's own
    group = shaped["SecurityGroups"][0]
    assert group["GroupId"] == repair.repaired_cloud_policy.name
    assert group["GroupName"] == "cdpi-fixture"
    assert group["Tags"] == [{"Key": "Project", "Value": "cdpi"}]

    # a pure removal is a revoke-only delta
    original = next(p for p in cloud if p.name == repair.cloud_policy_name)
    delta = emit_aws_delta(original, repair.repaired_cloud_policy)
    revoke = delta["RevokeSecurityGroupIngress"]["IpPermissions"]
    assert revoke == [{"IpProtocol": "tcp", "FromPort": 3306, "ToPort": 3306,
                       "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]
    assert "AuthorizeSecurityGroupIngress" not in delta
    assert "RevokeSecurityGroupEgress" not in delta


# ============================ Category D narrowing, /24 -> /25 both ways ==
def test_d_source_narrowing_round_trip_24_to_25():
    onprem, cloud = _policies(DRIFT_CIDR_ACL, DRIFT_CIDR_SG)
    verdict = verify_policies(onprem, cloud, "ED")
    repair = synthesise_d_repair(onprem, cloud, _finding(verdict, "D"))
    assert len(repair.narrowed) == 1

    shaped = emit_aws_security_group(repair.repaired_cloud_policy)
    dumped = json.dumps(shaped)
    assert '"10.0.0.0/25"' in dumped          # the narrowed source, exactly
    assert '"CidrIp": "10.0.0.0/24"' not in dumped

    reparsed = AwsSgParser(shaped).policies()
    assert len(reparsed) == 1
    assert semantically_equal(reparsed[0], repair.repaired_cloud_policy)

    # delta: revoke the /24 grant, authorise its /25 replacement
    original = next(p for p in cloud if p.name == repair.cloud_policy_name)
    delta = emit_aws_delta(original, repair.repaired_cloud_policy)
    assert delta["RevokeSecurityGroupIngress"]["IpPermissions"] == [
        {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
         "IpRanges": [{"CidrIp": "10.0.0.0/24"}]}]
    assert delta["AuthorizeSecurityGroupIngress"]["IpPermissions"] == [
        {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
         "IpRanges": [{"CidrIp": "10.0.0.0/25"}]}]


def test_cisco_wildcard_conversion_survives_both_ways():
    """CIDR -> wildcard -> CIDR is exact for the repair-relevant prefixes:
    the ACL fixture carries a /25 source (wildcard 0.0.0.127) and a /24
    destination (0.0.0.255), both of which must survive emission and
    re-parse unchanged."""
    policy = CiscoAclParser(_cisco_cfg(DRIFT_CIDR_ACL)).policies()[0]
    assert frozenset({ipaddress.ip_network("10.0.0.0/25")}) == policy.rules[0].src

    text = emit_cisco_acl(policy)
    assert "10.0.0.0 0.0.0.127" in text        # /25 as a wildcard
    assert "172.16.1.0 0.0.0.255" in text      # /24 as a wildcard

    reparsed = CiscoAclParser(text).policies()
    assert len(reparsed) == 1
    assert semantically_equal(reparsed[0], policy)
    assert reparsed[0].rules[0].src == frozenset(
        {ipaddress.ip_network("10.0.0.0/25")})


# ======================================= Category C reorder, Cisco emitter ==
def test_c_reorder_round_trip_preserves_order():
    onprem, cloud = _policies(SHADOW_DENY_ACL, SHADOW_CLOUD_CLEAN)
    verdict = verify_policies(onprem, cloud, "EC")
    repair = synthesise_c_repair(onprem, _finding(verdict, "C"))
    assert repair.move == MOVE_REORDER

    text = emit_cisco_acl(repair.repaired_onprem_policy)
    # the reordered deny now precedes the masking permit in the CLI text
    assert text.index("deny tcp") < text.index("permit tcp")
    # the implicit deny is never emitted; the device provides it
    assert "deny ip any any" not in text
    assert "ip access-group HYBRID-FIX in" in text

    reparsed = CiscoAclParser(text).policies()
    assert len(reparsed) == 1
    assert semantically_equal(reparsed[0], repair.repaired_onprem_policy)
    # order matters on-prem: position-by-position identity, and the
    # materialised deny is re-materialised last, consistently
    repaired_rules = repair.repaired_onprem_policy.rules
    assert len(reparsed[0].rules) == len(repaired_rules)
    for got, want in zip(reparsed[0].rules, repaired_rules):
        assert (got.action, got.protocol, got.port_start, got.port_end,
                got.src, got.dst, got.direction) == (
            want.action, want.protocol, want.port_start, want.port_end,
            want.src, want.dst, want.direction)
    assert "implicit deny" in reparsed[0].rules[-1].source_ref


# =============================== unrepresentable / corrupted: fail loudly ==
def test_cisco_emitter_rejects_multi_block_identity():
    """A multi-block identity cannot be one extended-ACL entry; emitting it
    must raise, never silently split or drop blocks."""
    multi = frozenset({ipaddress.ip_network("10.0.0.0/25"),
                       ipaddress.ip_network("10.1.0.0/24")})
    policy = CPMPolicy(name="HYBRID-FIX", domain=Domain.ONPREM, rules=(
        _onprem_rule(0, multi, _wide()), _materialised_deny(1)))
    with pytest.raises(EmissionError, match="multi-block"):
        emit_cisco_acl(policy)


def test_cisco_emitter_requires_trailing_materialised_deny():
    policy = CPMPolicy(name="HYBRID-FIX", domain=Domain.ONPREM, rules=(
        _onprem_rule(0, _wide(), _wide()),))
    with pytest.raises(EmissionError, match="materialised implicit deny"):
        emit_cisco_acl(policy)


def test_aws_emitter_rejects_explicit_deny():
    """Security groups are allow-only; a repaired cloud policy carrying an
    explicit (non-materialised) deny is unrepresentable."""
    deny = CPMRule(src=_wide(), dst=_wide(), protocol=Protocol.TCP,
                   port_start=80, port_end=80, action=Action.DENY,
                   direction=Direction.INGRESS, domain=Domain.CLOUD,
                   order=0, source_ref="sg-x/ingress[0]: explicit deny")
    policy = CPMPolicy(name="sg-x", domain=Domain.CLOUD, rules=(deny,))
    with pytest.raises(EmissionError, match="allow-only"):
        emit_aws_security_group(policy)


def test_aws_emitter_rejects_resolved_local_identity():
    rule = CPMRule(src=frozenset({ipaddress.ip_network("10.0.0.0/24")}),
                   dst=frozenset({ipaddress.ip_network("172.16.1.0/24")}),
                   protocol=Protocol.TCP, port_start=443, port_end=443,
                   action=Action.PERMIT, direction=Direction.INGRESS,
                   domain=Domain.CLOUD, order=0,
                   source_ref="sg-x/ingress[0]: 10.0.0.0/24")
    policy = CPMPolicy(name="sg-x", domain=Domain.CLOUD, rules=(rule,))
    with pytest.raises(EmissionError, match="local"):
        emit_aws_security_group(policy)


def test_corrupted_round_trip_fails_loudly(monkeypatch):
    """The fidelity gate itself: if re-parsing the emitted text did not
    reproduce the repaired CPM, the emission must fail with EmissionError,
    not return the artefact."""
    policy = CiscoAclParser(_cisco_cfg(DRIFT_CIDR_ACL)).policies()[0]

    class _TamperingParser:
        def __init__(self, text):
            self._real = CiscoAclParser(text)

        def policies(self):
            pol = self._real.policies()[0]
            return [CPMPolicy(pol.name, pol.domain, pol.rules[:-1])]

    monkeypatch.setattr(emitters, "CiscoAclParser", _TamperingParser)
    with pytest.raises(EmissionError, match="round trip"):
        emit_cisco_acl(policy)


# ======================================================= runner wiring =====
def test_b_runner_row_references_emitted_artefacts(tmp_path):
    spike_b = _load_script("synth_spike_b")
    pair_dir = tmp_path / "pair_B77"
    pair_dir.mkdir()
    (pair_dir / "cisco.cfg").write_text(_cisco_cfg(REMOVE_ACL),
                                        encoding="utf-8")
    (pair_dir / "aws_export.json").write_text(
        json.dumps(_sg_export(REMOVE_SG)), encoding="utf-8")

    emit_dir = tmp_path / "results" / "emitted"
    rows = spike_b.run_pair(pair_dir, output_fn=lambda *_: None,
                            emit_dir=emit_dir)
    resolved = [r for r in rows if r["resolved"] is True]
    assert resolved, "fixture pair did not resolve"
    row = resolved[0]
    assert row["emit_status"] == spike_b.EMIT_OK
    for column in ("emitted_sg", "emitted_delta"):
        artefact = emit_dir.parent / row[column]
        assert artefact.is_file(), column
        json.loads(artefact.read_text(encoding="utf-8"))   # valid JSON


def test_c_runner_row_references_emitted_acl(tmp_path):
    spike_c = _load_script("synth_spike_c")
    pair_dir = tmp_path / "pair_C77"
    pair_dir.mkdir()
    (pair_dir / "cisco.cfg").write_text(_cisco_cfg(SHADOW_DENY_ACL),
                                        encoding="utf-8")
    (pair_dir / "aws_export.json").write_text(
        json.dumps(_sg_export(SHADOW_CLOUD_CLEAN)), encoding="utf-8")

    emit_dir = tmp_path / "results" / "emitted"
    rows = spike_c.run_pair(pair_dir, output_fn=lambda *_: None,
                            emit_dir=emit_dir)
    resolved = [r for r in rows if r["resolved"] is True]
    assert resolved, "fixture pair did not resolve"
    row = resolved[0]
    assert row["emit_status"] == spike_c.EMIT_OK
    artefact = emit_dir.parent / row["emitted_acl"]
    assert artefact.is_file()
    # the emitted artefact is itself parseable by the O1 parser
    assert CiscoAclParser(artefact.read_text(encoding="utf-8")).policies()
