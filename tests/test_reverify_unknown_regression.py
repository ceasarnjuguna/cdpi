"""An inconclusive post-repair check must not count as verified resolution.

All fixtures are synthetic and remain in memory. Original verification and
repair synthesis use real Z3 checks; only the subsequent engine checks are
forced to UNKNOWN through the existing smt_pass._check seam.
"""

import pytest
import z3

from cdpi.engine import smt_pass, verify_policies
from cdpi.parsers.aws import AwsSgParser
from cdpi.parsers.cisco import CiscoAclParser
from cdpi.synth import (
    STATUS_SYNTHESISED,
    TAG_TIMEOUT,
    reverify,
    reverify_shadow,
    synthesise_b_repair,
    synthesise_c_repair,
    synthesise_d_repair,
)


def _policies(acl_lines, port_start, port_end):
    body = "\n".join(f" {line}" for line in acl_lines)
    config = (
        "hostname unknown-regression\n!\n"
        "ip access-list extended UNKNOWN-REGRESSION\n"
        f"{body}\n!\n"
        "interface GigabitEthernet0/1\n"
        " ip access-group UNKNOWN-REGRESSION in\n!\n"
    )
    export = {"SecurityGroups": [{
        "GroupId": "sg-unknown-regression",
        "GroupName": "unknown-regression",
        "IpPermissions": [{
            "IpProtocol": "tcp",
            "FromPort": port_start,
            "ToPort": port_end,
            "IpRanges": [{"CidrIp": "10.0.0.0/24"}],
        }],
        "IpPermissionsEgress": [],
    }]}
    return (CiscoAclParser(config).policies(),
            AwsSgParser(export).policies())


def _force_unknown(monkeypatch):
    calls = []

    def check(solver):
        calls.append(solver)
        return z3.unknown

    monkeypatch.setattr(smt_pass, "_check", check)
    return calls


def _assert_inconclusive(outcome, calls):
    patched = outcome.patched_verdict
    assert calls, "the post-repair verification must actually query Z3"
    assert patched.undecided, "the forced UNKNOWN results must be retained"
    assert len(patched.undecided) == patched.graph_candidates == len(calls)
    assert patched.conflicts == ()
    assert patched.conflict_present is None
    assert patched.verification_status == "inconclusive"
    assert patched.verified_conflict_free is False
    assert outcome.failure_tag == TAG_TIMEOUT


@pytest.mark.parametrize(
    "category,acl_lines,ports,synthesise",
    [
        pytest.param(
            "B",
            ["deny tcp any 172.16.1.0 0.0.0.255 eq 22",
             "permit tcp 10.0.0.0 0.0.0.255 172.16.1.0 0.0.0.255 range 20 22"],
            (20, 22), synthesise_b_repair, id="category-b",
        ),
        pytest.param(
            "D",
            ["permit tcp 10.0.0.0 0.0.0.127 172.16.1.0 0.0.0.255 eq 443"],
            (443, 443), synthesise_d_repair, id="category-d",
        ),
    ],
)
def test_cross_domain_unknown_is_not_resolved(
        monkeypatch, category, acl_lines, ports, synthesise):
    onprem, cloud = _policies(acl_lines, *ports)
    original = verify_policies(onprem, cloud, f"UNKNOWN-{category}")
    assert original.conflict_present is True
    assert original.undecided == ()
    assert [f.category for f in original.conflicts] == [category]
    finding = original.conflicts[0]
    assert finding.witness is not None

    repair = synthesise(onprem, cloud, finding)
    assert repair.status == STATUS_SYNTHESISED
    # Narrowing retains the target permit, ensuring post-repair queries
    # still concern the repaired rule rather than an unrelated survivor.
    assert len(repair.narrowed) == 1
    assert repair.removed == ()

    conclusive = reverify(onprem, cloud, repair, finding, original,
                          f"CONCLUSIVE-{category}")
    assert conclusive.patched_verdict.undecided == ()
    assert conclusive.resolved is True
    assert conclusive.target_conflict_gone is True
    assert conclusive.new_conflicts == ()
    assert conclusive.failure_tag is None

    calls = _force_unknown(monkeypatch)
    outcome = reverify(onprem, cloud, repair, finding, original,
                       f"UNKNOWN-{category}")
    _assert_inconclusive(outcome, calls)
    repaired_ref = repair.narrowed[0].repaired_rule().source_ref
    assert any(repaired_ref in query.rules
               for query in outcome.patched_verdict.undecided)
    assert outcome.resolved is False, (
        f"Category {category}: UNKNOWN post-repair verification was counted "
        f"as resolved; undecided={len(outcome.patched_verdict.undecided)}, "
        f"failure_tag={outcome.failure_tag!r}"
    )
    assert outcome.target_conflict_gone is False
    assert outcome.new_conflicts == ()


def test_shadow_unknown_is_not_resolved(monkeypatch):
    onprem, cloud = _policies(
        ["permit tcp 10.0.0.0 0.0.0.255 172.16.1.0 0.0.0.255 range 1 1024",
         "deny tcp 10.0.0.0 0.0.0.255 172.16.1.0 0.0.0.255 eq 143"],
        443, 443,
    )
    original = verify_policies(onprem, cloud, "UNKNOWN-C")
    assert original.conflict_present is True
    assert original.undecided == ()
    assert [f.category for f in original.conflicts] == ["C"]
    finding = original.conflicts[0]

    repair = synthesise_c_repair(onprem, finding)
    assert repair.status == STATUS_SYNTHESISED
    assert repair.move == "reorder"
    assert repair.security_ok is True

    conclusive = reverify_shadow(onprem, cloud, repair, finding, original,
                                 "CONCLUSIVE-C")
    assert conclusive.patched_verdict.undecided == ()
    assert conclusive.resolved is True
    assert conclusive.shadow_gone is True
    assert conclusive.new_shadows == ()
    assert conclusive.revealed_conflicts == ()
    assert conclusive.security_ok is True
    assert conclusive.failure_tag is None

    calls = _force_unknown(monkeypatch)
    outcome = reverify_shadow(onprem, cloud, repair, finding, original,
                              "UNKNOWN-C")
    _assert_inconclusive(outcome, calls)
    assert any(query.kind == "shadow"
               for query in outcome.patched_verdict.undecided)
    assert outcome.resolved is False, (
        "Category C: UNKNOWN post-repair verification was counted as "
        f"resolved; undecided={len(outcome.patched_verdict.undecided)}, "
        f"failure_tag={outcome.failure_tag!r}"
    )
    assert outcome.shadow_gone is False
    assert outcome.new_shadows == ()
    assert outcome.revealed_conflicts == ()
    assert outcome.security_ok is True
