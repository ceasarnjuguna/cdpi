"""Conflict identities follow effective ACL decisions, not arbitrary models.

Synthetic policies have one source/destination cell and small TCP intervals,
so exhaustive concrete port checks are an independent coverage oracle.
"""

from dataclasses import replace
import ipaddress

import pytest
import z3

from cdpi.cpm import Action, CPMPolicy, CPMRule, Direction, Domain, Protocol
from cdpi.engine import graph_pass, smt_pass, verify_policies
from cdpi.synth import reverify, synthesise_b_repair, STATUS_SYNTHESISED


def _rule(action, lo, hi, order, *, cloud=False, ref=None):
    return CPMRule(
        src=frozenset({"10.0.0.0/24"}),
        dst=frozenset({"172.16.1.0/24"}), protocol=Protocol.TCP,
        port_start=lo, port_end=hi, action=Action(action),
        direction=Direction.INGRESS,
        domain=Domain.CLOUD if cloud else Domain.ONPREM, order=order,
        source_ref=ref or f"acl:{order}",
    )


def _policies(rows=None, grants=((10, 45),)):
    rows = rows or [("deny", 10, 20), ("deny", 15, 30), ("deny", 25, 40)]
    rules = [_rule(*row, i) for i, row in enumerate(rows)]
    rules.append(CPMRule(
        src=frozenset({"0.0.0.0/0"}), dst=frozenset({"0.0.0.0/0"}),
        protocol=Protocol.ANY, port_start=0, port_end=65535,
        action=Action.DENY, direction=Direction.INGRESS, domain=Domain.ONPREM,
        order=len(rules), source_ref="acl: implicit deny",
    ))
    onprem = [CPMPolicy("acl", Domain.ONPREM, tuple(rules))]
    cloud = [CPMPolicy("sg", Domain.CLOUD, tuple(
        _rule("permit", lo, hi, i, cloud=True, ref=f"sg:{i}")
        for i, (lo, hi) in enumerate(grants)))]
    return onprem, cloud


def _prefer_ports(monkeypatch, ports):
    """Choose alternate valid models without changing query satisfiability."""
    def check(solver):
        for port in ports:
            probe = z3.Solver()
            probe.add(solver.assertions())
            probe.add(z3.Int("port") == port)
            if probe.check() == z3.sat:
                solver.add(z3.Int("port") == port)
                break
        return solver.check()
    monkeypatch.setattr(smt_pass, "_check", check)


def _cross_candidates(onprem, cloud):
    return [c for c in graph_pass.find_candidates(onprem, cloud)
            if c.kind == graph_pass.KIND_BOUNDARY]


@pytest.mark.parametrize("target", [0, 1, 2, 3])
def test_each_candidate_proves_its_own_effective_deny(monkeypatch, target):
    onprem, cloud = _policies()
    _prefer_ports(monkeypatch, [18, 27, 35, 43])
    deny = onprem[0].rules[target]
    cand = next(c for c in _cross_candidates(onprem, cloud)
                if c.onprem_rule is deny)
    outcome = smt_pass.confirm_candidate(cand, cloud[0].rules)
    assert outcome.status == smt_pass.STATUS_CONFIRMED
    assert outcome.rules == ("sg:0", deny.source_ref)
    assert outcome.category == ("D" if target == 3 else "B")
    assert smt_pass._first_match(onprem[0], outcome.witness) is deny


def test_alternate_permissible_witnesses_keep_all_conflict_identities(monkeypatch):
    onprem, cloud = _policies()
    expected = {("B", ("sg:0", f"acl:{i}")) for i in range(3)}
    verdicts = []
    for preference in ([18, 27, 35, 43], [39, 29, 19, 44]):
        _prefer_ports(monkeypatch, preference)
        verdict = verify_policies(onprem, cloud)
        assert not verdict.undecided
        assert {(f.category, f.rules) for f in verdict.conflicts} == expected
        verdicts.append(verdict)
    assert [f.witness for f in verdicts[0].conflicts] != [
        f.witness for f in verdicts[1].conflicts]


def test_earlier_permit_masks_only_its_region():
    onprem, cloud = _policies([
        ("permit", 10, 20), ("deny", 15, 25), ("deny", 12, 18)])
    verdict = verify_policies(onprem, cloud)
    assert [(f.category, f.rules[-1]) for f in verdict.conflicts] == [
        ("B", "acl:1"), ("C", "acl:2")]
    assert 21 <= verdict.conflicts[0].witness.port <= 25


def test_unreachable_deny_is_not_confirmed_as_a_different_deny():
    onprem, cloud = _policies([("deny", 10, 30), ("deny", 15, 20)])
    cand = next(c for c in _cross_candidates(onprem, cloud)
                if c.onprem_rule.source_ref == "acl:1")
    outcome = smt_pass.confirm_candidate(cand, cloud[0].rules)
    assert outcome.status == smt_pass.STATUS_DISCHARGED
    verdict = verify_policies(onprem, cloud)
    assert [(f.category, f.rules[-1]) for f in verdict.conflicts] == [
        ("B", "acl:0"), ("C", "acl:1")]


def test_implicit_deny_query_cannot_return_an_explicit_deny():
    onprem, cloud = _policies(grants=((10, 40),))
    cand = next(c for c in _cross_candidates(onprem, cloud)
                if graph_pass.is_materialised_deny(c.onprem_rule))
    assert smt_pass.confirm_candidate(cand, cloud[0].rules).status == "discharged"


def test_drift_alias_checks_default_region_without_reclassifying_a_witness():
    onprem, cloud = _policies()
    cand = next(c for c in graph_pass.find_candidates(onprem, cloud)
                if c.kind == graph_pass.KIND_DRIFT)
    outcome = smt_pass.confirm_candidate(cand, cloud[0].rules)
    assert outcome.status == "confirmed"
    assert outcome.category == "D"
    assert outcome.rules == ("sg:0", "acl: implicit deny")
    assert outcome.witness.port > 40
    # The established reporting preference remains, even when D is proved.
    assert {f.category for f in verify_policies(onprem, cloud).conflicts} == {"B"}


def _concrete_cross_keys(onprem, cloud):
    """Exhaust all possible ports in these bounded single-address fixtures."""
    keys = set()
    for cpol in cloud:
        for grant in cpol.rules:
            for port in range(grant.port_start, grant.port_end + 1):
                deciding = next(r for r in onprem[0].rules
                                if r.port_start <= port <= r.port_end)
                if deciding.action is Action.DENY:
                    category = ("D" if graph_pass.is_materialised_deny(deciding)
                                else "B")
                    keys.add((category, (grant.source_ref, deciding.source_ref)))
    return keys


@pytest.mark.parametrize("rows", [
    [("deny", 10, 20), ("deny", 15, 30), ("deny", 25, 40)],
    [("permit", 10, 20), ("deny", 15, 30), ("deny", 25, 40)],
    [("deny", 10, 40), ("deny", 15, 30)],
    [("permit", 10, 40)],
    [("deny", 10, 20), ("permit", 21, 30), ("deny", 25, 40)],
])
def test_screening_preserves_every_effective_conflict_region(rows):
    onprem, cloud = _policies(rows, grants=((10, 45), (16, 35)))
    expected = _concrete_cross_keys(onprem, cloud)
    outcomes = [smt_pass.confirm_candidate(c, cloud[0].rules)
                for c in _cross_candidates(onprem, cloud)]
    assert not any(o.status == "undecided" for o in outcomes)
    actual = {(o.category, o.rules) for o in outcomes if o.status == "confirmed"}
    assert actual == expected  # Includes D before the established preference.
    b_refs = {refs[0] for cat, refs in expected if cat == "B"}
    reported = {key for key in expected
                if key[0] != "D" or key[1][0] not in b_refs}
    assert {(f.category, f.rules) for f in verify_policies(onprem, cloud).conflicts
            if f.category != "C"} == reported


def test_overlapping_groups_keep_grant_provenance_and_direction():
    onprem, cloud = _policies(grants=((10, 45),))
    second = replace(cloud[0].rules[0], source_ref="sg2:0")
    egress = replace(second, direction=Direction.EGRESS, order=1,
                     source_ref="sg2:1")
    cloud.append(CPMPolicy("sg2", Domain.CLOUD, (second, egress)))
    verdict = verify_policies(onprem, cloud)
    assert {(f.category, f.rules) for f in verdict.conflicts} == {
        ("B", (grant, f"acl:{i}"))
        for grant in ("sg:0", "sg2:0") for i in range(3)}


def test_widened_local_identity_stays_inside_estate():
    onprem, cloud = _policies()
    grant = replace(cloud[0].rules[0], dst=frozenset({"0.0.0.0/0"}))
    cloud = [replace(cloud[0], rules=(grant,))]
    verdict = verify_policies(onprem, cloud)
    assert len(verdict.conflicts) == 3
    assert all(ipaddress.ip_address(f.witness.dst_ip) in
               ipaddress.ip_network("172.16.1.0/24") for f in verdict.conflicts)


def test_unknown_keeps_candidate_provenance_and_blocks_a_verdict(monkeypatch):
    onprem, cloud = _policies()
    monkeypatch.setattr(smt_pass, "_check", lambda solver: z3.unknown)
    candidates = graph_pass.find_candidates(onprem, cloud)
    verdict = verify_policies(onprem, cloud)
    assert not verdict.conflicts
    assert len(verdict.undecided) == len(candidates)
    assert {(q.kind, q.rules) for q in verdict.undecided} == {
        (c.kind, c.source_refs) for c in candidates}


def test_multi_region_finding_remains_usable_for_synthesis_and_reverification():
    onprem, cloud = _policies([
        ("deny", 10, 20), ("deny", 15, 30), ("deny", 25, 40),
        ("permit", 41, 45)])
    original = verify_policies(onprem, cloud)
    finding = next(f for f in original.conflicts if f.rules[-1] == "acl:0")
    repair = synthesise_b_repair(onprem, cloud, finding)
    assert repair.status == STATUS_SYNTHESISED
    outcome = reverify(onprem, cloud, repair, finding, original)
    assert outcome.resolved
    assert outcome.target_conflict_gone
    assert not outcome.new_conflicts
    assert not outcome.patched_verdict.undecided
    assert {f.rules[-1] for f in outcome.patched_verdict.conflicts} == {
        "acl:1", "acl:2"}
