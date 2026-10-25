"""Shared encoding must preserve the uncached packet formulas and outcomes."""
from dataclasses import replace

import pytest
import z3

import cdpi.engine as engine
from cdpi.cpm import Action, CPMPolicy, Direction, Domain, Protocol
from cdpi.engine import graph_pass, smt_pass
from test_effective_conflict_regions import _policies, _prefer_ports


def _uncached_formula(candidate, permits, encoding):
    """The pre-optimisation conjunction, built without a reusable encoding."""
    src, dst, proto, port = (encoding.src, encoding.dst,
                             encoding.proto, encoding.port)
    parts = list(encoding.domain)
    subject = candidate.onprem_rule
    if candidate.kind != graph_pass.KIND_SHADOW:
        cloud = candidate.cloud_rule
        parts.append(smt_pass._matches(cloud, src, dst, proto, port))
        local = cloud.dst if cloud.direction is Direction.INGRESS else cloud.src
        if local == smt_pass._FULL_SPACE:
            estate = smt_pass._estate(candidate.onprem_policy)
            if estate and all(net.prefixlen for net in estate):
                axis = dst if cloud.direction is Direction.INGRESS else src
                parts.append(smt_pass._member_any(axis, estate))
        if subject is None:
            subject = next(r for r in candidate.onprem_policy.rules
                           if graph_pass.is_materialised_deny(r))
        parts.append(z3.Or([smt_pass._matches(r, src, dst, proto, port)
                            for r in permits]))
    parts.append(smt_pass._matches(subject, src, dst, proto, port))
    parts.extend(z3.Not(smt_pass._matches(r, src, dst, proto, port))
                 for r in candidate.onprem_policy.rules if r.order < subject.order)
    return z3.And(parts)


def _assert_equivalent(left, right):
    solver = z3.Solver(ctx=left.ctx)
    solver.add(z3.Xor(left, right))
    assert solver.check() == z3.unsat


@pytest.mark.parametrize("protocol", list(Protocol))
@pytest.mark.parametrize("custom_context", [False, True])
def test_cached_match_equals_uncached_for_each_protocol(protocol, custom_context):
    onprem, _ = _policies()
    rule = replace(onprem[0].rules[0], protocol=protocol,
                   port_start=0 if protocol in (Protocol.ANY, Protocol.ICMP) else 10,
                   port_end=65535 if protocol in (Protocol.ANY, Protocol.ICMP) else 20,
                   src=frozenset({"10.0.0.0/25", "10.0.1.0/24"}))
    encoding = smt_pass.EncodingContext(z3.Context() if custom_context else None)
    old = smt_pass._matches(rule, encoding.src, encoding.dst,
                            encoding.proto, encoding.port)
    _assert_equivalent(encoding.matches(rule), old)
    _assert_equivalent(encoding.earlier_exclusion(onprem[0], -1),
                       z3.BoolVal(True, ctx=encoding.ctx))


@pytest.mark.parametrize("rows", [
    [("deny", 10, 20), ("deny", 15, 30), ("deny", 25, 40)],
    [("permit", 10, 20), ("deny", 15, 25), ("deny", 12, 18)],
    [("deny", 10, 40), ("deny", 15, 20)],
    [("permit", 10, 20), ("permit", 21, 40), ("deny", 10, 40)],
    [("permit", 10, 40)],
])
@pytest.mark.parametrize("widened_local", [False, True])
def test_every_candidate_formula_equals_pre_optimisation(
        monkeypatch, rows, widened_local):
    onprem, cloud = _policies(rows, grants=((10, 45), (16, 35)))
    if widened_local:
        cloud = [replace(cloud[0], rules=tuple(
            replace(r, dst=frozenset({"0.0.0.0/0"})) for r in cloud[0].rules))]
    encoding = smt_pass.EncodingContext()
    captured = []
    monkeypatch.setattr(smt_pass, "_check", lambda solver:
                        captured.append(z3.And(solver.assertions())) or z3.unknown)
    candidates = graph_pass.find_candidates(onprem, cloud)
    assert candidates
    for candidate in candidates:
        permits = () if candidate.kind == "shadow" else cloud[0].rules
        outcome = smt_pass.confirm_candidate(candidate, permits, encoding=encoding)
        assert outcome.status == smt_pass.STATUS_UNDECIDED
        _assert_equivalent(captured[-1], _uncached_formula(candidate, permits, encoding))


def test_multiple_policies_directions_and_overlapping_groups(monkeypatch):
    onprem, cloud = _policies(grants=((10, 45), (16, 35)))
    other_rules = tuple(replace(r, direction=Direction.EGRESS,
                                source_ref="egress:" + r.source_ref)
                        for r in onprem[0].rules)
    onprem.append(CPMPolicy("egress", Domain.ONPREM, other_rules))
    other_grants = tuple(replace(r, direction=Direction.EGRESS,
                                 src=frozenset({"0.0.0.0/0"}),
                                 source_ref="egress:" + r.source_ref)
                         for r in cloud[0].rules)
    cloud.append(CPMPolicy("egress-sg", Domain.CLOUD, other_grants))
    captured = []
    monkeypatch.setattr(smt_pass, "_check", lambda solver:
                        captured.append(z3.And(solver.assertions())) or z3.unknown)
    encoding = smt_pass.EncodingContext(z3.Context())
    for candidate in graph_pass.find_candidates(onprem, cloud):
        permits = (() if candidate.kind == "shadow" else tuple(
            r for p in cloud for r in p.rules
            if r.direction == candidate.cloud_rule.direction))
        smt_pass.confirm_candidate(candidate, permits, encoding=encoding)
        _assert_equivalent(captured[-1], _uncached_formula(candidate, permits, encoding))


def test_equal_orders_and_empty_estate_preserve_strict_earlier_comparison():
    onprem, _ = _policies()
    rules = tuple(replace(r, order=0) for r in onprem[0].rules)
    policy = replace(onprem[0], rules=rules)
    encoding = smt_pass.EncodingContext()
    _assert_equivalent(encoding.earlier_exclusion(policy, 0), z3.BoolVal(True))
    implicit_only = replace(policy, rules=(rules[-1],))
    grant = replace(rules[0], domain=Domain.CLOUD, dst=smt_pass._FULL_SPACE)
    assert encoding.scope(implicit_only, grant) is None


def test_repeated_queries_reuse_expressions_not_outcomes(monkeypatch):
    onprem, cloud = _policies()
    candidate = next(c for c in graph_pass.find_candidates(onprem, cloud)
                     if c.kind == "boundary" and c.onprem_rule.order == 0)
    encoding = smt_pass.EncodingContext()
    calls = []
    real_check = smt_pass._check
    def check(solver):
        calls.append(solver)
        return z3.unknown if len(calls) == 1 else real_check(solver)
    monkeypatch.setattr(smt_pass, "_check", check)
    first = smt_pass.confirm_candidate(candidate, cloud[0].rules, encoding=encoding)
    second = smt_pass.confirm_candidate(candidate, cloud[0].rules, encoding=encoding)
    assert first.status == smt_pass.STATUS_UNDECIDED
    assert second.status == smt_pass.STATUS_CONFIRMED
    assert calls[0] is not calls[1]  # Each obligation still gets a fresh solver.


def test_repeated_match_avoids_rebuilding_membership(monkeypatch):
    onprem, _ = _policies()
    encoding = smt_pass.EncodingContext()
    calls = []
    original = smt_pass._member
    def member(*args):
        calls.append(args)
        return original(*args)
    monkeypatch.setattr(smt_pass, "_member", member)
    first = encoding.matches(onprem[0].rules[0])
    count = len(calls)
    for _ in range(5):
        assert encoding.matches(onprem[0].rules[0]) is first
    assert count > 0 and len(calls) == count


def test_modifying_policy_then_verifying_cannot_reuse_stale_encoding(monkeypatch):
    onprem, cloud = _policies([("deny", 10, 20)], grants=((10, 20),))
    contexts = []
    original = engine.EncodingContext
    def new_context():
        context = original()
        contexts.append(context)
        return context
    monkeypatch.setattr(engine, "EncodingContext", new_context)
    assert [f.category for f in engine.verify_policies(onprem, cloud).conflicts] == ["B"]
    changed = replace(onprem[0], rules=(replace(onprem[0].rules[0], action=Action.PERMIT),
                                       onprem[0].rules[-1]))
    assert engine.verify_policies([changed], cloud).conflicts == ()
    assert [f.category for f in engine.verify_policies(onprem, cloud).conflicts] == ["B"]
    assert len(contexts) == 3 and len({id(c) for c in contexts}) == 3


def test_alternate_witnesses_keep_all_effective_identities(monkeypatch):
    onprem, cloud = _policies()
    expected = {("B", ("sg:0", f"acl:{i}")) for i in range(3)}
    for ports in ([18, 27, 35, 43], [39, 29, 19, 44]):
        _prefer_ports(monkeypatch, ports)
        verdict = engine.verify_policies(onprem, cloud)
        assert not verdict.undecided
        assert {(f.category, f.rules) for f in verdict.conflicts} == expected


@pytest.mark.parametrize("budget", [17, 60000])
def test_unknown_and_timeout_budget_are_preserved(monkeypatch, budget):
    onprem, cloud = _policies()
    candidate = graph_pass.find_candidates(onprem, cloud)[0]
    configured = []
    original_set = z3.Solver.set
    def setting(solver, *args, **kwargs):
        configured.append((args, kwargs))
        return original_set(solver, *args, **kwargs)
    monkeypatch.setattr(z3.Solver, "set", setting)
    monkeypatch.setattr(smt_pass, "_check", lambda solver: z3.unknown)
    outcome = smt_pass.confirm_candidate(candidate, cloud[0].rules, timeout_ms=budget)
    assert outcome.status == smt_pass.STATUS_UNDECIDED
    assert outcome.rules == candidate.source_refs
    assert configured == [(("timeout", budget), {})]
