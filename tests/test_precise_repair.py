"""Supplementary precise repair: semantic certificates and rejection gates."""
from copy import deepcopy
from dataclasses import replace
import ipaddress

import pytest
import z3

from cdpi.cpm import Action, Direction
from cdpi.engine import graph_pass, smt_pass, verify_policies
from cdpi.parsers.aws import AwsSgParser
from cdpi.parsers.cisco import CiscoAclParser
from cdpi.synth import precise
from cdpi.synth.emitters import EmissionError, semantically_equal


SRC = "10.0.0.0/24"
DST = "172.16.0.0 0.0.0.255"


def fixture(denied=(5,), *, lo=1, hi=10, source=SRC, acl_source=SRC,
            protocol="tcp", grants=None, deny_source=None):
    def addr(cidr):
        n = ipaddress.ip_network(cidr)
        return f"{n.network_address} {n.hostmask}"
    deny_src = addr(deny_source or acl_source)
    lines = [f"deny {protocol} {deny_src} {DST} eq {p}" for p in denied]
    lines += [f"permit {protocol} {addr(acl_source)} {DST} range {lo} {hi}"]
    cfg = ("ip access-list extended TEST\n" + "\n".join(" " + s for s in lines)
           + "\n!\ninterface GigabitEthernet0/1\n ip access-group TEST in\n!\n")
    grants = grants or [(lo, hi, source)]
    group = {"GroupId": "sg-precise", "GroupName": "precise fixture",
             "OwnerId": "owner", "VpcId": "vpc-local", "Tags": [{"Key": "keep", "Value": "yes"}],
             "IpPermissions": [{"IpProtocol": protocol, "FromPort": a, "ToPort": b,
                 "IpRanges": [{"CidrIp": s, "Description": "original peer description"}],
                 "Ipv6Ranges": [], "PrefixListIds": [], "UserIdGroupPairs": []}
                for a, b, s in grants],
             "IpPermissionsEgress": [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": "keep egress"}]}]}
    op = CiscoAclParser(cfg).policies()
    cloud = AwsSgParser({"SecurityGroups": [group]}).policies()
    return op, cloud, group


def permit(policy, source, port, destination="172.16.0.1", protocol="tcp"):
    s, d = ipaddress.ip_address(source), ipaddress.ip_address(destination)
    return any(r.action is Action.PERMIT and r.direction is Direction.INGRESS
               and r.protocol.value in (protocol, "ip") and r.port_start <= port <= r.port_end
               and any(s in n for n in r.src) and any(d in n for n in r.dst)
               for r in policy.rules)


def accepted(op, cloud, group, **kwargs):
    repair = precise.synthesise_precise_repair(op, cloud, **kwargs)
    assert repair.status == "synthesised", repair.reason
    final = precise.apply_precise_repair(cloud, repair)
    outcome = precise.reverify_precise(op, op, cloud, repair, template_group=group)
    assert outcome.resolved, outcome.reason
    assert not outcome.patched_verdict.conflicts and not outcome.patched_verdict.undecided
    assert all(o.status == "discharged" for o in outcome.raw_outcomes)
    assert all(o.status == "discharged" for o in outcome.native_raw_outcomes)
    assert all(p.result == ("sat" if p.name.startswith('edit-necessary:') else "unsat") for p in outcome.proofs)
    return repair, final[0], outcome


def test_interior_hole_retains_both_intervals_and_unique_graph_nodes():
    op, cl, group = fixture(denied=(389,), hi=1024)
    r, final, out = accepted(op, cl, group)
    assert [(c.port_start, c.port_end) for c in r.edits[0].replacements] == [(1, 388), (390, 1024)]
    assert permit(final, "10.0.0.1", 1) and permit(final, "10.0.0.1", 388)
    assert permit(final, "10.0.0.1", 390) and permit(final, "10.0.0.1", 1024)
    assert not permit(final, "10.0.0.1", 389)
    assert len(graph_pass.build_policy_graph(op, [final])) == len(op[0].rules) + len(final.rules)
    assert len({c.order for c in final.rules}) == len(final.rules)
    assert len(r.edits[0].lineage[1]) == 2
    assert precise.synthesise_precise_repair(op, cl).edits == r.edits


@pytest.mark.parametrize("denied,expected", [(1, (2, 10)), (10, (1, 9))])
def test_endpoint_needs_one_interval(denied, expected):
    r, _, _ = accepted(*fixture((denied,)))
    assert [(c.port_start, c.port_end) for c in r.edits[0].replacements] == [expected]


def test_multiple_disconnected_intervals_and_explicit_fragment_limit():
    op, cl, group = fixture((3, 5, 8))
    r, _, _ = accepted(op, cl, group, max_fragments=4)
    assert [(c.port_start, c.port_end) for c in r.edits[0].replacements] == [(1, 2), (4, 4), (6, 7), (9, 10)]
    bad = precise.synthesise_precise_repair(op, cl, max_fragments=3)
    assert bad.status == "unsupported" and "bound" in bad.reason
    assert bad.repaired_cloud_policy is None and not bad.edits


def test_partition_bound_rejects_without_partial_candidate():
    op, cl, _ = fixture((3, 5, 8))
    r = precise.synthesise_precise_repair(op, cl, max_cells=2)
    assert r.status == "unsupported" and r.repaired_cloud_policy is None


def test_overlapping_grants_all_tighten_and_union_is_exact():
    op, cl, group = fixture((5,), grants=[(1, 10, SRC), (3, 8, "10.0.0.0/25")])
    r, final, _ = accepted(op, cl, group)
    assert len(r.edits) == 2 and sum(len(e.replacements) for e in r.edits) == 4
    for source in ("10.0.0.1", "10.0.0.200"):
        for port in range(12):
            assert permit(final, source, port) == (1 <= port <= 10 and port != 5)


def test_partial_cidr_deny_preserves_other_source_and_both_port_sides():
    op, cl, group = fixture((5,), deny_source="10.0.0.0/25")
    _, final, _ = accepted(op, cl, group)
    for source in ("10.0.0.1", "10.0.0.200", "10.0.1.1"):
        for port in range(12):
            expected = source.startswith("10.0.0.") and 1 <= port <= 10 and (source.endswith("200") or port != 5)
            assert permit(final, source, port) == expected


def test_drift_cidr_intersection_preserves_authorised_half():
    op, cl, group = fixture((), acl_source="10.0.0.0/25")
    _, final, _ = accepted(op, cl, group)
    assert permit(final, "10.0.0.1", 5) and not permit(final, "10.0.0.200", 5)


def test_udp_is_supported():
    _, final, _ = accepted(*fixture(protocol="udp"))
    assert permit(final, "10.0.0.1", 4, protocol="udp")
    assert not permit(final, "10.0.0.1", 5, protocol="udp")


def test_unrelated_permissions_and_egress_native_fields_preserved():
    op, cl, group = fixture((5,), grants=[(1, 10, SRC), (20, 30, SRC)])
    # Extend ACL to authorise the separate unrelated service.
    rule = replace(op[0].rules[-2], port_start=20, port_end=30, source_ref="unrelated")
    op = [replace(op[0], rules=op[0].rules[:-1] + (replace(rule, order=2), replace(op[0].rules[-1], order=3)))]
    r, final, out = accepted(op, cl, group)
    assert len(r.edits) == 1
    emitted = out.aws_native["SecurityGroups"][0]
    assert emitted['Tags'] == group['Tags'] and emitted['OwnerId'] == group['OwnerId']
    assert emitted['IpPermissionsEgress'] == group['IpPermissionsEgress']
    assert group['IpPermissions'][1] in emitted['IpPermissions']
    assert all(p['IpRanges'][0]['Description'] == "original peer description" for p in emitted['IpPermissions'])
    assert semantically_equal(AwsSgParser(out.aws_native).policies()[0], final)


def test_multi_peer_permission_lineage_and_descriptions():
    op, _, group = fixture(deny_source="10.0.0.0/25")
    group['IpPermissions'][0]['IpRanges'].append({'CidrIp': '10.0.0.128/25', 'Description': 'second peer'})
    cl = AwsSgParser({'SecurityGroups': [group]}).policies()
    r, _, out = accepted(op, cl, group)
    assert len(r.edits) == 1
    emitted = out.aws_native['SecurityGroups'][0]['IpPermissions']
    assert any(p['IpRanges'][0]['Description'] == 'second peer' for p in emitted)


@pytest.mark.parametrize('change', ['parent-ref', 'parent-semantics', 'child-ref', 'child-expansion', 'duplicate-edit', 'payload'])
def test_incorrect_lineage_is_rejected(change):
    op, cl, _ = fixture()
    r = precise.synthesise_precise_repair(op, cl)
    e = r.edits[0]
    if change == 'parent-ref':e = replace(e, original=replace(e.original, source_ref='stale'))
    elif change == 'parent-semantics':e = replace(e, original=replace(e.original, port_end=11))
    elif change == 'child-ref':e = replace(e, replacements=(replace(e.replacements[0], source_ref='forged'),) + e.replacements[1:])
    elif change == 'child-expansion':e = replace(e, replacements=(replace(e.replacements[0], src=frozenset({'0.0.0.0/0'})),))
    elif change == 'payload':r = replace(r, repaired_cloud_policy=cl[0])
    r = replace(r, edits=(e, e) if change == 'duplicate-edit' else (e,))
    with pytest.raises(ValueError):precise.apply_precise_repair(cl, r)


def test_stale_policy_and_authority_rejected():
    op, cl, group = fixture()
    r = precise.synthesise_precise_repair(op, cl)
    changed = [replace(cl[0], rules=(replace(cl[0].rules[0], source_ref='renamed'),) + cl[0].rules[1:])]
    with pytest.raises(ValueError, match='stale'):precise.apply_precise_repair(changed, r)
    changed_acl = [replace(op[0], rules=(replace(op[0].rules[0], source_ref='renamed'),) + op[0].rules[1:])]
    out = precise.reverify_precise(changed_acl, changed_acl, cl, r, template_group=group)
    assert not out.resolved and 'stale' in out.reason


def test_destructive_empty_replacement_fails_authorised_loss_certificate():
    op, cl, group = fixture()
    r = precise.synthesise_precise_repair(op, cl)
    # Even well-formed lineage is not permission to destroy useful traffic.
    r = replace(r, edits=(replace(r.edits[0], replacements=()),), repaired_cloud_policy=None)
    out = precise.reverify_precise(op, op, cl, r, template_group=group)
    assert not out.resolved and out.reason == 'no-avoidable-authorised-loss'
    assert out.proofs[-1].result == 'sat'


def test_incomplete_replacement_fails_final_disagreement_certificate():
    op, cl, group = fixture()
    r = precise.synthesise_precise_repair(op, cl)
    r = replace(r, edits=(), repaired_cloud_policy=None)
    out = precise.reverify_precise(op, op, cl, r, template_group=group)
    assert not out.resolved and 'no-scoped-disagreement' in out.reason


@pytest.mark.parametrize('phase', ['synthesis', 'certificate', 'verifier', 'raw', 'native', 'native-raw'])
def test_unknown_never_accepted(monkeypatch, phase):
    op, cl, group = fixture()
    r = precise.synthesise_precise_repair(op, cl)
    if phase == 'synthesis':
        monkeypatch.setattr(precise, '_check', lambda s: z3.unknown)
        r = precise.synthesise_precise_repair(op, cl)
        assert r.status == 'timeout' and r.repaired_cloud_policy is None
        assert any(p.result == 'unknown' for p in r.proofs)
    elif phase == 'certificate':monkeypatch.setattr(precise, '_check', lambda s: z3.unknown)
    else:
        original = smt_pass._check
        count = [0]
        # Use real two-pass query count to direct the injected UNKNOWN.
        first = verify_policies(op, precise.apply_precise_repair(cl, r)).graph_candidates
        raw_count = len(op[0].rules) - 1 + sum(x.action is Action.PERMIT and x.direction is Direction.INGRESS for x in precise.apply_precise_repair(cl, r)[0].rules) * sum(x.action is Action.DENY for x in op[0].rules)
        target = (1 if phase == 'verifier' else first + 1 if phase == 'raw'
                  else first + raw_count + (first if phase == 'native-raw' else 0) + 1)
        def check(s):
            count[0] += 1
            return z3.unknown if count[0] == target else original(s)
        monkeypatch.setattr(smt_pass, '_check', check)
    out = precise.reverify_precise(op, op, cl, r, template_group=group)
    assert not out.resolved and out.failure_tag == 'timeout'
    assert out.aws_native is None


def test_zero_budget_does_not_become_unbounded_solver_call():
    op, cl, group = fixture()
    r = precise.synthesise_precise_repair(op, cl, timeout_ms=0)
    assert r.status == 'timeout' and r.proofs[-1].result == 'unknown'
    out = precise.reverify_precise(op, op, cl, r, template_group=group)
    assert not out.resolved and out.failure_tag == 'timeout'


def test_mixed_local_destination_is_explicitly_unsupported():
    op, cl, _ = fixture()
    # A deny covering half the local estate cannot be expressed in an SG
    # with unknown local membership without losing traffic to the other half.
    rule = replace(op[0].rules[0], dst=frozenset({'172.16.0.0/25'}))
    op = [replace(op[0], rules=(rule,) + op[0].rules[1:])]
    r = precise.synthesise_precise_repair(op, cl)
    assert r.status == 'unsupported' and 'both denied and authorised' in r.reason


def test_multiple_policies_and_affected_any_protocol_are_unsupported():
    op, cl, _ = fixture()
    assert precise.synthesise_precise_repair(op + op, cl).status == 'unsupported'
    rule = replace(cl[0].rules[0], protocol=precise.Protocol.ANY, port_start=0, port_end=65535)
    changed = [replace(cl[0], rules=(rule,) + cl[0].rules[1:])]
    assert precise.synthesise_precise_repair(op, changed).status == 'unsupported'


@pytest.mark.parametrize('field,value', [('Ipv6Ranges', [{'CidrIpv6': '::/0'}]), ('UnexpectedField', True)])
def test_native_unrepresentable_fields_rejected(field, value):
    op, cl, group = fixture()
    r = precise.synthesise_precise_repair(op, cl)
    group = deepcopy(group)
    group['IpPermissions'][0][field] = value
    out = precise.reverify_precise(op, op, cl, r, template_group=group)
    assert not out.resolved and out.failure_tag == 'parser'
    assert out.aws_native is None


def test_native_template_stale_lineage_rejected():
    op, cl, group = fixture()
    r = precise.synthesise_precise_repair(op, cl)
    group['IpPermissions'][0]['ToPort'] = 11
    with pytest.raises(EmissionError):precise.emit_precise_aws_security_group(cl[0], r, group)


def test_delta_revokes_parent_authorises_both_children_and_realises_union():
    op, cl, group = fixture()
    _, final, out = accepted(op, cl, group)
    delta = out.aws_delta
    revokes = delta['RevokeSecurityGroupIngress']['IpPermissions']
    adds = delta['AuthorizeSecurityGroupIngress']['IpPermissions']
    assert [(p['FromPort'], p['ToPort']) for p in revokes] == [(1, 10)]
    assert [(p['FromPort'], p['ToPort']) for p in adds] == [(1, 4), (6, 10)]
    simulated = deepcopy(group)
    simulated['IpPermissions'] = adds
    actual = AwsSgParser({'SecurityGroups': [simulated]}).policies()[0]
    assert semantically_equal(actual, final)


def test_original_shadow_and_unjustified_cisco_changes_are_rejected():
    op, cl, group = fixture()
    # Pretend deleting an original explicit deny is a valid composite step.
    changed = [replace(op[0], rules=tuple(replace(r, order=i) for i, r in enumerate(op[0].rules[1:])))]
    r = precise.synthesise_precise_repair(changed, cl)
    out = precise.reverify_precise(op, changed, cl, r, template_group=group,
                                   removed_permit_refs=(op[0].rules[0].source_ref,))
    assert not out.resolved and out.failure_tag == 'semantic'
    assert 'deny' in out.reason


def test_production_shadow_reorder_then_precise_composite_retains_deny_intent():
    from cdpi.synth import synthesise_c_repair
    op, cl, group = fixture()
    deny, permit_rule, default = op[0].rules
    original = [replace(op[0], rules=(replace(permit_rule, order=0), replace(deny, order=1), default))]
    shadow = next(f for f in verify_policies(original, cl).conflicts if f.category == 'C')
    c = synthesise_c_repair(original, shadow)
    assert c.security_ok and c.move == 'reorder'
    final = [c.repaired_onprem_policy]
    r = precise.synthesise_precise_repair(final, cl)
    out = precise.reverify_precise(original, final, cl, r, template_group=group,
                                   justified_deny_refs=(deny.source_ref,))
    assert out.resolved, out.reason
    assert len(r.edits[0].replacements) == 2
    assert not permit(AwsSgParser(out.aws_native).policies()[0], '10.0.0.1', 5)


def test_unsafe_permit_reorder_fails_original_vs_final_nonexpansion():
    op, cl, group = fixture()
    deny, permit_rule, default = op[0].rules
    unsafe = [replace(op[0], rules=(replace(permit_rule, order=0), replace(deny, order=1), default))]
    r = precise.synthesise_precise_repair(unsafe, cl)
    out = precise.reverify_precise(op, unsafe, cl, r, template_group=group)
    assert not out.resolved and out.reason == 'Cisco-no-expansion'


def test_injected_wrong_native_union_is_rejected(monkeypatch):
    op, cl, group = fixture()
    r = precise.synthesise_precise_repair(op, cl)
    monkeypatch.setattr(precise, 'emit_precise_aws_security_group', lambda *args: {'SecurityGroups': [group]})
    out = precise.reverify_precise(op, op, cl, r, template_group=group)
    assert not out.resolved and out.failure_tag == 'parser'


def test_unscreened_obligations_do_not_use_graph(monkeypatch):
    op, cl, _ = fixture()
    r = precise.synthesise_precise_repair(op, cl)
    final = precise.apply_precise_repair(cl, r)[0]
    def forbidden(*args, **kwargs):raise AssertionError('graph screening called')
    monkeypatch.setattr(graph_pass, 'find_candidates', forbidden)
    monkeypatch.setattr(graph_pass, 'build_policy_graph', forbidden)
    monkeypatch.setattr(precise.CPMRule, 'overlaps_space', forbidden)
    outcomes = precise._raw_verify(op[0], final, precise._Checks(60000))
    assert outcomes and all(o.status == 'discharged' for o in outcomes)


def test_unnecessary_edit_of_unrelated_grant_is_rejected():
    op, cl, group = fixture()
    r = precise.synthesise_precise_repair(op, cl)
    # Add a semantically empty edit that merely renames an unrelated egress
    # permission: even a representable no-op cannot bypass the ingress gate.
    egress = next(x for x in cl[0].rules if x.action is Action.PERMIT and x.direction is Direction.EGRESS)
    r = replace(r, edits=r.edits + (precise.ReplacementEdit(egress, ()),), repaired_cloud_policy=None)
    with pytest.raises(ValueError, match='ingress'):precise.apply_precise_repair(cl, r)
