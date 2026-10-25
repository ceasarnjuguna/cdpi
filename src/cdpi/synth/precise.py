"""Opt-in, bounded, traffic-preserving cloud repair and composite acceptance.

The historical B/C/D MaxSMT path is intentionally unchanged. This path
supports one ingress ACL and one IPv4 security group. It refines affected
TCP/UDP grants into source/port cells, retaining their entire safe union.
An AWS-unrepresentable local-destination distinction, exhausted bound, or
inconclusive proof rejects the candidate; there is no destructive fallback.
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass, replace
from hashlib import sha256
import ipaddress
import json
import time
from typing import Optional, Tuple

import z3

from cdpi.cpm import Action, CPMPolicy, CPMRule, Direction, Domain, Protocol
import cdpi.engine as engine
from cdpi.engine import smt_pass as smt
from cdpi.engine.graph_pass import is_materialised_deny
from cdpi.parsers.aws import AwsSgParser
from cdpi.parsers.cisco import CiscoAclParser
from cdpi.parsers import UnsupportedPolicyError
from cdpi.synth.emitters import (EmissionError, emit_aws_delta,
                                 emit_aws_security_group, emit_cisco_acl,
                                 semantically_equal)
from cdpi.synth.synth_pass import STATUS_SYNTHESISED, STATUS_TIMEOUT, TIMEOUT_MS

STATUS_UNSUPPORTED = "unsupported"
STATUS_REJECTED = "rejected"
MAX_CELLS = 4096
MAX_FRAGMENTS = 128
_WIDE = frozenset({ipaddress.ip_network("0.0.0.0/0")})


def _rule_key(rule, *, provenance=True):
    key = (rule.action.value, rule.direction.value, rule.domain.value,
           rule.protocol.value, rule.port_start, rule.port_end,
           tuple(sorted(map(str, rule.src))), tuple(sorted(map(str, rule.dst))))
    return key + (rule.order, rule.source_ref) if provenance else key


def policy_fingerprint(policy):
    """Include provenance/order: semantic CPM equality alone omits source_ref."""
    payload = (policy.name, policy.domain.value,
               tuple(_rule_key(r) for r in policy.rules))
    return sha256(json.dumps(payload).encode()).hexdigest()


def _child_ref(original, child, index):
    digest = sha256(json.dumps((_rule_key(original),
                               _rule_key(child, provenance=False))).encode())
    return f"{original.source_ref} (precise:{digest.hexdigest()[:16]}:{index})"


@dataclass(frozen=True)
class ReplacementEdit:
    """One original grant -> zero or more descendants; order is reindexed."""
    original: CPMRule
    replacements: Tuple[CPMRule, ...]

    @property
    def lineage(self):
        return (self.original.source_ref,
                tuple(r.source_ref for r in self.replacements))


@dataclass(frozen=True)
class Proof:
    name: str
    result: str
    reason_unknown: Optional[str] = None
    witness: object = None


@dataclass(frozen=True)
class PreciseRepairResult:
    status: str
    cloud_policy_name: str
    original_fingerprint: str
    authority_fingerprint: str
    edits: Tuple[ReplacementEdit, ...] = ()
    repaired_cloud_policy: Optional[CPMPolicy] = None
    proofs: Tuple[Proof, ...] = ()
    reason: Optional[str] = None


class _Reject(Exception):
    def __init__(self, status, reason):
        self.status, self.reason = status, reason


def _check(solver):
    """Single seam for precision synthesis/certificate UNKNOWN regression tests."""
    return solver.check()


class _Checks:
    def __init__(self, timeout_ms):
        self.deadline = time.monotonic() + timeout_ms / 1000
        self.proofs = []

    def remaining(self):
        ms = int((self.deadline - time.monotonic()) * 1000)
        if ms <= 0:
            self.proofs.append(Proof("budget", "unknown", "total proof budget exhausted"))
            raise _Reject(STATUS_TIMEOUT, "total proof budget exhausted")
        return ms

    def query(self, name, formula, packet):
        solver = z3.Solver()
        solver.set(timeout=self.remaining())
        solver.add(*packet[4], formula)
        result = _check(solver)
        reason = solver.reason_unknown() if result == z3.unknown else None
        witness = (smt._extract_witness(solver.model(), *packet[:4])
                   if result == z3.sat else None)
        self.proofs.append(Proof(name, str(result), reason, witness))
        if result == z3.unknown:
            raise _Reject(STATUS_TIMEOUT, f"{name}: UNKNOWN ({reason})")
        return result

    def absent(self, name, formula, packet):
        if self.query(name, formula, packet) != z3.unsat:
            raise _Reject(STATUS_REJECTED, name)


def _scope(acl, rule, packet):
    estate = smt._estate(acl)
    if rule.dst == _WIDE and estate and all(n.prefixlen for n in estate):
        return smt._member_any(packet[1], estate)
    return z3.BoolVal(True)


def _union(policy, direction, packet):
    return z3.Or([smt._matches(r, *packet[:4]) for r in policy.rules
                  if r.action is Action.PERMIT and r.direction is direction])


def _supported(acl, cloud):
    if (acl.domain is not Domain.ONPREM or cloud.domain is not Domain.CLOUD
            or not acl.rules or any(r.direction is not Direction.INGRESS for r in acl.rules)):
        raise _Reject(STATUS_UNSUPPORTED, "one nonempty ingress ACL is required")
    for p in (acl, cloud):
        if len({r.source_ref for r in p.rules}) != len(p.rules):
            raise _Reject(STATUS_UNSUPPORTED, "rule references must be unique")
        if len({r.order for r in p.rules}) != len(p.rules):
            raise _Reject(STATUS_UNSUPPORTED, "rule positions must be unique")
    if tuple(r.order for r in acl.rules) != tuple(sorted(r.order for r in acl.rules)):
        raise _Reject(STATUS_UNSUPPORTED, "ACL sequence and positions disagree")
    default = acl.rules[-1]
    if (sum(is_materialised_deny(r) for r in acl.rules) != 1
            or not is_materialised_deny(default) or default.action is not Action.DENY
            or default.src != _WIDE or default.dst != _WIDE or default.protocol is not Protocol.ANY
            or any(r.action is Action.DENY and not is_materialised_deny(r) for r in cloud.rules)):
        raise _Reject(STATUS_UNSUPPORTED, "expected total ACL and allow-only cloud")
    if any(r.action is Action.PERMIT and r.dst != _WIDE
           for r in cloud.rules if r.direction is Direction.INGRESS):
        raise _Reject(STATUS_UNSUPPORTED, "resolved cloud local identities cannot be emitted")


def _source_cells(rule, acl, max_cells):
    boundaries = {int(n.network_address) for r in acl.rules for n in r.src}
    boundaries.update(int(n.broadcast_address) + 1 for r in acl.rules for n in r.src)
    cells = []
    for net in ipaddress.collapse_addresses(rule.src):
        lo, end = int(net.network_address), int(net.broadcast_address) + 1
        cuts = sorted({lo, end} | {v for v in boundaries if lo < v < end})
        for a, b in zip(cuts, cuts[1:]):
            cells.extend(ipaddress.summarize_address_range(
                ipaddress.IPv4Address(a), ipaddress.IPv4Address(b - 1)))
            if len(cells) > max_cells:
                raise _Reject(STATUS_UNSUPPORTED, "source partition bound exceeded")
    return cells


def _refine(rule, acl, checks, max_cells, max_fragments):
    if rule.protocol not in (Protocol.TCP, Protocol.UDP):
        raise _Reject(STATUS_UNSUPPORTED, "affected grants must use fixed TCP or UDP")
    sources = _source_cells(rule, acl, max_cells)
    lo, end = rule.port_start, rule.port_end + 1
    cuts = sorted({lo, end} | {v for r in acl.rules for v in (r.port_start, r.port_end + 1)
                               if lo < v < end})
    if len(sources) * (len(cuts) - 1) > max_cells:
        raise _Reject(STATUS_UNSUPPORTED, "source/port cell bound exceeded")
    by_interval = {}
    for source in sources:
        kept = []
        for a, b in zip(cuts, cuts[1:]):
            cell = replace(rule, src=frozenset({source}), port_start=a, port_end=b - 1)
            packet = smt._packet()
            match = smt._matches(cell, *packet[:4])
            allowed = smt._effective_permit(acl, *packet[:4])
            denied = checks.query("cell-denied:" + rule.source_ref,
                                  z3.And(match, _scope(acl, cell, packet), z3.Not(allowed)), packet)
            if denied == z3.sat:
                # Mixed local-destination behaviour cannot be expressed by an SG.
                if checks.query("cell-authorised:" + rule.source_ref,
                                z3.And(match, allowed), packet) == z3.sat:
                    raise _Reject(STATUS_UNSUPPORTED,
                                  "cell has both denied and authorised traffic; exact native restriction unavailable")
                continue
            if kept and kept[-1][1] == a - 1:
                kept[-1] = (kept[-1][0], b - 1)
            else:
                kept.append((a, b - 1))
        for interval in kept:
            by_interval.setdefault(interval, []).append(source)
    if len(by_interval) > max_fragments:
        raise _Reject(STATUS_UNSUPPORTED, "replacement fragment bound exceeded")
    children = []
    for index, ((a, b), nets) in enumerate(sorted(by_interval.items())):
        child = replace(rule, src=frozenset(ipaddress.collapse_addresses(nets)),
                        port_start=a, port_end=b)
        children.append(replace(child, source_ref=_child_ref(rule, child, index)))
    return ReplacementEdit(rule, tuple(children))


def apply_precise_repair(cloud_policies, repair):
    """Reject stale/malformed lineage; reindex to avoid graph-node collisions."""
    if repair.status != STATUS_SYNTHESISED:
        raise ValueError("cannot apply an unaccepted precise component")
    if len(cloud_policies) != 1:
        raise ValueError("precise application supports one cloud group")
    original = cloud_policies[0]
    if original.name != repair.cloud_policy_name or policy_fingerprint(original) != repair.original_fingerprint:
        raise ValueError("stale cloud policy fingerprint")
    edits = {e.original.source_ref: e for e in repair.edits}
    if len(edits) != len(repair.edits):
        raise ValueError("duplicate edit lineage")
    existing = {r.source_ref: r for r in original.rules}
    for ref, edit in edits.items():
        if ref not in existing or _rule_key(existing[ref]) != _rule_key(edit.original):
            raise ValueError("stale original rule lineage")
        parent = edit.original
        if parent.action is not Action.PERMIT or parent.direction is not Direction.INGRESS:
            raise ValueError("only ingress permits may be replaced")
        original_sources = tuple(ipaddress.collapse_addresses(parent.src))
        for i, child in enumerate(edit.replacements):
            if (child.source_ref != _child_ref(parent, child, i)
                    or child.action != parent.action or child.protocol != parent.protocol
                    or child.direction != parent.direction or child.domain != parent.domain
                    or child.dst != parent.dst
                    or not parent.port_start <= child.port_start <= child.port_end <= parent.port_end
                    or not all(any(n.subnet_of(o) for o in original_sources) for n in child.src)):
                raise ValueError("incorrect descendant lineage or permission expansion")
    rules = tuple(child for rule in original.rules
                  for child in (edits[rule.source_ref].replacements
                                if rule.source_ref in edits else (rule,)))
    if len({r.source_ref for r in rules}) != len(rules):
        raise ValueError("duplicate descendant references")
    result = replace(original, rules=tuple(replace(r, order=i) for i, r in enumerate(rules)))
    if repair.repaired_cloud_policy is not None and policy_fingerprint(result) != policy_fingerprint(repair.repaired_cloud_policy):
        raise ValueError("proposal payload disagrees with its lineage")
    return [result]


def synthesise_precise_repair(onprem_policies, cloud_policies, *,
                             timeout_ms=TIMEOUT_MS, max_cells=MAX_CELLS,
                             max_fragments=MAX_FRAGMENTS):
    """Exact safe cell union, then deterministic coalescing; no legacy changes.

    Security and authorised-traffic preservation are hard constraints, not
    soft objectives. There is no claim of global minimum native-rule count.
    A component result still requires composite reverify/native acceptance.
    """
    if len(onprem_policies) != 1 or len(cloud_policies) != 1:
        return PreciseRepairResult(STATUS_UNSUPPORTED, "", "", "", reason="one ACL and one cloud group required")
    acl, cloud = onprem_policies[0], cloud_policies[0]
    base = dict(cloud_policy_name=cloud.name, original_fingerprint=policy_fingerprint(cloud),
                authority_fingerprint=policy_fingerprint(acl))
    checks = _Checks(timeout_ms)
    try:
        _supported(acl, cloud)
        if max_cells <= 0 or max_fragments <= 0:
            raise _Reject(STATUS_UNSUPPORTED, "positive explicit support bounds required")
        edits = []
        for rule in cloud.rules:
            if rule.action is not Action.PERMIT or rule.direction is not Direction.INGRESS:
                continue
            packet = smt._packet()
            forbidden = z3.And(smt._matches(rule, *packet[:4]), _scope(acl, rule, packet),
                               z3.Not(smt._effective_permit(acl, *packet[:4])))
            if checks.query("original-grant-conflict:" + rule.source_ref, forbidden, packet) == z3.sat:
                edits.append(_refine(rule, acl, checks, max_cells, max_fragments))
        if sum(len(e.replacements) for e in edits) > max_fragments:
            raise _Reject(STATUS_UNSUPPORTED, "total replacement fragment bound exceeded")
        result = PreciseRepairResult(STATUS_SYNTHESISED, **base, edits=tuple(edits))
        repaired = apply_precise_repair([cloud], result)[0]
        _cloud_certificates(acl, cloud, repaired, checks)
        return replace(result, repaired_cloud_policy=repaired, proofs=tuple(checks.proofs))
    except _Reject as exc:
        return PreciseRepairResult(exc.status, **base, proofs=tuple(checks.proofs), reason=exc.reason)


def _cloud_certificates(acl, original, final, checks):
    for direction in Direction:
        packet = smt._packet()
        before, after = _union(original, direction, packet), _union(final, direction, packet)
        checks.absent("cloud-no-expansion:" + direction.value, z3.And(after, z3.Not(before)), packet)
        if direction is Direction.EGRESS:
            checks.absent("egress-unchanged", z3.Xor(before, after), packet)
    packet = smt._packet()
    before, after = _union(original, Direction.INGRESS, packet), _union(final, Direction.INGRESS, packet)
    allowed = smt._effective_permit(acl, *packet[:4])
    checks.absent("no-avoidable-authorised-loss", z3.And(before, allowed, z3.Not(after)), packet)
    for rule in final.rules:
        if rule.action is Action.PERMIT and rule.direction is Direction.INGRESS:
            checks.absent("no-scoped-disagreement:" + rule.source_ref,
                          z3.And(smt._matches(rule, *packet[:4]), _scope(acl, rule, packet), z3.Not(allowed)), packet)


def emit_precise_aws_security_group(original, repair, template_group):
    """Retain original native metadata/peer descriptions; never call AWS.

    Unresolved identities, IPv6, unknown permission fields and parser/native
    mismatch are rejected instead of silently realising an overapproximation.
    """
    final = apply_precise_repair([original], repair)[0]
    template = deepcopy(template_group)
    parsed = AwsSgParser({"SecurityGroups": [template]}).policies()
    if len(parsed) != 1 or policy_fingerprint(parsed[0]) != policy_fingerprint(original):
        raise EmissionError("native template and original lineage disagree")
    # Reuse the existing production grammar/round-trip gate before enriching.
    emit_aws_security_group(final, template)
    edits = {e.original.source_ref: e for e in repair.edits}
    order = 0
    for field in ("IpPermissions", "IpPermissionsEgress"):
        output = []
        for perm in template.get(field, []):
            if (set(perm) - {"IpProtocol", "FromPort", "ToPort", "IpRanges", "Ipv6Ranges", "PrefixListIds", "UserIdGroupPairs"}
                    or any(perm.get(k) for k in ("Ipv6Ranges", "PrefixListIds", "UserIdGroupPairs"))
                    or str(perm.get("IpProtocol")) not in ("tcp", "udp", "icmp", "-1")):
                raise EmissionError("unsupported native permission fields or identity")
            if not perm.get("IpRanges"):
                output.append(perm)
                continue
            unchanged = []
            fragments = []
            for peer in perm.get("IpRanges", []):
                if set(peer) - {"CidrIp", "Description"}:
                    raise EmissionError("unsupported native peer fields")
                parent = original.rules[order]
                order += 1
                edit = edits.get(parent.source_ref)
                if edit is None:
                    unchanged.append(peer)
                    continue
                for child in edit.replacements:
                    item = deepcopy(perm)
                    item["FromPort"], item["ToPort"] = child.port_start, child.port_end
                    item["IpRanges"] = [{**peer, "CidrIp": str(n)} for n in sorted(child.src,
                        key=lambda n: (int(n.network_address), n.prefixlen))]
                    fragments.append(item)
            if unchanged:
                output.append({**perm, "IpRanges": unchanged})
            output.extend(fragments)
        template[field] = output
    shaped = {"SecurityGroups": [template]}
    reparsed = AwsSgParser(shaped).policies()
    if len(reparsed) != 1 or not semantically_equal(reparsed[0], final):
        raise EmissionError("precision native round trip changed the replacement union")
    return shaped


@dataclass(frozen=True)
class _Obligation:
    kind: str
    onprem_policy: CPMPolicy
    onprem_rule: CPMRule
    cloud_rule: Optional[CPMRule] = None
    earlier: tuple = ()

    @property
    def source_refs(self):
        return ((self.cloud_rule.source_ref, self.onprem_rule.source_ref)
                if self.cloud_rule else tuple(r.source_ref for r in self.earlier) + (self.onprem_rule.source_ref,))


def _raw_verify(acl, cloud, checks):
    """Every permit/deciding deny and every ACL subject, without screening."""
    permits = tuple(r for r in cloud.rules if r.action is Action.PERMIT and r.direction is Direction.INGRESS)
    obligations = [_Obligation("boundary", acl, d, c) for c in permits for d in acl.rules if d.action is Action.DENY]
    obligations += [_Obligation("shadow", acl, r, earlier=tuple(x for x in acl.rules if x.order < r.order))
                    for r in acl.rules if not is_materialised_deny(r)]
    encoding = smt.EncodingContext()
    outcomes = []
    for obligation in obligations:
        outcomes.append(smt.confirm_candidate(obligation, permits, checks.remaining(), encoding=encoding))
    return tuple(outcomes)


@dataclass(frozen=True)
class PreciseReverifyOutcome:
    resolved: bool
    failure_tag: Optional[str]
    reason: Optional[str]
    proofs: tuple = ()
    patched_verdict: object = None
    raw_outcomes: tuple = ()
    native_verdict: object = None
    native_raw_outcomes: tuple = ()
    cisco_native: Optional[str] = None
    aws_native: object = None
    aws_delta: object = None


def reverify_precise(original_onprem, final_onprem, original_cloud, repair, *,
                     template_group, justified_deny_refs=(), removed_permit_refs=(),
                     timeout_ms=TIMEOUT_MS):
    """Final-bundle acceptance, distinct from historical category success.

    Caller must explicitly identify original deny intent/removable permits.
    Native artifacts are returned only after all proof and verifier gates.
    This is logical acceptance, not a cross-device deployment transaction.
    """
    checks = _Checks(timeout_ms)
    details = {}
    try:
        if repair.status != STATUS_SYNTHESISED:
            raise _Reject(repair.status, repair.reason or "component was not accepted")
        if len(original_onprem) != 1 or len(final_onprem) != 1:
            raise _Reject(STATUS_UNSUPPORTED, "one original/final ACL required")
        before, final = original_onprem[0], final_onprem[0]
        cloud = apply_precise_repair(original_cloud, repair)[0]
        _supported(final, cloud)
        if policy_fingerprint(final) != repair.authority_fingerprint:
            raise ValueError("stale authoritative ACL fingerprint")
        old = {r.source_ref: r for r in before.rules}
        new = {r.source_ref: r for r in final.rules}
        removed, justified = set(removed_permit_refs), set(justified_deny_refs)
        if (len(old) != len(before.rules) or len(new) != len(final.rules)
                or before.name != final.name or set(old) - removed != set(new)
                or not removed <= set(old) or not justified <= set(old)
                or smt._estate(before) != smt._estate(final)
                or any(_rule_key(old[k], provenance=False) != _rule_key(new[k], provenance=False) for k in new)):
            raise ValueError("original/final ACL lineage or scope changed")
        packet = smt._packet()
        a0, af = smt._effective_permit(before, *packet[:4]), smt._effective_permit(final, *packet[:4])
        for ref in removed:
            rule = old[ref]
            if rule.action is not Action.PERMIT:
                raise ValueError("cannot delete operator deny intent")
            earlier = [smt._matches(r, *packet[:4]) for r in before.rules if r.order < rule.order]
            checks.absent("removed-permit-unreachable:" + ref,
                          z3.And(smt._matches(rule, *packet[:4]), z3.Not(z3.Or(earlier))), packet)
        if any(old[k].action is not Action.DENY or k not in new or is_materialised_deny(old[k]) for k in justified):
            raise ValueError("justified intent must name retained original explicit denies")
        intent = z3.Or([smt._matches(old[k], *packet[:4]) for k in justified])
        checks.absent("Cisco-no-expansion", z3.And(af, z3.Not(a0)), packet)
        checks.absent("Cisco-no-unintended-loss", z3.And(a0, z3.Not(intent), z3.Not(af)), packet)
        checks.absent("Cisco-deny-intent-effective", z3.And(intent, af), packet)
        for edit in repair.edits:
            necessary = z3.And(smt._matches(edit.original, *packet[:4]),
                               _scope(final, edit.original, packet), z3.Not(af))
            if checks.query("edit-necessary:" + edit.original.source_ref, necessary, packet) != z3.sat:
                raise _Reject(STATUS_REJECTED, "unnecessary edit to unrelated grant")
        _cloud_certificates(final, original_cloud[0], cloud, checks)
        verdict = engine.verify_policies([final], [cloud])
        details['patched_verdict'] = verdict
        raw = _raw_verify(final, cloud, checks)
        details['raw_outcomes'] = raw
        if verdict.undecided or any(o.status == "undecided" for o in raw):
            raise _Reject(STATUS_TIMEOUT, "post-repair verification UNKNOWN")
        if verdict.conflicts or any(o.status == "confirmed" for o in raw):
            raise _Reject(STATUS_REJECTED, "remaining raw or reported B/C/D finding")
        text = emit_cisco_acl(final)
        native = emit_precise_aws_security_group(original_cloud[0], repair, template_group)
        no = CiscoAclParser(text).policies()[0]
        nc = AwsSgParser(native).policies()[0]
        if not semantically_equal(no, final) or not semantically_equal(nc, cloud):
            raise EmissionError("native pair differs from candidate")
        for direction in Direction:
            checks.absent("native-cloud-union-equality:" + direction.value,
                          z3.Xor(_union(cloud, direction, packet), _union(nc, direction, packet)), packet)
        checks.absent("native-Cisco-behaviour-equality", z3.Xor(af, smt._effective_permit(no, *packet[:4])), packet)
        nv = engine.verify_policies([no], [nc])
        nr = _raw_verify(no, nc, checks)
        details.update(native_verdict=nv, native_raw_outcomes=nr)
        if nv.undecided or any(o.status == "undecided" for o in nr):
            raise _Reject(STATUS_TIMEOUT, "native post-repair verification UNKNOWN")
        if nv.conflicts or any(o.status == "confirmed" for o in nr):
            raise _Reject(STATUS_REJECTED, "native pair has remaining raw or reported finding")
        return PreciseReverifyOutcome(True, None, None, tuple(checks.proofs), **details,
                                     cisco_native=text, aws_native=native,
                                     aws_delta=emit_aws_delta(original_cloud[0], cloud))
    except _Reject as exc:
        tag = "timeout" if exc.status == STATUS_TIMEOUT else "semantic"
        return PreciseReverifyOutcome(False, tag, exc.reason, tuple(checks.proofs), **details)
    except (ValueError, EmissionError) as exc:
        return PreciseReverifyOutcome(False, "parser" if isinstance(exc, (EmissionError, UnsupportedPolicyError)) else "semantic",
                                     str(exc), tuple(checks.proofs), **details)
