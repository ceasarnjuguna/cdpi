"""SMT confirmation pass: second pass of the O2 verification engine.

Implements work-plan activity O2 (pass 2) and realises the proposal's
formal-verification core (Chapter 3): every candidate emitted by the
graph pass is decided by a Z3 query over a symbolic packet (32-bit
bitvector source and destination addresses, integer protocol and port;
CIDR membership is a bitvector prefix-mask constraint, port ranges are
integer bounds). z3-solver is pinned at 4.16.0 with a 60-second
per-query budget (fixed by the methodology); a query that exhausts the
budget is reported as undecided, never as a verdict.

Per-domain semantics are encoded distinctly:

* On-prem (Cisco ACL): first-match-wins over the ordered rule list,
  folded as a right-to-left If-chain; the materialised implicit deny
  (constraint 3) makes the chain total.
* Cloud (AWS SG): unordered most-permissive union of permit rules; the
  default deny is the negation of that union.

Queries:

* Cross-domain (boundary and drift candidates): intersect the cloud
  permit with the target deny's EFFECTIVE first-match region: its match
  space minus the match spaces of ALL earlier ACL rules, both permits
  and denies. Drift candidates are aliases for the materialised deny's
  effective region. Each query therefore decides one fixed identity
  (cloud permit ref, deciding deny ref), independently of which satisfying
  packet Z3 chooses. Category B targets explicit denies; category D targets
  the materialised deny. A concrete first-match walk cross-checks that
  the witness is denied by that exact target. Disconnected portions of
  one rule's effective region share one finding; packets are evidence,
  not finding identities. The engine's B-over-D reporting preference
  still applies after confirmation.
* Shadow candidates: rule r is confirmed shadowed (category C) when
  matches(r, p) AND no-earlier-rule-matches(p) is UNSAT, i.e. r is
  unreachable under first-match evaluation. UNSAT proofs carry no
  witness packet.

Widened local identities and estate scoping
-------------------------------------------
The AWS parser widens an SG rule's local side (the destination of an
ingress rule, the source of an egress rule) to 0.0.0.0/0 when group
membership is unknown at parse time. That widened space carries no
information, so cross-domain queries scope a widened local side to the
on-prem policy's estate: the union of address blocks its explicit rules
name on the governed side. Without this scope the widened remainder
would confirm a vacuous drift against every pair, including
conflict-free ones. The scope is skipped when the estate is empty or
itself contains 0.0.0.0/0 (skipping keeps the query a sound
over-approximation). Recorded assumption for the Chapter 3 write-up:
conflicting traffic addresses the estate the boundary policy explicitly
names, which holds by construction for the corpus generator.
"""

from __future__ import annotations

import ipaddress
import time
from dataclasses import dataclass
from typing import Optional, Sequence, Tuple

import z3

from cdpi.cpm import (Action, CPMPolicy, CPMRule, Direction, Protocol,
                      PORT_MAX, PORT_MIN)
from cdpi.engine.graph_pass import (Candidate, KIND_SHADOW,
                                    is_materialised_deny)

TIMEOUT_MS = 60_000   # fixed per-query budget (do not change)

STATUS_CONFIRMED = "confirmed"
STATUS_DISCHARGED = "discharged"
STATUS_UNDECIDED = "undecided"

_PROTO_NUM = {Protocol.TCP: 6, Protocol.UDP: 17, Protocol.ICMP: 1}
_NUM_PROTO = {6: "tcp", 17: "udp", 1: "icmp"}

_FULL_SPACE = frozenset({ipaddress.ip_network("0.0.0.0/0")})


@dataclass(frozen=True)
class Witness:
    """A concrete packet proving a confirmed cross-domain conflict."""
    src_ip: str
    dst_ip: str
    protocol: str
    port: int


@dataclass(frozen=True)
class Outcome:
    """The solver's decision on one candidate."""
    status: str                      # confirmed | discharged | undecided
    kind: str                        # the candidate kind decided
    category: Optional[str]          # "B" | "C" | "D" when confirmed
    rules: Tuple[str, ...]           # source_refs involved
    witness: Optional[Witness]       # cross-domain confirmations only
    solver_seconds: float            # this query's solver time


def _check(solver: z3.Solver):
    """Single seam through which every solver call passes; tests
    exercise the timeout path by substituting this function."""
    return solver.check()


# -- encoding helpers -----------------------------------------------------
def _nets_sorted(nets):
    """Deterministic ordering for Or-lists so identical inputs build
    syntactically identical formulae run after run."""
    return sorted(nets, key=lambda n: (int(n.network_address), n.prefixlen))


def _member(ip_bv, net: ipaddress.IPv4Network):
    if net.prefixlen == 0:
        return z3.BoolVal(True, ctx=ip_bv.ctx)
    mask = int(net.netmask)
    return (ip_bv & z3.BitVecVal(mask, 32, ctx=ip_bv.ctx)) == z3.BitVecVal(
        int(net.network_address), 32, ctx=ip_bv.ctx)


def _member_any(ip_bv, nets):
    return z3.Or([_member(ip_bv, n) for n in _nets_sorted(nets)])


def _matches(rule: CPMRule, src, dst, proto, port):
    parts = [_member_any(src, rule.src), _member_any(dst, rule.dst),
             port >= rule.port_start, port <= rule.port_end]
    if rule.protocol is not Protocol.ANY:
        parts.append(proto == _PROTO_NUM[rule.protocol])
    return z3.And(parts)


def _effective_permit(policy: CPMPolicy, src, dst, proto, port):
    """First-match-wins fold over the ordered ACL (constraint 4). The
    materialised implicit deny makes the chain total, so the False base
    of the fold is unreachable by construction (constraint 3)."""
    verdict = z3.BoolVal(False, ctx=src.ctx)
    for rule in reversed(policy.rules):
        verdict = z3.If(_matches(rule, src, dst, proto, port),
                        z3.BoolVal(rule.action is Action.PERMIT, ctx=src.ctx),
                        verdict)
    return verdict


def _packet(ctx=None):
    src = z3.BitVec("src_ip", 32, ctx=ctx)
    dst = z3.BitVec("dst_ip", 32, ctx=ctx)
    proto = z3.Int("protocol", ctx=ctx)
    port = z3.Int("port", ctx=ctx)
    domain = [z3.Or(proto == 6, proto == 17, proto == 1),
              port >= PORT_MIN, port <= PORT_MAX]
    return src, dst, proto, port, domain


def _estate(policy: CPMPolicy) -> Tuple[ipaddress.IPv4Network, ...]:
    """The address blocks the policy's explicit rules name on the
    governed (local) side: destinations for an ingress policy, sources
    for an egress one (module docstring)."""
    direction = policy.rules[0].direction
    nets = set()
    for rule in policy.rules:
        if is_materialised_deny(rule):
            continue
        nets.update(rule.dst if direction is Direction.INGRESS else rule.src)
    return tuple(_nets_sorted(nets))


class EncodingContext:
    """Immutable expressions shared by candidates of ONE verification.

    The owner creates a fresh instance for each verification, including
    re-verification of a repair. Every expression uses this instance's
    symbolic packet and Z3 context. No solver, model or outcome is cached.
    Strong rule/policy references prevent identity-key reuse while alive.
    Preparation is lazy and belongs inside the verification timing boundary.
    """

    def __init__(self, ctx=None):
        self.src, self.dst, self.proto, self.port, self.domain = _packet(ctx)
        self.ctx = self.src.ctx
        self._rules = {}
        self._networks = {}
        self._memberships = {}
        self._ports = {}
        self._protocols = {}
        self._prefixes = {}
        self._regions = {}
        self._unions = {}
        self._estates = {}
        self._scopes = {}

    def _member_any(self, axis, nets):
        nets = frozenset(nets)
        key = (axis, nets)
        if key not in self._memberships:
            packet_ip = self.src if axis == "src" else self.dst
            parts = []
            for net in _nets_sorted(nets):
                nkey = (axis, net)
                if nkey not in self._networks:
                    self._networks[nkey] = _member(packet_ip, net)
                parts.append(self._networks[nkey])
            self._memberships[key] = z3.Or(parts)
        return self._memberships[key]

    def matches(self, rule):
        key = id(rule)
        if key not in self._rules:
            ports = (rule.port_start, rule.port_end)
            if ports not in self._ports:
                self._ports[ports] = z3.And(self.port >= ports[0],
                                           self.port <= ports[1])
            parts = [self._member_any("src", rule.src),
                     self._member_any("dst", rule.dst), self._ports[ports]]
            if rule.protocol is not Protocol.ANY:
                if rule.protocol not in self._protocols:
                    self._protocols[rule.protocol] = (
                        self.proto == _PROTO_NUM[rule.protocol])
                parts.append(self._protocols[rule.protocol])
            self._rules[key] = (rule, z3.And(parts))
        return self._rules[key][1]

    def earlier_exclusion(self, policy, order):
        key = id(policy)
        if key not in self._prefixes:
            # Group equal orders to preserve the original strict '<' query
            # even for a directly constructed, non-normalised CPM policy.
            groups = {}
            for rule in policy.rules:
                groups.setdefault(rule.order, []).append(rule)
            earlier = z3.BoolVal(False, ctx=self.ctx)
            prefixes = {}
            for position in sorted(groups):
                prefixes[position] = z3.Not(earlier)
                earlier = z3.Or(earlier,
                                *[self.matches(r) for r in groups[position]])
            self._prefixes[key] = (policy, prefixes)
        prefixes = self._prefixes[key][1]
        if order not in prefixes:
            earlier = [self.matches(r) for r in policy.rules if r.order < order]
            prefixes[order] = (z3.Not(z3.Or(earlier)) if earlier else
                               z3.BoolVal(True, ctx=self.ctx))
        return prefixes[order]

    def effective_region(self, policy, rule):
        key = (id(policy), id(rule))
        if key not in self._regions:
            self._regions[key] = z3.And(
                self.matches(rule), self.earlier_exclusion(policy, rule.order))
        return self._regions[key]

    def cloud_union(self, permits):
        key = tuple(id(r) for r in permits)
        if key not in self._unions:
            self._unions[key] = z3.Or([self.matches(r) for r in permits])
        return self._unions[key]

    def scope(self, policy, cloud_rule):
        local = (cloud_rule.dst if cloud_rule.direction is Direction.INGRESS
                 else cloud_rule.src)
        if local != _FULL_SPACE:
            return None
        key = (id(policy), cloud_rule.direction)
        if key not in self._scopes:
            if id(policy) not in self._estates:
                self._estates[id(policy)] = (policy, _estate(policy))
            estate = self._estates[id(policy)][1]
            axis = "dst" if cloud_rule.direction is Direction.INGRESS else "src"
            self._scopes[key] = (self._member_any(axis, estate)
                                 if estate and all(n.prefixlen > 0 for n in estate)
                                 else None)
        return self._scopes[key]


# -- witness handling ------------------------------------------------------
def _extract_witness(model, src, dst, proto, port) -> Witness:
    src_v = model.eval(src, model_completion=True).as_long()
    dst_v = model.eval(dst, model_completion=True).as_long()
    proto_v = model.eval(proto, model_completion=True).as_long()
    port_v = model.eval(port, model_completion=True).as_long()
    return Witness(src_ip=str(ipaddress.IPv4Address(src_v)),
                   dst_ip=str(ipaddress.IPv4Address(dst_v)),
                   protocol=_NUM_PROTO.get(proto_v, str(proto_v)),
                   port=port_v)


def _matches_concrete(rule: CPMRule, src_ip, dst_ip, proto_name: str,
                      port: int) -> bool:
    if rule.protocol is not Protocol.ANY and rule.protocol.value != proto_name:
        return False
    if not rule.port_start <= port <= rule.port_end:
        return False
    return (any(src_ip in n for n in rule.src)
            and any(dst_ip in n for n in rule.dst))


def _first_match(policy: CPMPolicy, witness: Witness) -> Optional[CPMRule]:
    src_ip = ipaddress.ip_address(witness.src_ip)
    dst_ip = ipaddress.ip_address(witness.dst_ip)
    for rule in policy.rules:
        if _matches_concrete(rule, src_ip, dst_ip, witness.protocol,
                             witness.port):
            return rule
    return None


# -- the two query forms ---------------------------------------------------
def confirm_candidate(cand: Candidate, cloud_permits: Sequence[CPMRule] = (),
                      timeout_ms: int = TIMEOUT_MS,
                      encoding: Optional[EncodingContext] = None) -> Outcome:
    """Decide one graph-pass candidate formally. `cloud_permits` is the
    most-permissive union for the candidate's direction (every cloud
    PERMIT rule of that direction across all cloud policies); it is
    unused for shadow candidates. A caller processing one verification may
    supply its fresh EncodingContext; standalone calls get their own."""
    if encoding is None:
        encoding = EncodingContext()
    if cand.kind == KIND_SHADOW:
        return _confirm_shadow(cand, timeout_ms, encoding)
    return _confirm_cross(cand, cloud_permits, timeout_ms, encoding)


def _confirm_cross(cand: Candidate, cloud_permits: Sequence[CPMRule],
                   timeout_ms: int, encoding: EncodingContext) -> Outcome:
    if not cloud_permits:
        raise ValueError("cross-domain confirmation needs the cloud "
                         "permit union for the candidate's direction")
    src, dst, proto, port = (encoding.src, encoding.dst,
                             encoding.proto, encoding.port)
    solver = z3.Solver(ctx=encoding.ctx)
    solver.set("timeout", timeout_ms)
    solver.add(encoding.domain)

    crule = cand.cloud_rule
    solver.add(encoding.matches(crule))
    # Scope a widened local side to the on-prem estate (module docstring).
    scope = encoding.scope(cand.onprem_policy, crule)
    if scope is not None:
        solver.add(scope)
    # Each candidate must prove its OWN deciding rule. Merely matching a
    # later deny's raw space can return an earlier deny's witness, collapse
    # separate actionable conflicts, and make coverage model-dependent.
    # Parsers and synthesis keep rule.order equal to its ACL position.
    target = cand.onprem_rule
    if target is None:
        target = next(r for r in cand.onprem_policy.rules
                      if is_materialised_deny(r))
    solver.add(encoding.effective_region(cand.onprem_policy, target))
    solver.add(encoding.cloud_union(cloud_permits))

    start = time.perf_counter()
    result = _check(solver)
    elapsed = time.perf_counter() - start
    if result == z3.unknown:
        return Outcome(STATUS_UNDECIDED, cand.kind, None, cand.source_refs,
                       None, elapsed)
    if result == z3.unsat:
        return Outcome(STATUS_DISCHARGED, cand.kind, None, cand.source_refs,
                       None, elapsed)

    witness = _extract_witness(solver.model(), src, dst, proto, port)
    deciding = _first_match(cand.onprem_policy, witness)
    if (deciding is None or deciding.action is not Action.DENY
            or deciding.source_ref != target.source_ref):
        raise RuntimeError(
            "encoding error: the concrete first-match walk does not select "
            f"the target deny {target.source_ref} for witness {witness}")
    category = "D" if is_materialised_deny(target) else "B"
    return Outcome(STATUS_CONFIRMED, cand.kind, category,
                   (crule.source_ref, target.source_ref), witness, elapsed)


def _confirm_shadow(cand: Candidate, timeout_ms: int,
                    encoding: EncodingContext) -> Outcome:
    solver = z3.Solver(ctx=encoding.ctx)
    solver.set("timeout", timeout_ms)
    solver.add(encoding.domain)

    subject = cand.onprem_rule
    solver.add(encoding.effective_region(cand.onprem_policy, subject))

    start = time.perf_counter()
    result = _check(solver)
    elapsed = time.perf_counter() - start
    if result == z3.unknown:
        return Outcome(STATUS_UNDECIDED, cand.kind, None, cand.source_refs,
                       None, elapsed)
    if result == z3.unsat:
        refs = tuple(r.source_ref for r in cand.earlier) + (subject.source_ref,)
        return Outcome(STATUS_CONFIRMED, cand.kind, "C", refs, None, elapsed)
    return Outcome(STATUS_DISCHARGED, cand.kind, None, cand.source_refs,
                   None, elapsed)
