"""SMT confirmation pass: second pass of the O2 verification engine.

Implements work-plan activity O2 (pass 2) and realises the proposal's
formal-verification core (Chapter 3): every candidate emitted by the
graph pass is decided by a Z3 query over a symbolic packet (32-bit
bitvector source and destination addresses, integer protocol and port;
CIDR membership is a bitvector prefix-mask constraint, port ranges are
integer bounds). z3-solver is pinned at 4.16.0 with a 60-second
per-query budget (CLAUDE.md constraint 5); a query that exhausts the
budget is reported as undecided, never as a verdict.

Per-domain semantics (CLAUDE.md constraint 4) are encoded distinctly:

* On-prem (Cisco ACL): first-match-wins over the ordered rule list,
  folded as a right-to-left If-chain; the materialised implicit deny
  (constraint 3) makes the chain total.
* Cloud (AWS SG): unordered most-permissive union of permit rules; the
  default deny is the negation of that union.

Queries:

* Cross-domain (boundary and drift candidates): satisfiability of
  cloud_permits(p) AND NOT onprem_effective_permits(p), restricted to
  the candidate's overlap region (the packet must match the candidate's
  cloud rule, and for boundary candidates the overlapping deny too).
  A satisfying model is the witness packet. Classification re-walks the
  ACL concretely over the witness: category B when an explicit deny
  decides the denial, category D when the materialised implicit deny
  does (a coverage gap or CIDR mismatch). The concrete re-walk doubles
  as a cross-check of the encoding and raises if the two disagree.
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

TIMEOUT_MS = 60_000   # CLAUDE.md constraint 5: fixed per-query budget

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
        return z3.BoolVal(True)
    mask = int(net.netmask)
    return (ip_bv & z3.BitVecVal(mask, 32)) == z3.BitVecVal(
        int(net.network_address), 32)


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
    verdict = z3.BoolVal(False)
    for rule in reversed(policy.rules):
        verdict = z3.If(_matches(rule, src, dst, proto, port),
                        z3.BoolVal(rule.action is Action.PERMIT), verdict)
    return verdict


def _packet():
    src = z3.BitVec("src_ip", 32)
    dst = z3.BitVec("dst_ip", 32)
    proto = z3.Int("protocol")
    port = z3.Int("port")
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
                      timeout_ms: int = TIMEOUT_MS) -> Outcome:
    """Decide one graph-pass candidate formally. `cloud_permits` is the
    most-permissive union for the candidate's direction (every cloud
    PERMIT rule of that direction across all cloud policies); it is
    unused for shadow candidates."""
    if cand.kind == KIND_SHADOW:
        return _confirm_shadow(cand, timeout_ms)
    return _confirm_cross(cand, cloud_permits, timeout_ms)


def _confirm_cross(cand: Candidate, cloud_permits: Sequence[CPMRule],
                   timeout_ms: int) -> Outcome:
    if not cloud_permits:
        raise ValueError("cross-domain confirmation needs the cloud "
                         "permit union for the candidate's direction")
    src, dst, proto, port, domain = _packet()
    solver = z3.Solver()
    solver.set("timeout", timeout_ms)
    solver.add(domain)

    crule = cand.cloud_rule
    solver.add(_matches(crule, src, dst, proto, port))
    # Scope a widened local side to the on-prem estate (module docstring).
    local_nets = crule.dst if crule.direction is Direction.INGRESS else crule.src
    if local_nets == _FULL_SPACE:
        estate = _estate(cand.onprem_policy)
        if estate and all(n.prefixlen > 0 for n in estate):
            local_bv = dst if crule.direction is Direction.INGRESS else src
            solver.add(_member_any(local_bv, estate))
    if cand.onprem_rule is not None:
        # Boundary candidate: restrict to the overlap with the deny.
        solver.add(_matches(cand.onprem_rule, src, dst, proto, port))
    solver.add(z3.Or([_matches(r, src, dst, proto, port)
                      for r in cloud_permits]))
    solver.add(z3.Not(_effective_permit(cand.onprem_policy,
                                        src, dst, proto, port)))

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
    if deciding is None or deciding.action is not Action.DENY:
        raise RuntimeError(
            "encoding error: the concrete first-match walk does not deny "
            f"the witness {witness} that the solver produced")
    category = "D" if is_materialised_deny(deciding) else "B"
    return Outcome(STATUS_CONFIRMED, cand.kind, category,
                   (crule.source_ref, deciding.source_ref), witness, elapsed)


def _confirm_shadow(cand: Candidate, timeout_ms: int) -> Outcome:
    src, dst, proto, port, domain = _packet()
    solver = z3.Solver()
    solver.set("timeout", timeout_ms)
    solver.add(domain)

    subject = cand.onprem_rule
    solver.add(_matches(subject, src, dst, proto, port))
    for rule in cand.onprem_policy.rules:
        if rule.order < subject.order:
            solver.add(z3.Not(_matches(rule, src, dst, proto, port)))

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
