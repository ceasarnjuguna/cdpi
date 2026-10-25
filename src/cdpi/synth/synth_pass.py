"""Synthesis SPIKE: MaxSMT repair of cross-domain boundary conflicts
(work-plan activity O3, de-risking pass).

SCOPE - this is a spike, not the O3 engine. It repairs the two CROSS-DOMAIN
conflict classes:

  * Category B - permit/deny boundary: a cloud Security-Group permit reaches
    a region an on-prem ACL EXPLICITLY denies.
  * Category D - policy drift: a cloud permit reaches a region the on-prem
    policy does not permit at all, so the on-prem IMPLICIT (default) deny
    decides it - either a service the ACL no longer permits, or a source
    CIDR wider than the ACL's.

Category C (shadow) is an intra-ACL ordering defect, a different kind of
repair, handled in `shadow_pass.py`. The reverse (CPM -> Cisco / CPM ->
AWS-JSON) emitters live in `emitters.py`.

Both B and D are repaired by the SAME tightening core (`_optimise_tightening`)
using Z3's Optimize interface (z3-solver pinned 4.16.0, 60-second budget;
both fixed by the methodology). They differ only in two inputs the core is
given per finding: the forbidden port interval, and the source set each
mutable cloud permit may legally narrow to.

Repair direction (security-preserving, NON-NEGOTIABLE)
-----------------------------------------------------
The on-prem ACL is the more-restrictive, authoritative domain. A B or D
conflict is the CLOUD side being too permissive, so the repair ALWAYS
tightens the cloud side (narrowing or removing the over-permissive permit)
and NEVER loosens the on-prem side. Enforced structurally (the on-prem
rules are never decision variables) and as hard constraint H1 (kept cloud
permits may only narrow; their repaired packet space is a subset of the
original).

The forbidden region and the per-category source lever
------------------------------------------------------
* B: the forbidden region is the box of the deciding explicit DENY. A kept
  permit must be disjoint from it. The source lever drops the permit's
  source blocks that overlap the deny source - usually infeasible (the deny
  source is "any"), so B repairs reduce to port narrowing or removal.
* D: the forbidden region is the drift region - the part of the cloud
  permit on-prem does not permit. The source lever narrows the permit's
  source to the INTERSECTION with the matching on-prem permit's source (the
  ACL's narrower CIDR); when no on-prem permit matches the service the
  intersection is empty and the only tightening is removal. The forbidden
  port interval is the permit's own range, so port narrowing cannot escape
  it: D is resolved by source restriction or removal, as intended.

Encoding (variation-variable / minimal-change, after Koelbl & Backes TarTar)
---------------------------------------------------------------------------
Per mutable cloud permit i:
    keep_i        Bool   rule retained at all (False = removed)
    lo_i, hi_i    Int    repaired closed port interval
    restrict_i    Bool   source narrowed to the legal target set

HARD  H1 narrowing-only: keep_i -> orig_lo <= lo_i <= hi_i <= orig_hi; the
         source target is always a subset of the original source.
      H2 conflict-absent: keep_i -> (port interval disjoint from the
         forbidden interval) OR restrict_i. Over all mutable permits this is
         exactly "no kept permit reaches the forbidden region".
SOFT (lexicographic) keep_i; then port range unchanged; then source
      unchanged; then maximise retained port width. The optimiser removes a
      rule only when no narrowing can make it safe, and narrows in
      preference to removing.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import List, Optional, Sequence, Tuple

import z3

from cdpi.cpm import Action, CPMPolicy, CPMRule, Protocol
from cdpi.engine.graph_pass import is_materialised_deny

TIMEOUT_MS = 60_000          # fixed solver budget (do not change)

STATUS_SYNTHESISED = "synthesised"
STATUS_UNSAT = "unsat"
STATUS_TIMEOUT = "timeout"
STATUS_UNSUPPORTED = "unsupported"

# Lexicographic soft-constraint weights. Keeping a rule dominates leaving a
# single field untouched, so removal is the last resort and narrowing is
# preferred; within "leave it alone", port and source rank equally.
W_KEEP = 100
W_PORT_UNCHANGED = 10
W_SRC_UNCHANGED = 10


# ===========================================================================
# Locating rules; per-category source levers
# ===========================================================================
def _find_rule(policies: Sequence[CPMPolicy], ref: str) -> Optional[CPMRule]:
    for pol in policies:
        for rule in pol.rules:
            if rule.source_ref == ref:
                return rule
    return None


def _find_rule_and_policy(policies: Sequence[CPMPolicy], ref: str):
    for pol in policies:
        for rule in pol.rules:
            if rule.source_ref == ref:
                return rule, pol
    return None, None


def _src_drop_overlapping(cloud_src, deny_src):
    """B lever: the cloud source with every block overlapping the deny
    source dropped; the remainder is disjoint from the deny source (a
    tightening). Empty (infeasible) when the deny source is "any"."""
    return frozenset(x for x in cloud_src
                     if not any(x.overlaps(d) for d in deny_src))


def _src_intersect(cloud_src, allowed_src):
    """D lever: the cloud source intersected with the on-prem allowed
    source. Two IPv4 CIDRs either nest or are disjoint, so the intersection
    of each pair is the more-specific block when one contains the other.
    Empty when no on-prem permit covers the cloud source (-> removal)."""
    out = set()
    for c in cloud_src:
        for a in allowed_src:
            if c.version != a.version:
                continue
            if c.subnet_of(a):
                out.add(c)
            elif a.subnet_of(c):
                out.add(a)
    return frozenset(out)


def _service_matches(onprem_rule: CPMRule, cloud_rule: CPMRule) -> bool:
    """An on-prem PERMIT offering the same service (direction, protocol,
    overlapping ports and destination) as the cloud permit - so its source
    defines what the ACL allows for that service."""
    if onprem_rule.action is not Action.PERMIT:
        return False
    if onprem_rule.direction != cloud_rule.direction:
        return False
    proto_ok = (onprem_rule.protocol == cloud_rule.protocol
                or Protocol.ANY in (onprem_rule.protocol, cloud_rule.protocol))
    ports_ok = not (onprem_rule.port_end < cloud_rule.port_start
                    or cloud_rule.port_end < onprem_rule.port_start)
    dst_ok = any(x.overlaps(y) for x in onprem_rule.dst for y in cloud_rule.dst)
    return proto_ok and ports_ok and dst_ok


def _allowed_source(onprem_policies: Sequence[CPMPolicy],
                    cloud_rule: CPMRule) -> frozenset:
    """Union of the sources of the on-prem permits that match the cloud
    permit's service (D). Empty when the ACL no longer permits the service
    at all (drift_service)."""
    nets = set()
    for pol in onprem_policies:
        for rule in pol.rules:
            if _service_matches(rule, cloud_rule):
                nets.update(rule.src)
    return frozenset(nets)


def _involved_permits(cloud_policy: CPMPolicy, cloud_rule: CPMRule,
                      deny: CPMRule) -> List[CPMRule]:
    """B: cloud PERMITs in the offending group, of the conflict's direction,
    whose space reaches the deny-intent box. These are the mutable rules."""
    return [r for r in cloud_policy.rules
            if r.action is Action.PERMIT
            and r.direction == cloud_rule.direction
            and r.overlaps_space(deny)]


# ===========================================================================
# Corrective edits, expressed back in the CPM
# ===========================================================================
@dataclass(frozen=True)
class RuleEdit:
    """What the repair does to one mutable cloud permit, in CPM terms."""
    original: CPMRule
    keep: bool
    new_port_start: int
    new_port_end: int
    new_src: frozenset
    source_restricted: bool

    @property
    def removed(self) -> bool:
        return not self.keep

    @property
    def port_narrowed(self) -> bool:
        return self.keep and (self.new_port_start, self.new_port_end) != (
            self.original.port_start, self.original.port_end)

    @property
    def changed(self) -> bool:
        return self.removed or self.port_narrowed or self.source_restricted

    def repaired_rule(self) -> Optional[CPMRule]:
        """The kept rule after narrowing (None when removed). Carries a
        provenance suffix recording the edit; the underlying packet space is
        a subset of the original (tightening only)."""
        if self.removed:
            return None
        notes: List[str] = []
        if self.source_restricted:
            notes.append("source narrowed")
        if self.port_narrowed:
            notes.append(f"ports [{self.original.port_start},"
                         f"{self.original.port_end}] -> "
                         f"[{self.new_port_start},{self.new_port_end}]")
        if not notes:
            return self.original                  # kept unchanged
        return CPMRule(
            src=self.new_src, dst=self.original.dst,
            protocol=self.original.protocol,
            port_start=self.new_port_start, port_end=self.new_port_end,
            action=self.original.action, direction=self.original.direction,
            domain=self.original.domain, order=self.original.order,
            source_ref=self.original.source_ref + " (repaired: "
            + "; ".join(notes) + ")")

    def cpm_text(self) -> str:
        if self.removed:
            return f"REMOVE {self.original.source_ref}"
        rr = self.repaired_rule()
        if rr is self.original:
            return f"KEEP   {self.original.source_ref} (unchanged)"
        srcs = ",".join(str(n) for n in sorted(
            rr.src, key=lambda n: (int(n.network_address), n.prefixlen)))
        return (f"NARROW {self.original.source_ref} -> "
                f"{rr.protocol.value} ports[{rr.port_start},{rr.port_end}] "
                f"src{{{srcs}}}")


@dataclass(frozen=True)
class RepairResult:
    status: str                              # synthesised | unsat | timeout
    edits: Tuple[RuleEdit, ...]
    repaired_cloud_policy: Optional[CPMPolicy]
    solver_seconds: float
    deny_rule: Optional[CPMRule]
    cloud_policy_name: str

    @property
    def reason(self) -> Optional[str]:
        if self.status == STATUS_UNSUPPORTED:
            return ("port narrowing of all-traffic/ICMP grants is not "
                    "representable by the CPM; no repair returned")
        return None

    @property
    def removed(self) -> Tuple[RuleEdit, ...]:
        return tuple(e for e in self.edits if e.removed)

    @property
    def narrowed(self) -> Tuple[RuleEdit, ...]:
        return tuple(e for e in self.edits
                     if e.port_narrowed or e.source_restricted)

    def corrective_cpm(self) -> str:
        """The corrective rule set rendered in CPM form (one edit per
        line)."""
        if self.status == STATUS_UNSUPPORTED:
            return "UNSUPPORTED: " + self.reason
        return " | ".join(e.cpm_text() for e in self.edits if e.changed) \
            or "(no edit)"


# ===========================================================================
# The shared MaxSMT tightening core
# ===========================================================================
def _opt_check(opt: "z3.Optimize"):
    """Single seam through which the optimiser call passes; tests force the
    timeout path by substituting this (mirrors smt_pass._check)."""
    return opt.check()


def _is_true(model, var) -> bool:
    val = model[var]
    return val is not None and z3.is_true(val)


def _optimise_tightening(involved: Sequence[CPMRule],
                         forbidden_lo: int, forbidden_hi: int,
                         restricted_srcs: Sequence[frozenset],
                         timeout_ms: int):
    """Solve the minimal tightening so that no kept permit reaches the
    forbidden region. `restricted_srcs[i]` is the legal narrowed source for
    permit i (empty = source restriction infeasible). Returns
    (status, edits, solver_seconds)."""
    opt = z3.Optimize()
    opt.set("timeout", timeout_ms)           # 60 s budget (constraint 5)
    opt.set("priority", "lex")               # minimise the edit set first

    keeps, los, his, restr = {}, {}, {}, {}
    width_terms = []
    for i, c in enumerate(involved):
        k = z3.Bool(f"keep_{i}")
        lo = z3.Int(f"lo_{i}")
        hi = z3.Int(f"hi_{i}")
        rs = z3.Bool(f"restrict_src_{i}")
        keeps[i], los[i], his[i], restr[i] = k, lo, hi, rs
        olo, ohi = c.port_start, c.port_end

        # H1: narrowing only (never widen; preserves least-privilege).
        opt.add(z3.Implies(k, z3.And(lo >= olo, hi <= ohi, lo <= hi)))
        opt.add(z3.Implies(z3.Not(k), z3.And(lo == olo, hi == ohi)))

        feasible_src = len(restricted_srcs[i]) > 0
        if not feasible_src:
            opt.add(z3.Not(rs))

        # H2: a kept rule must be disjoint from the forbidden region in >= 1
        # mutable dimension (port moved off the interval, or source narrowed).
        port_disjoint = z3.Or(hi < forbidden_lo, lo > forbidden_hi)
        opt.add(z3.Implies(k, z3.Or(port_disjoint, rs)))

        opt.add_soft(k, weight=W_KEEP, id="keep")
        opt.add_soft(z3.And(lo == olo, hi == ohi),
                     weight=W_PORT_UNCHANGED, id="port")
        opt.add_soft(z3.Not(rs), weight=W_SRC_UNCHANGED, id="src")
        width_terms.append(z3.If(k, hi - lo, 0))

    if width_terms:
        opt.maximize(z3.Sum(width_terms))

    start = time.perf_counter()
    result = _opt_check(opt)
    elapsed = time.perf_counter() - start

    if result == z3.unknown:
        return STATUS_TIMEOUT, (), elapsed
    if result == z3.unsat:
        return STATUS_UNSAT, (), elapsed

    model = opt.model()
    edits: List[RuleEdit] = []
    for i, c in enumerate(involved):
        keep = _is_true(model, keeps[i])
        nlo = model[los[i]].as_long()
        nhi = model[his[i]].as_long()
        rs = _is_true(model, restr[i])
        # ICMP/ANY have no destination-port dimension in this CPM. Do not
        # construct an invalid CPMRule (or reinterpret it as TCP/UDP).
        # Full-range removal/source-only edits remain representable.
        if (keep and c.protocol in (Protocol.ANY, Protocol.ICMP)
                and (nlo, nhi) != (c.port_start, c.port_end)):
            return STATUS_UNSUPPORTED, (), elapsed
        new_src = restricted_srcs[i] if rs else c.src
        edits.append(RuleEdit(original=c, keep=keep, new_port_start=nlo,
                              new_port_end=nhi, new_src=new_src,
                              source_restricted=rs))
    return STATUS_SYNTHESISED, tuple(edits), elapsed


def _apply_edits(cloud_policy: CPMPolicy,
                 edits: Sequence[RuleEdit]) -> CPMPolicy:
    """Build the repaired cloud policy: mutable rules replaced by their
    repaired form (or dropped); every other rule - unrelated permits and the
    materialised implicit denies - copied verbatim."""
    by_identity = {id(e.original): e for e in edits}
    new_rules: List[CPMRule] = []
    for rule in cloud_policy.rules:
        edit = by_identity.get(id(rule))
        if edit is None:
            new_rules.append(rule)
            continue
        repaired = edit.repaired_rule()
        if repaired is not None:
            new_rules.append(repaired)
    return CPMPolicy(name=cloud_policy.name, domain=cloud_policy.domain,
                     rules=tuple(new_rules))


def _result(status, edits, cloud_policy, seconds, deny) -> RepairResult:
    repaired = _apply_edits(cloud_policy, edits) \
        if status == STATUS_SYNTHESISED else None
    return RepairResult(status, tuple(edits), repaired, seconds, deny,
                        cloud_policy.name)


# ===========================================================================
# Category front-ends
# ===========================================================================
def synthesise_b_repair(onprem_policies: Sequence[CPMPolicy],
                        cloud_policies: Sequence[CPMPolicy],
                        b_finding,
                        timeout_ms: int = TIMEOUT_MS) -> RepairResult:
    """Minimal tightening repair for one Category B finding. The forbidden
    region is the deciding explicit deny's box; the source lever drops cloud
    source blocks overlapping the deny source."""
    if getattr(b_finding, "category", None) != "B":
        raise ValueError("synthesise_b_repair only repairs B findings")
    cloud_ref, deny_ref = b_finding.rules[0], b_finding.rules[-1]
    deny = _find_rule(onprem_policies, deny_ref)
    cloud_rule, cloud_policy = _find_rule_and_policy(cloud_policies, cloud_ref)
    if deny is None or cloud_rule is None or cloud_policy is None:
        raise ValueError("could not locate the finding's rules")

    involved = _involved_permits(cloud_policy, cloud_rule, deny)
    if not involved:
        raise ValueError("no mutable cloud permit overlaps the deny region")
    restricted = [_src_drop_overlapping(c.src, deny.src) for c in involved]
    status, edits, secs = _optimise_tightening(
        involved, deny.port_start, deny.port_end, restricted, timeout_ms)
    return _result(status, edits, cloud_policy, secs, deny)


def synthesise_d_repair(onprem_policies: Sequence[CPMPolicy],
                        cloud_policies: Sequence[CPMPolicy],
                        d_finding,
                        timeout_ms: int = TIMEOUT_MS) -> RepairResult:
    """Minimal tightening repair for one Category D (drift) finding. The
    drifting cloud permit is narrowed to the source the on-prem ACL permits
    for its service, or removed when the ACL permits the service from no
    source. The forbidden port interval is the permit's own range, so the
    repair is by source restriction or removal (never port escape)."""
    if getattr(d_finding, "category", None) != "D":
        raise ValueError("synthesise_d_repair only repairs D findings")
    cloud_ref, deny_ref = d_finding.rules[0], d_finding.rules[-1]
    deny = _find_rule(onprem_policies, deny_ref)
    cloud_rule, cloud_policy = _find_rule_and_policy(cloud_policies, cloud_ref)
    if cloud_rule is None or cloud_policy is None:
        raise ValueError("could not locate the finding's cloud rule")
    if deny is not None and not is_materialised_deny(deny):
        raise ValueError("a D finding must be decided by the implicit deny")

    allowed = _allowed_source(onprem_policies, cloud_rule)
    involved = [cloud_rule]
    restricted = [_src_intersect(cloud_rule.src, allowed)]
    # forbidden interval = the permit's own ports: port narrowing cannot
    # escape it, so the levers are source restriction or removal.
    status, edits, secs = _optimise_tightening(
        involved, cloud_rule.port_start, cloud_rule.port_end, restricted,
        timeout_ms)
    return _result(status, edits, cloud_policy, secs, deny)
