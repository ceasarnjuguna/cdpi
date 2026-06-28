"""Synthesis SPIKE: Category C (shadow) repair (work-plan activity O3,
de-risking pass).

A shadow is NOT a cross-domain conflict; it is an intra-ACL ordering defect
- an unreachable rule under first-match-wins. So "repair" here means
resolving the unreachable rule WITHIN the ordered ACL, and "resolved" has a
different, witness-free meaning from B and D (there is no cross-domain
witness packet).

Repair move (deterministic, then solver-certified)
--------------------------------------------------
For the shadowed subject r, covered by earlier overlapping rules:

* r is a DENY masked by an earlier PERMIT (the corpus shape: an exception
  the operator wrote but placed too late) -> REORDER r to fire, i.e. move it
  immediately before its earliest covering rule. Making a deny fire can only
  REMOVE permits, never add them, so it is security-preserving.
* r is a DENY whose covers are all DENY (a redundant/duplicate deny) ->
  REMOVE r (reordering a duplicate would merely shadow the other copy).
* r is a PERMIT -> REMOVE r. Reordering a masked permit to fire would PERMIT
  traffic the original effectively denied, which the security rule forbids;
  removal preserves the original effective policy exactly. (A redundant
  permit is likewise simply removed.)

Security-preserving rule (NON-NEGOTIABLE)
-----------------------------------------
The repair must never permit traffic the original ACL effectively denied.
This is certified, not assumed: Z3 checks that the patched ACL's effective
permit set is a SUBSET of the original's (the existing smt_pass first-match
encoding is reused). A move that fails the check is rejected. 60-second
budget (CLAUDE.md constraint 5).

What "resolved" means for a shadow (see reverify.reverify_shadow)
-----------------------------------------------------------------
Re-running the existing engine on the patched ACL must show: (1) the subject
is no longer reported shadowed (it is reachable, or removed); (2) no NEW
shadow is introduced; and (3) the security invariant above holds. A reorder
that makes a masked deny fire may EXPOSE a latent cross-domain conflict that
the shadow was hiding (e.g. the cloud still permits the now-denied port);
this is reported separately as a revealed conflict, not counted as a
resolution failure, because the shadow itself has been correctly and
securely repaired.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import List, Optional, Sequence

import z3

from cdpi.cpm import Action, CPMPolicy, CPMRule
from cdpi.engine.smt_pass import _effective_permit, _packet

TIMEOUT_MS = 60_000          # CLAUDE.md constraint 5

STATUS_SYNTHESISED = "synthesised"
STATUS_INSECURE = "insecure"     # the move would grow the permit set (rejected)
STATUS_TIMEOUT = "timeout"

MOVE_REORDER = "reorder"
MOVE_REMOVE = "remove"


@dataclass(frozen=True)
class ShadowRepairResult:
    status: str                              # synthesised | insecure | timeout
    move: Optional[str]                      # reorder | remove
    repaired_onprem_policy: Optional[CPMPolicy]
    policy_name: str
    subject_ref: str
    solver_seconds: float
    security_ok: bool                        # permits did not grow (Z3)

    def corrective_cpm(self) -> str:
        if self.status != STATUS_SYNTHESISED:
            return "(no repair)"
        if self.move == MOVE_REMOVE:
            return f"REMOVE {self.subject_ref}"
        order = [f"{r.order}:{r.action.value}/{r.protocol.value}"
                 f"[{r.port_start},{r.port_end}]"
                 for r in self.repaired_onprem_policy.rules]
        return f"REORDER {self.subject_ref} -> new order " + " ".join(order)


# ===========================================================================
# Locating rules and building the candidate patched ACL
# ===========================================================================
def _find_rule_and_policy(policies: Sequence[CPMPolicy], ref: str):
    for pol in policies:
        for rule in pol.rules:
            if rule.source_ref == ref:
                return rule, pol
    return None, None


def _with_order(rule: CPMRule, order: int) -> CPMRule:
    """Clone a rule at a new list position. The parsers keep order == list
    position, an invariant both engine passes rely on, so a reorder must
    renumber every rule to preserve it."""
    return CPMRule(src=rule.src, dst=rule.dst, protocol=rule.protocol,
                   port_start=rule.port_start, port_end=rule.port_end,
                   action=rule.action, direction=rule.direction,
                   domain=rule.domain, order=order, source_ref=rule.source_ref)


def _renumber(rules: Sequence[CPMRule]) -> tuple:
    return tuple(_with_order(r, i) for i, r in enumerate(rules))


def _remove_subject(policy: CPMPolicy, subject: CPMRule) -> CPMPolicy:
    seq = [r for r in policy.rules if r.source_ref != subject.source_ref]
    return CPMPolicy(policy.name, policy.domain, _renumber(seq))


def _reorder_subject(policy: CPMPolicy, subject: CPMRule,
                     covers: Sequence[CPMRule]) -> CPMPolicy:
    """Move the subject to immediately before its earliest covering rule."""
    cover_refs = {c.source_ref for c in covers}
    seq = [r for r in policy.rules if r.source_ref != subject.source_ref]
    insert_at = next((i for i, r in enumerate(seq)
                      if r.source_ref in cover_refs), 0)
    seq.insert(insert_at, subject)
    return CPMPolicy(policy.name, policy.domain, _renumber(seq))


def _decide_move(subject: CPMRule, covers: Sequence[CPMRule]) -> str:
    if subject.action is Action.DENY and any(
            c.action is Action.PERMIT for c in covers):
        return MOVE_REORDER            # masked exception: make it fire
    return MOVE_REMOVE                 # redundant, or a masked permit


# ===========================================================================
# Security certification: the patched ACL must not grow the permit set
# ===========================================================================
def _sec_check(solver: z3.Solver):
    """Seam for the security solver call; tests force the timeout path."""
    return solver.check()


def _permits_grow(original: CPMPolicy, patched: CPMPolicy, timeout_ms: int):
    """Returns (grows, undecided, seconds). `grows` is True iff there is a
    packet the patched ACL permits that the original denied (a security
    violation). Reuses the engine's first-match permit encoding."""
    src, dst, proto, port, domain = _packet()
    solver = z3.Solver()
    solver.set("timeout", timeout_ms)
    solver.add(domain)
    solver.add(_effective_permit(patched, src, dst, proto, port))
    solver.add(z3.Not(_effective_permit(original, src, dst, proto, port)))
    start = time.perf_counter()
    result = _sec_check(solver)
    elapsed = time.perf_counter() - start
    if result == z3.unknown:
        return None, True, elapsed
    return result == z3.sat, False, elapsed


def synthesise_c_repair(onprem_policies: Sequence[CPMPolicy],
                        c_finding,
                        timeout_ms: int = TIMEOUT_MS) -> ShadowRepairResult:
    """Resolve one Category C (shadow) finding by reordering or removing the
    unreachable rule, certified security-preserving by Z3."""
    if getattr(c_finding, "category", None) != "C":
        raise ValueError("synthesise_c_repair only repairs C findings")
    subject_ref = c_finding.rules[-1]
    cover_refs = c_finding.rules[:-1]
    subject, policy = _find_rule_and_policy(onprem_policies, subject_ref)
    if subject is None or policy is None:
        raise ValueError("could not locate the shadowed subject")
    covers = [r for r in policy.rules if r.source_ref in set(cover_refs)]

    move = _decide_move(subject, covers)
    patched = (_reorder_subject(policy, subject, covers) if move == MOVE_REORDER
               else _remove_subject(policy, subject))

    grows, undecided, seconds = _permits_grow(policy, patched, timeout_ms)
    if undecided:
        return ShadowRepairResult(STATUS_TIMEOUT, move, None, policy.name,
                                  subject_ref, seconds, False)
    if grows:                        # would permit denied traffic: reject
        return ShadowRepairResult(STATUS_INSECURE, move, None, policy.name,
                                  subject_ref, seconds, False)
    return ShadowRepairResult(STATUS_SYNTHESISED, move, patched, policy.name,
                              subject_ref, seconds, True)
