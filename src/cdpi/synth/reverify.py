"""Apply-and-reverify harness for the Category B synthesis spike
(work-plan activity O3, de-risking pass).

Closes the synthesis loop with the proposal's regression check (Chapter 3,
O3 activity 3): a repair is only credible if the EXISTING verification
engine, re-run on the patched model, agrees the conflict is gone and that
nothing new broke. This module therefore performs no conflict reasoning of
its own - it patches the offending domain's CPM with the synthesised edits
and feeds the result straight back through `cdpi.engine.verify_policies`
(the same graph pass + SMT pass that flagged the conflict). There is no
parallel checker.

"Resolved" (per the task brief) requires all of:
  * the target conflict is gone - no cross-domain finding still decided by
    the same on-prem deny rule survives; and
  * no new conflict is introduced - the patched verdict's findings are a
    subset of the original's; and
  * no post-repair verification query remains undecided.

For both repair paths, target_conflict_gone / shadow_gone assert removal
only when the entire patched verdict is conclusive. False can therefore
mean unproved rather than still present. Inconclusive verification uses
TAG_TIMEOUT for taxonomy compatibility; Z3 UNKNOWN need not mean a timeout.

Findings are keyed by (category, on-prem rule ref): the on-prem side is
never touched by a cloud-side repair, so that key is stable even when a
narrowed cloud rule's own provenance string changes. Keying on the cloud
ref would falsely read a persisting conflict as "gone" the moment the rule
is renamed by narrowing.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional, Sequence, Tuple

from cdpi.cpm import CPMPolicy
from cdpi.engine import PairVerdict, verify_policies
from cdpi.synth.synth_pass import (RepairResult, STATUS_SYNTHESISED,
                                   STATUS_TIMEOUT, STATUS_UNSAT)
from cdpi.synth.shadow_pass import (ShadowRepairResult,
                                    STATUS_SYNTHESISED as SHADOW_SYNTHESISED,
                                    STATUS_TIMEOUT as SHADOW_TIMEOUT)

# Four-type failure taxonomy (proposal RQ3).
TAG_PARSER = "parser"
TAG_SEMANTIC = "semantic"
TAG_REGRESSION = "regression"
TAG_TIMEOUT = "timeout"


def _conflict_key(finding) -> Tuple[str, str]:
    """(category, on-prem rule ref). The last ref in every finding is the
    on-prem rule: the deciding deny for B/D, the shadowed subject for C -
    all on the side a cloud repair never alters."""
    return (finding.category, finding.rules[-1])


@dataclass(frozen=True)
class ReverifyOutcome:
    resolved: bool
    target_conflict_gone: bool
    new_conflicts: Tuple[Tuple[str, str], ...]
    patched_verdict: PairVerdict
    failure_tag: Optional[str]            # set when not resolved


def apply_repair(cloud_policies: Sequence[CPMPolicy],
                 repair: RepairResult) -> List[CPMPolicy]:
    """Return the cloud policy list with the offending group replaced by its
    repaired form; other groups are untouched."""
    if repair.repaired_cloud_policy is None:
        return list(cloud_policies)
    patched = []
    for pol in cloud_policies:
        if pol.name == repair.cloud_policy_name:
            patched.append(repair.repaired_cloud_policy)
        else:
            patched.append(pol)
    return patched


def reverify(onprem_policies: Sequence[CPMPolicy],
             cloud_policies: Sequence[CPMPolicy],
             repair: RepairResult,
             b_finding,
             original_verdict: PairVerdict,
             pair_id: str = "") -> ReverifyOutcome:
    """Apply `repair` and re-run the engine. The synthesis failure tags
    (timeout / unsat-as-semantic) are surfaced without re-running; an
    inconclusive verification is tagged timeout, and a conclusive applied
    repair that fails to resolve is tagged a regression."""
    if repair.status == STATUS_TIMEOUT:
        return ReverifyOutcome(False, False, (), original_verdict, TAG_TIMEOUT)
    if repair.status != STATUS_SYNTHESISED:
        # unsat: the formulation admitted no repair -> a semantic failure
        return ReverifyOutcome(False, False, (), original_verdict, TAG_SEMANTIC)

    patched_cloud = apply_repair(cloud_policies, repair)
    patched = verify_policies(onprem_policies, patched_cloud, pair_id=pair_id)

    original_keys = {_conflict_key(f) for f in original_verdict.conflicts}
    patched_keys = {_conflict_key(f) for f in patched.conflicts}
    target_key = _conflict_key(b_finding)

    target_gone = not patched.undecided and target_key not in patched_keys
    new_conflicts = tuple(sorted(patched_keys - original_keys))
    resolved = target_gone and not new_conflicts
    tag = (TAG_TIMEOUT if patched.undecided else
           None if resolved else TAG_REGRESSION)
    return ReverifyOutcome(resolved, target_gone, new_conflicts, patched, tag)


# ===========================================================================
# Category C (shadow): a different resolution criterion (no cross-domain
# witness). Resolved = the subject is no longer shadowed, no NEW shadow is
# introduced, and the repair did not grow the effective permit set. A
# reorder that makes a masked deny fire may EXPOSE a cross-domain conflict
# the shadow was hiding; that is reported, not counted as a failure.
# ===========================================================================
@dataclass(frozen=True)
class ShadowReverifyOutcome:
    resolved: bool
    shadow_gone: bool
    new_shadows: Tuple[str, ...]
    revealed_conflicts: Tuple[Tuple[str, str], ...]
    security_ok: bool
    patched_verdict: PairVerdict
    failure_tag: Optional[str]


def reverify_shadow(onprem_policies: Sequence[CPMPolicy],
                    cloud_policies: Sequence[CPMPolicy],
                    repair: ShadowRepairResult,
                    c_finding,
                    original_verdict: PairVerdict,
                    pair_id: str = "") -> ShadowReverifyOutcome:
    """Apply a shadow repair to the on-prem ACL and re-run the engine."""
    if repair.status == SHADOW_TIMEOUT:
        return ShadowReverifyOutcome(False, False, (), (), False,
                                     original_verdict, TAG_TIMEOUT)
    if repair.status != SHADOW_SYNTHESISED or not repair.security_ok:
        # rejected as insecure (would grow permits) -> a semantic failure
        return ShadowReverifyOutcome(False, False, (), (), repair.security_ok,
                                     original_verdict, TAG_SEMANTIC)

    patched_onprem = [repair.repaired_onprem_policy
                      if p.name == repair.policy_name else p
                      for p in onprem_policies]
    patched = verify_policies(patched_onprem, cloud_policies, pair_id=pair_id)

    subject_ref = c_finding.rules[-1]
    orig_shadows = {f.rules[-1] for f in original_verdict.conflicts
                    if f.category == "C"}
    patched_shadows = {f.rules[-1] for f in patched.conflicts
                       if f.category == "C"}
    shadow_gone = not patched.undecided and subject_ref not in patched_shadows
    new_shadows = tuple(sorted(patched_shadows - orig_shadows))

    orig_x = {_conflict_key(f) for f in original_verdict.conflicts
              if f.category in ("B", "D")}
    patched_x = {_conflict_key(f) for f in patched.conflicts
                 if f.category in ("B", "D")}
    revealed = tuple(sorted(patched_x - orig_x))

    resolved = shadow_gone and not new_shadows and repair.security_ok
    tag = (TAG_TIMEOUT if patched.undecided else
           None if resolved else TAG_REGRESSION)
    return ShadowReverifyOutcome(resolved, shadow_gone, new_shadows, revealed,
                                 repair.security_ok, patched, tag)
