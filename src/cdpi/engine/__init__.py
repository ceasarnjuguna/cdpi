"""Two-pass verification engine (work-plan O2; Chapter 3 architecture).

verify_pair() is the single entry point: it reads exactly two artefacts
from a configuration-pair directory, cisco.cfg and aws_export.json,
translates them through the O1.2 parsers into the Canonical Policy
Model, runs the NetworkX graph candidate pass (graph_pass) and the Z3
confirmation pass (smt_pass), and returns an immutable PairVerdict.

Blinding contract: the engine never opens any other file. Ground-truth
and annotation artefacts that may sit in the same directory are not
read, not globbed and not depended upon, and the sealed evaluation
partition is never enumerated by this package. A test enforces the
contract textually over the package sources.

Timings (RQ2): the two passes are timed separately with
time.perf_counter, and each solver query's time is carried on its
finding, so scaling experiments can disaggregate the graph pass from
the SMT pass.

Classification follows the corpus taxonomy: B permit/deny boundary
(witness denial decided by an explicit on-prem deny), C shadow rule
(unreachable ACL rule), D policy drift (witness denial decided by the
materialised implicit deny, i.e. a coverage gap or CIDR mismatch).
Where one cloud rule yields both a B and a D finding, the engine keeps
the B: the explicit-deny contradiction is the sharper diagnosis, and
the D remainder is typically an artefact of the widened local identity
(see the smt_pass docstring).
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from time import perf_counter
from typing import Dict, List, Optional, Tuple

from cdpi.cpm import Action, CPMRule, Direction
from cdpi.engine.graph_pass import KIND_SHADOW, find_candidates
from cdpi.engine.smt_pass import (Outcome, STATUS_CONFIRMED,
                                  STATUS_UNDECIDED, Witness,
                                  confirm_candidate)
from cdpi.parsers.aws import AwsSgParser
from cdpi.parsers.cisco import CiscoAclParser

__all__ = ["ConflictFinding", "PairVerdict", "UndecidedQuery", "Witness",
           "verify_pair", "verify_policies"]


@dataclass(frozen=True)
class ConflictFinding:
    """One confirmed conflict. For categories B and D `rules` is
    (cloud permit ref, deciding on-prem deny ref) and `witness` is the
    proving packet; for category C `rules` is (*earlier overlapping
    refs, shadowed rule ref) and there is no witness (UNSAT proof)."""
    category: str
    rules: Tuple[str, ...]
    witness: Optional[Witness]
    solver_seconds: float


@dataclass(frozen=True)
class UndecidedQuery:
    """A candidate whose query exhausted the solver budget. It is a
    coverage gap, not a verdict in either direction."""
    kind: str
    rules: Tuple[str, ...]
    solver_seconds: float


@dataclass(frozen=True)
class PairVerdict:
    pair_id: str
    conflict_present: bool
    conflicts: Tuple[ConflictFinding, ...]
    undecided: Tuple[UndecidedQuery, ...]
    graph_candidates: int
    graph_seconds: float
    smt_seconds: float


def _collate(outcomes: List[Outcome]) -> Tuple[ConflictFinding, ...]:
    """Deduplicate confirmed outcomes (several candidates over one cloud
    rule converge on the same deciding deny) and apply the B-over-D
    preference per cloud rule (module docstring). Output is sorted by
    (category, rules) for deterministic reporting."""
    confirmed = [o for o in outcomes if o.status == STATUS_CONFIRMED]
    b_cloud_refs = {o.rules[0] for o in confirmed if o.category == "B"}
    findings: Dict[tuple, ConflictFinding] = {}
    for outcome in confirmed:
        if outcome.category == "D" and outcome.rules[0] in b_cloud_refs:
            continue
        key = (outcome.category, outcome.rules)
        if key not in findings:
            findings[key] = ConflictFinding(outcome.category, outcome.rules,
                                            outcome.witness,
                                            outcome.solver_seconds)
    return tuple(sorted(findings.values(), key=lambda f: (f.category, f.rules)))


def verify_policies(onprem, cloud, pair_id: str = "") -> PairVerdict:
    """Verify a pair already translated into the CPM. This is the engine
    core shared by `verify_pair` (which parses the two artefacts first) and
    by the O3 apply-and-reverify harness (which feeds a patched in-memory
    cloud policy back through the SAME two passes rather than re-emitting
    and re-parsing). Confirmation is delegated wholesale to the graph and
    SMT passes; no verification logic is duplicated here."""
    onprem = list(onprem)
    cloud = list(cloud)

    graph_start = perf_counter()
    candidates = find_candidates(onprem, cloud)
    graph_end = perf_counter()

    permits_by_direction: Dict[Direction, List[CPMRule]] = {}
    for pol in cloud:
        for rule in pol.rules:
            if rule.action is Action.PERMIT:
                permits_by_direction.setdefault(rule.direction, []).append(rule)

    outcomes: List[Outcome] = []
    for cand in candidates:
        union = (() if cand.kind == KIND_SHADOW else
                 tuple(permits_by_direction.get(cand.cloud_rule.direction, ())))
        outcomes.append(confirm_candidate(cand, union))
    smt_end = perf_counter()

    conflicts = _collate(outcomes)
    undecided = tuple(sorted(
        (UndecidedQuery(o.kind, o.rules, o.solver_seconds)
         for o in outcomes if o.status == STATUS_UNDECIDED),
        key=lambda u: (u.kind, u.rules)))
    return PairVerdict(pair_id=pair_id,
                       conflict_present=bool(conflicts),
                       conflicts=conflicts,
                       undecided=undecided,
                       graph_candidates=len(candidates),
                       graph_seconds=graph_end - graph_start,
                       smt_seconds=smt_end - graph_end)


def verify_pair(pair_dir) -> PairVerdict:
    """Verify one configuration pair. Reads ONLY cisco.cfg and
    aws_export.json from `pair_dir` (blinding contract above)."""
    pair_dir = Path(pair_dir)
    cisco_text = (pair_dir / "cisco.cfg").read_text(encoding="utf-8")
    aws_text = (pair_dir / "aws_export.json").read_text(encoding="utf-8")
    onprem = CiscoAclParser(cisco_text).policies()
    cloud = AwsSgParser(json.loads(aws_text)).policies()
    return verify_policies(onprem, cloud, pair_id=pair_dir.name)
