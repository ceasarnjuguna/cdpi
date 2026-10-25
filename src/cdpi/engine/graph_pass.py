"""Graph candidate-detection pass: first pass of the O2 verification engine.

Implements work-plan activity O2 (two-pass verification engine, pass 1)
and realises the proposal's policy-graph construct (Chapter 3): both
halves of a configuration pair are loaded into one NetworkX graph whose
nodes are CPM rules and whose edges record packet-space overlap
relations (CPMRule.overlaps_space). Candidate conflicts are read off
the graph cheaply; the SMT second pass (smt_pass.py) is the formal
authority that confirms or discharges each candidate.

Soundness posture (over-approximation, mirroring cpm.py): pass 1 must
OVER-report. A false candidate costs one discharged solver query; a
missed real conflict is unrecoverable. Three devices secure this:

* Cross-domain candidates are generated against every overlapping
  on-prem DENY rule INCLUDING the materialised implicit deny (a fixed
  design rule: the engines depend on materialised denies). Because the
  implicit deny spans the whole packet space, every cloud permit that a
  same-direction on-prem policy governs yields at least one candidate,
  so coverage gaps (drift) have a candidate too. More specifically, an
  effective deny region is a subset of its raw match space: any cloud
  permit intersecting that region must have a cross-deny edge to that
  exact rule. SMT checks each such rule's own effective region, so the
  full set of deciding-rule identities survives screening, assuming
  unique policy names/rule positions and the CPM overlap semantics.
* A cloud permit with no overlapping on-prem PERMIT at all is also
  flagged as a drift candidate in its own right, giving sharper
  provenance for the missing-permit case.
* Within an ACL, every rule that overlaps any earlier rule of the same
  policy becomes a shadow candidate; the SMT pass decides true
  unreachability against the union of ALL earlier rules.

Domain semantics shape the edge set: shadow
edges exist only inside ordered on-prem policies, where first-match
evaluation makes rule order significant; AWS Security Groups are an
unordered most-permissive union, so no intra-cloud shadow edges are
drawn, and only cloud PERMIT rules take part in cross-domain edges
(SGs are allow-only). Cross-domain edges connect rules of the same
direction only. The materialised on-prem implicit deny is never a
shadow SUBJECT (it is engine-materialised, not an operator rule; its
unreachability would indicate a fully specified ACL, not a
misconfiguration), but it remains a cross-domain candidate target,
which is what guarantees the over-reporting property above.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List, Optional, Sequence, Tuple

import networkx as nx

from cdpi.cpm import Action, CPMPolicy, CPMRule, Direction, Domain

KIND_BOUNDARY = "boundary"   # cloud permit overlapping an on-prem deny
KIND_DRIFT = "drift"         # cloud permit with no on-prem permit overlap
KIND_SHADOW = "shadow"       # ACL rule overlapping an earlier rule

_KIND_RANK = {KIND_BOUNDARY: 0, KIND_DRIFT: 1, KIND_SHADOW: 2}

# Provenance convention shared by both O1.2 parsers: the materialised
# final deny carries this marker in its source_ref.
MATERIALISED_DENY_MARK = "implicit deny"


def is_materialised_deny(rule: CPMRule) -> bool:
    """True for the implicit deny the parsers append (a fixed
    design rule), identified by the parsers' provenance convention."""
    return MATERIALISED_DENY_MARK in rule.source_ref


def _policy_direction(policy: CPMPolicy) -> Direction:
    """An on-prem policy's rules all share the interface-binding
    direction; the materialised deny guarantees at least one rule."""
    return policy.rules[0].direction


def _node_id(policy: CPMPolicy, rule: CPMRule):
    return (policy.domain.value, policy.name, rule.order)


@dataclass(frozen=True)
class Candidate:
    """One candidate conflict emitted by the graph pass.

    kind=boundary: cloud_rule (a cloud permit) overlaps onprem_rule (an
        on-prem deny, possibly the materialised one).
    kind=drift:    cloud_rule has no overlapping permit anywhere in
        onprem_policy; onprem_rule is None. SMT checks the materialised
        deny's effective region (an alias of its boundary candidate).
    kind=shadow:   onprem_rule is the possibly shadowed ACL rule;
        `earlier` holds the earlier rules of the same policy whose
        spaces overlap it; cloud_rule is None.
    """

    kind: str
    onprem_policy: CPMPolicy
    cloud_rule: Optional[CPMRule] = None
    onprem_rule: Optional[CPMRule] = None
    earlier: Tuple[CPMRule, ...] = ()

    def __post_init__(self):
        if self.kind not in _KIND_RANK:
            raise ValueError(f"unknown candidate kind: {self.kind}")
        if self.kind == KIND_SHADOW:
            if (self.onprem_rule is None or self.cloud_rule is not None
                    or not self.earlier):
                raise ValueError("shadow candidates need an ACL subject "
                                 "rule and its earlier overlapping rules")
        elif self.cloud_rule is None:
            raise ValueError("cross-domain candidates need a cloud rule")
        elif self.kind == KIND_BOUNDARY and self.onprem_rule is None:
            raise ValueError("boundary candidates need the overlapping "
                             "on-prem deny rule")

    @property
    def source_refs(self) -> Tuple[str, ...]:
        """Provenance of every rule involved in the candidate."""
        refs: List[str] = []
        if self.cloud_rule is not None:
            refs.append(self.cloud_rule.source_ref)
        refs.extend(r.source_ref for r in self.earlier)
        if self.onprem_rule is not None:
            refs.append(self.onprem_rule.source_ref)
        return tuple(refs)


def build_policy_graph(onprem_policies: Sequence[CPMPolicy],
                       cloud_policies: Sequence[CPMPolicy]) -> nx.DiGraph:
    """Build the pair's policy graph. Nodes are rules (keyed by domain,
    policy name and rule order) carrying the CPMRule and its policy as
    attributes. Edge kinds:

      shadow        earlier ACL rule -> later overlapping ACL rule
      cross-deny    cloud permit -> overlapping same-direction ACL deny
      cross-permit  cloud permit -> overlapping same-direction ACL permit
    """
    graph = nx.DiGraph()
    for pol in list(onprem_policies) + list(cloud_policies):
        for rule in pol.rules:
            graph.add_node(_node_id(pol, rule), rule=rule, policy_obj=pol,
                           policy=pol.name, domain=pol.domain.value)

    for pol in onprem_policies:
        for j, later in enumerate(pol.rules):
            for earlier in pol.rules[:j]:
                if earlier.overlaps_space(later):
                    graph.add_edge(_node_id(pol, earlier),
                                   _node_id(pol, later), kind=KIND_SHADOW)

    for cpol in cloud_policies:
        for crule in cpol.rules:
            if crule.action is not Action.PERMIT:
                continue
            for opol in onprem_policies:
                if _policy_direction(opol) is not crule.direction:
                    continue
                for orule in opol.rules:
                    if crule.overlaps_space(orule):
                        kind = ("cross-deny" if orule.action is Action.DENY
                                else "cross-permit")
                        graph.add_edge(_node_id(cpol, crule),
                                       _node_id(opol, orule), kind=kind)
    return graph


def _candidate_key(cand: Candidate):
    return (cand.onprem_policy.name, _KIND_RANK[cand.kind],
            cand.cloud_rule.source_ref if cand.cloud_rule else "",
            cand.onprem_rule.source_ref if cand.onprem_rule else "")


def find_candidates(onprem_policies: Sequence[CPMPolicy],
                    cloud_policies: Sequence[CPMPolicy],
                    graph: Optional[nx.DiGraph] = None
                    ) -> Tuple[Candidate, ...]:
    """Derive the candidate set from the policy graph, deterministically
    ordered (sorted by policy, kind and provenance)."""
    onprem_policies = tuple(onprem_policies)
    cloud_policies = tuple(cloud_policies)
    if graph is None:
        graph = build_policy_graph(onprem_policies, cloud_policies)

    cands: List[Candidate] = []

    # Cross-domain candidates, read off the cloud permits' out-edges.
    for node in graph.nodes:
        node_data = graph.nodes[node]
        rule = node_data["rule"]
        if (node_data["domain"] != Domain.CLOUD.value
                or rule.action is not Action.PERMIT):
            continue
        denies: dict = {}        # on-prem policy -> overlapping deny rules
        permit_hit = set()       # on-prem policies with a permit overlap
        for _, tgt, edata in graph.out_edges(node, data=True):
            tpol = graph.nodes[tgt]["policy_obj"]
            if edata["kind"] == "cross-deny":
                denies.setdefault(tpol, []).append(graph.nodes[tgt]["rule"])
            elif edata["kind"] == "cross-permit":
                permit_hit.add(tpol)
        # Every direction-matched policy appears in `denies`, because its
        # materialised implicit deny overlaps every cloud permit. That is
        # the over-reporting guarantee (module docstring).
        for opol, drules in denies.items():
            for drule in drules:
                cands.append(Candidate(kind=KIND_BOUNDARY, onprem_policy=opol,
                                       cloud_rule=rule, onprem_rule=drule))
            if opol not in permit_hit:
                cands.append(Candidate(kind=KIND_DRIFT, onprem_policy=opol,
                                       cloud_rule=rule))

    # Shadow candidates, read off the ACL rules' in-edges.
    for opol in onprem_policies:
        for subject in opol.rules:
            if is_materialised_deny(subject):
                continue
            earlier = tuple(sorted(
                (graph.nodes[srcn]["rule"]
                 for srcn, _, edata in graph.in_edges(_node_id(opol, subject),
                                                      data=True)
                 if edata["kind"] == KIND_SHADOW),
                key=lambda r: r.order))
            if earlier:
                cands.append(Candidate(kind=KIND_SHADOW, onprem_policy=opol,
                                       onprem_rule=subject, earlier=earlier))

    return tuple(sorted(cands, key=_candidate_key))
