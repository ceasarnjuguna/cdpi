"""Unscreened obligation baseline and observations around unchanged CDPI code."""
from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass, replace
import ipaddress
import json
from pathlib import Path
from time import perf_counter

import cdpi.engine as engine
from cdpi.engine import smt_pass
from cdpi.cpm import Action, Direction, Protocol
from cdpi.parsers.aws import AwsSgParser
from cdpi.parsers.cisco import CiscoAclParser

REPO = Path(__file__).resolve().parents[2]
ROOT = Path(__file__).resolve().parent


def materialised(rule):
    return 'implicit deny' in rule.source_ref


def load_pair(path):
    path = Path(path).resolve()
    if 'heldout' in (part.lower() for part in path.parts):
        raise PermissionError('sealed partition prohibited')
    if not (path.is_relative_to(REPO / 'corpus' / 'dev') or path.is_relative_to(ROOT)):
        raise PermissionError('only development or external experimental inputs allowed')
    onprem = CiscoAclParser((path / 'cisco.cfg').read_text()).policies()
    cloud = AwsSgParser(json.loads((path / 'aws_export.json').read_text())).policies()
    return onprem, cloud


@dataclass(frozen=True)
class Obligation:
    """Duck-typed SMT input; no graph construction or screening predicate."""
    kind: str
    onprem_policy: object
    cloud_rule: object = None
    onprem_rule: object = None
    earlier: tuple = ()

    @property
    def source_refs(self):
        if self.kind == 'shadow':
            return (self.onprem_rule.source_ref,)
        return ((self.cloud_rule.source_ref,) if self.onprem_rule is None else
                (self.cloud_rule.source_ref, self.onprem_rule.source_ref))


def enumerate_obligations(onprem, cloud):
    obligations = []
    for policy in onprem:
        direction = policy.rules[0].direction
        for cpol in cloud:
            for crule in cpol.rules:
                if crule.action is not Action.PERMIT or crule.direction != direction:
                    continue
                for deny in policy.rules:
                    if deny.action is Action.DENY:
                        obligations.append(Obligation('boundary', policy, crule, deny))
        # Include first rules and disjoint predecessors: Z3 discharges them.
        for subject in policy.rules:
            if not materialised(subject):
                obligations.append(Obligation('shadow', policy, onprem_rule=subject))
    return tuple(sorted(obligations, key=lambda item: (
        item.onprem_policy.name, 2 if item.kind == 'shadow' else 0,
        item.cloud_rule.source_ref if item.cloud_rule else '',
        item.onprem_rule.source_ref)))


def normalize_shadow(outcome, obligation):
    """After Z3 decides, reconstruct reporting provenance; never screen a query."""
    if obligation.kind != 'shadow' or outcome.status == 'discharged':
        return outcome
    subject = obligation.onprem_rule
    refs = tuple(rule.source_ref for rule in obligation.onprem_policy.rules
                 if rule.order < subject.order and rule.overlaps_space(subject))
    return replace(outcome, rules=refs + (subject.source_ref,))


def baseline(onprem, cloud, pair_id=''):
    started = perf_counter()
    onprem, cloud = list(onprem), list(cloud)
    if not onprem or not cloud or any(not p.rules for p in onprem + cloud):
        raise ValueError('verification requires nonempty on-prem and cloud policies')
    uncompared = engine._uncompared_cloud_permit_count(onprem, cloud)
    obligations = enumerate_obligations(onprem, cloud)
    enumerated = perf_counter()
    union = {}
    for policy in cloud:
        for rule in policy.rules:
            if rule.action is Action.PERMIT:
                union.setdefault(rule.direction, []).append(rule)
    outcomes = []
    # One fresh production encoding per baseline verification too.
    encoding = smt_pass.EncodingContext()
    for obligation in obligations:
        permits = () if obligation.kind == 'shadow' else tuple(union[obligation.cloud_rule.direction])
        outcome = smt_pass.confirm_candidate(obligation, permits, encoding=encoding)
        outcomes.append(normalize_shadow(outcome, obligation))
    smt_ended = perf_counter()
    conflicts = engine._collate(outcomes)
    undecided = tuple(sorted((engine.UndecidedQuery(o.kind, o.rules, o.solver_seconds)
                             for o in outcomes if o.status == 'undecided'),
                            key=lambda item: (item.kind, item.rules)))
    verdict = engine.PairVerdict(pair_id, bool(conflicts), conflicts, undecided,
                                 len(obligations), 0.0, smt_ended - enumerated,
                                 uncompared_cloud_permits=uncompared)
    return verdict, enumerated - started


@contextmanager
def observe_checks():
    """Pass-through observation only; restore the seam even on exceptions."""
    original = smt_pass._check
    trace = []
    def check(solver):
        start = perf_counter()
        result = original(solver)
        elapsed = perf_counter() - start
        trace.append({'result': str(result), 'solver_check_seconds': elapsed,
                      'reason_unknown': solver.reason_unknown() if str(result) == 'unknown' else None})
        return result
    smt_pass._check = check
    try:
        yield trace
    finally:
        smt_pass._check = original


def execute(path, architecture):
    # Both measurement boundaries include disk input, JSON parsing and CPM translation.
    with observe_checks() as trace:
        started = perf_counter()
        onprem, cloud = load_pair(path)
        parsed = perf_counter()
        if architecture == 'two_pass':
            verdict = engine.verify_policies(onprem, cloud, Path(path).name)
            enumeration_seconds = 0.0
        elif architecture == 'smt_only':
            verdict, enumeration_seconds = baseline(onprem, cloud, Path(path).name)
        else:
            raise ValueError(architecture)
        stopped = perf_counter()
    if len(trace) != verdict.graph_candidates:
        raise AssertionError('one solver check per obligation invariant failed')
    return {'architecture': architecture, 'wall_seconds': stopped - started,
            'parse_seconds': parsed - started, 'verification_seconds': stopped - parsed,
            'graph_seconds': verdict.graph_seconds,
            'enumeration_seconds': enumeration_seconds, 'smt_seconds': verdict.smt_seconds,
            'solver_check_seconds': sum(item['solver_check_seconds'] for item in trace),
            'encoding_and_orchestration_seconds': max(0.0, verdict.smt_seconds - sum(item['solver_check_seconds'] for item in trace)),
            'candidate_checks': verdict.graph_candidates, 'z3_queries': len(trace),
            'solver_results': dict(Counter(item['result'] for item in trace)),
            'solver_trace': trace, 'verdict': verdict,
            'onprem_explicit_rules': sum(not materialised(rule) for p in onprem for rule in p.rules),
            'cloud_written_entries': sum(not materialised(rule) for p in cloud for rule in p.rules),
            'onprem_cpm_rules': sum(len(p.rules) for p in onprem),
            'cloud_cpm_rules': sum(len(p.rules) for p in cloud),
            'witness_errors': witness_errors(verdict, onprem, cloud)}


def matches(rule, witness):
    return (rule.protocol in (Protocol.ANY, Protocol(witness.protocol))
            and rule.port_start <= witness.port <= rule.port_end
            and any(ipaddress.ip_address(witness.src_ip) in net for net in rule.src)
            and any(ipaddress.ip_address(witness.dst_ip) in net for net in rule.dst))


def witness_errors(verdict, onprem, cloud):
    """Concrete cross-check independent of the symbolic packet encoder."""
    all_cloud = {rule.source_ref: rule for policy in cloud for rule in policy.rules}
    errors = []
    for finding in verdict.conflicts:
        if finding.category == 'C':
            if finding.witness is not None:
                errors.append('shadow finding unexpectedly has witness')
            continue
        witness = finding.witness
        if witness is None:
            errors.append('cross-domain finding lacks witness')
            continue
        crule = all_cloud.get(finding.rules[0])
        if crule is None or crule.action is not Action.PERMIT or not matches(crule, witness):
            errors.append(f'cloud witness invalid: {finding.rules}')
            continue
        deciding = None
        for policy in onprem:
            if policy.rules[0].direction != crule.direction:
                continue
            if any(rule.source_ref == finding.rules[-1] for rule in policy.rules):
                deciding = next((rule for rule in policy.rules if matches(rule, witness)), None)
                # Check the same estate assumption when the cloud local side was widened.
                local = crule.dst if crule.direction is Direction.INGRESS else crule.src
                if local == frozenset({ipaddress.ip_network('0.0.0.0/0')}):
                    estate = [net for rule in policy.rules if not materialised(rule)
                              for net in (rule.dst if crule.direction is Direction.INGRESS else rule.src)]
                    if estate and all(net.prefixlen for net in estate):
                        address = ipaddress.ip_address(witness.dst_ip if crule.direction is Direction.INGRESS else witness.src_ip)
                        if not any(address in net for net in estate):
                            errors.append('witness outside scoped estate')
                break
        expected = 'D' if deciding is not None and materialised(deciding) else 'B'
        if deciding is None or deciding.action is not Action.DENY or deciding.source_ref != finding.rules[-1] or expected != finding.category:
            errors.append(f'ACL witness/classification invalid: {finding.rules}')
    return errors


def finding_signatures(verdict):
    return sorted((finding.category, finding.rules) for finding in verdict.conflicts)


def compare(left, right):
    lv, rv = left['verdict'], right['verdict']
    return {'findings_match': finding_signatures(lv) == finding_signatures(rv),
            'categories_match': sorted({f.category for f in lv.conflicts}) == sorted({f.category for f in rv.conflicts}),
            'left_undecided': len(lv.undecided), 'right_undecided': len(rv.undecided),
            'conclusive': not lv.undecided and not rv.undecided,
            'witnesses_valid': not left['witness_errors'] and not right['witness_errors'],
            'exact_witness_equality_required': False}
