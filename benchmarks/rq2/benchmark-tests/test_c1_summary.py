"""C1: independent objective checks and unavailable equivalence are distinct."""
import hashlib
import json

import pytest

import campaign


CASES = [
    ('baseline_timeout', 'ok', 'process_timeout', True, True, True, None, None),
    ('baseline_unknown', 'ok', 'undecided', True, True, True, None, None),
    ('baseline_not_run', 'ok', 'not_run_campaign_deadline', True, True, True, None, None),
    ('baseline_missing', 'ok', None, True, True, True, None, None),
    ('agree', 'ok', 'ok', True, True, True, True, True),
    ('different', 'ok', 'ok', True, True, True, False, False),
    ('two_pass_timeout', 'process_timeout', 'ok', None, None, False, None, False),
    ('two_pass_error', 'error', 'ok', None, None, False, None, False),
    ('two_pass_unknown', 'undecided', 'ok', True, False, False, None, False),
    ('two_pass_slow', 'ok', 'ok', False, True, False, True, False),
    ('two_pass_semantic_failure', 'semantic_mismatch', 'ok', True, True, False, False, False),
]


def fixture_records(case):
    name, left_status, right_status, *_ = case
    entry = {'id': 'n050-fixture', 'size_per_domain': 50, 'density': 'sparse',
             'scenario': 'boundary', 'seed': 6892}
    protocol = {'warmups_per_architecture': 1, 'timed_runs_per_architecture': 10}
    records = []
    for phase, count in [('warmup', 1), ('timed', 10)]:
        for repeat in range(count):
            for architecture, status in [('two_pass', left_status), ('smt_only', right_status)]:
                if status is None:
                    continue
                record = {'workload': entry['id'], 'architecture': architecture,
                          'phase': phase, 'repetition': repeat, 'status': status,
                          'censored': status.startswith('not_run') or status == 'process_timeout'}
                if status in ('ok', 'undecided', 'semantic_mismatch'):
                    record.update(wall_seconds=5.0 if name == 'two_pass_slow' and architecture == 'two_pass' else 1.0,
                                  verification_seconds=.5, witness_errors=[],
                                  finding_signatures=[['B', ['cloud', 'other' if name == 'different' and architecture == 'smt_only' else 'deny']]])
                records.append(record)
    return [entry], records, protocol


@pytest.mark.parametrize('case', CASES, ids=[case[0] for case in CASES])
def test_summary_tri_state_from_raw_records(case, tmp_path, monkeypatch):
    name, _, _, performance, conclusive, own, agreement, objective = case
    plan, records, protocol = fixture_records(case)
    raw = tmp_path / 'raw'; raw.mkdir()
    (raw / 'execution-plan.json').write_text(json.dumps({'workloads': plan, 'protocol': protocol}))
    for index, record in enumerate(records):
        (raw / f'record-{index:05d}.json').write_text(json.dumps(record))
    before = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in raw.iterdir()}
    monkeypatch.setattr(campaign, 'run_process', lambda *a, **k: pytest.fail('summary executed a process'))
    summaries = campaign.regenerate_summary(raw, tmp_path / 'regenerated')
    left = next(s for s in summaries if s['architecture'] == 'two_pass')
    assert left['performance_met'] is performance
    assert left['verification_conclusive'] is conclusive
    assert left['architecture_objective_met'] is own
    assert left['architecture_agreement'] is agreement
    assert left['objective_met'] is objective
    assert all(s['architecture_agreement'] is agreement for s in summaries)
    comparisons = json.loads((tmp_path / 'regenerated/comparisons.json').read_text())
    if name.startswith('baseline_'):
        assert all(c['findings_match'] is None and not c['conclusive'] for c in comparisons)
    assert before == {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in raw.iterdir()}


@pytest.mark.parametrize('left,right', [({}, {}),
    ({'status': 'undecided', 'finding_signatures': []}, {'status': 'undecided', 'finding_signatures': []}),
    ({'status': 'ok', 'finding_signatures': []}, {'status': 'process_timeout'}),
    ({'status': 'ok'}, {'status': 'ok'})])
def test_unavailable_results_never_establish_equivalence(left, right):
    compared = campaign.comparison(left, right)
    assert compared['findings_match'] is None
    assert not compared['conclusive'] and not compared['semantic_mismatch']
    assert compared['witnesses_valid'] is None


def test_warmup_semantic_mismatch_is_not_lost_when_timed_runs_are_missing():
    plan, records, protocol = fixture_records(CASES[5])
    records = [record for record in records if record['phase'] == 'warmup']
    summaries, _ = campaign.summarise_records(plan, records, protocol)
    assert all(s['architecture_agreement'] is False and s['objective_met'] is False for s in summaries)
