"""Attempt denominators and original verification completeness are distinct."""
from dataclasses import replace
import csv
import importlib.util
from pathlib import Path

import pytest
import z3

from cdpi.engine import UndecidedQuery, smt_pass
from cdpi.synth.synth_pass import RepairResult
from test_o4_eval import SHAPES, _make_pair


@pytest.fixture(params=['b', 'd'])
def runner(request):
    path = Path(__file__).resolve().parents[1] / 'scripts' / f'synth_spike_{request.param}.py'
    spec = importlib.util.spec_from_file_location('reporting_' + request.param, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return request.param, module


def setup_pair(tmp_path, monkeypatch, runner, shape=None):
    category, module = runner
    pair = _make_pair(tmp_path, category.upper() + '99', *SHAPES[shape or category.upper()])
    monkeypatch.setattr(module, f'find_dev_{category}_pairs', lambda root: [pair])
    return pair, tmp_path / 'fresh-results' / 'attempts.csv'


def test_unsupported_remains_an_unsuccessful_attempt(tmp_path, monkeypatch, runner):
    category, module = runner
    pair, out = setup_pair(tmp_path, monkeypatch, runner)
    _, cloud, _ = module._load_policies(pair)
    monkeypatch.setattr(module, f'synthesise_{category}_repair',
                        lambda *args: RepairResult('unsupported', (), None, 0., None, cloud[0].name))
    summary = module.run(tmp_path, out, output_fn=lambda text: None)
    assert summary['eligible_findings'] == summary['attempted'] == summary['findings'] == 1
    assert summary['unsupported'] == 1 and summary['resolved'] == 0 and summary['rate'] == 0
    row = list(csv.DictReader(out.open()))[0]
    assert row['synth_status'] == 'unsupported' and row['failure_tag'] == 'semantic'
    assert row['attempted'] == row['eligible_finding'] == 'True'


def test_unknown_original_is_inconclusive_not_no_target(tmp_path, monkeypatch, runner):
    category, module = runner
    _, out = setup_pair(tmp_path, monkeypatch, runner)
    monkeypatch.setattr(smt_pass, '_check', lambda solver: z3.unknown)
    summary = module.run(tmp_path, out, output_fn=lambda text: None)
    assert summary['attempted'] == summary['eligible_findings'] == 0
    assert summary['inconclusive_evaluations'] == 1 and not summary['evaluation_conclusive']
    rows = list(csv.DictReader(out.open()))
    assert len(rows) == 1 and rows[0]['synth_status'] == 'verification-inconclusive'
    assert rows[0]['failure_tag'] == 'timeout' and rows[0]['attempted'] == 'False'
    assert rows[0]['original_verification_status'] == 'inconclusive'
    assert int(rows[0]['original_undecided']) > 0


def test_confirmed_targets_survive_partial_original_verification(tmp_path, monkeypatch, runner):
    _, module = runner
    pair, out = setup_pair(tmp_path, monkeypatch, runner)
    onprem, cloud, _ = module._load_policies(pair)
    original = module.verify_policies(onprem, cloud)
    partial = replace(original, undecided=(UndecidedQuery('shadow', ('other',), 0.),))
    monkeypatch.setattr(module, 'verify_policies', lambda *args: partial)
    summary = module.run(tmp_path, out, output_fn=lambda text: None)
    assert summary['inconclusive_evaluations'] == 1 and not summary['evaluation_conclusive']
    assert summary['eligible_findings'] == summary['attempted'] == 1
    rows = list(csv.DictReader(out.open()))
    assert len(rows) == 2 and sum(row['attempted'] == 'True' for row in rows) == 1
    assert all(row['original_verification_status'] == 'inconclusive' for row in rows)


def test_conclusive_no_target_is_not_an_attempt(tmp_path, monkeypatch, runner):
    category, module = runner
    _, out = setup_pair(tmp_path, monkeypatch, runner, shape='A')
    summary = module.run(tmp_path, out, output_fn=lambda text: None)
    assert summary['evaluation_conclusive'] and summary['inconclusive_evaluations'] == 0
    assert summary['eligible_findings'] == summary['attempted'] == 0
    row = list(csv.DictReader(out.open()))[0]
    assert row['synth_status'] == f'no-{category}-finding' and row['attempted'] == 'False'
