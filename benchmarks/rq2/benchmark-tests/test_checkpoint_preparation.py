import sys

import pytest

import campaign
import checkpoint


def test_checkpoint_is_exactly_the_requested_sizes_seed_and_architectures():
    chosen, protocol = checkpoint.selection()
    assert len(chosen) == 16
    assert {e['seed'] for e in chosen} == {6892}
    assert {e['size_per_domain'] for e in chosen} == {50, 100}
    assert campaign.ARCHITECTURES == ('two_pass', 'smt_only')
    assert protocol['process_deadline_seconds'] == 120
    assert protocol['campaign_deadline_seconds'] == 14400
    assert protocol['timed_runs_per_architecture'] == 10
    assert protocol['warmups_per_architecture'] == 1
    assert not protocol['execution_authorised']


def test_prepared_checkpoint_cannot_execute_without_authorisation(tmp_path, monkeypatch):
    output = tmp_path / 'must-not-exist'
    monkeypatch.setattr(sys, 'argv', ['checkpoint.py', 'run', '--out', str(output)])
    monkeypatch.setattr(campaign, 'run_process', lambda *a, **k: pytest.fail('checkpoint execution occurred'))
    with pytest.raises(PermissionError, match='authorisation'):
        checkpoint.main()
    assert not output.exists()
