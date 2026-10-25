import json
from pathlib import Path

import pytest

import reproduce


def test_primary_generator_recovers_committed_native_bytes():
    plan = json.loads((reproduce.ROOT/'workload-plan.json').read_text())['workloads']
    assert len(plan) == 96
    for entry in plan:
        for name, expected in reproduce.generated_bytes(entry).items():
            assert (reproduce.ROOT/'workloads'/entry['id']/name).read_bytes() == expected


def test_inventory_rejects_changed_input(tmp_path, monkeypatch):
    (tmp_path/'input').write_text('changed')
    (tmp_path/'BENCHMARK-SHA256SUMS').write_text('0'*64+'  input\n')
    monkeypatch.setattr(reproduce, 'ROOT', tmp_path)
    with pytest.raises(ValueError, match='inventory mismatch'):
        reproduce.verify()


def test_inventory_rejects_escape(tmp_path, monkeypatch):
    (tmp_path/'BENCHMARK-SHA256SUMS').write_text('0'*64+'  ../outside\n')
    monkeypatch.setattr(reproduce, 'ROOT', tmp_path)
    with pytest.raises(ValueError, match='inventory mismatch'):
        reproduce.verify()
