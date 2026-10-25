"""The manual-fix oracle must require conclusive patched verification."""
import json

import pytest
import z3

from cdpi.engine import smt_pass, verify_policies
from cdpi.eval import rq4
from cdpi.parsers.aws import AwsSgParser
from cdpi.parsers.cisco import CiscoAclParser
from test_o4_eval import SHAPES, _make_pair


def policies(tmp_path, category):
    pair = _make_pair(tmp_path, category + '01', *SHAPES[category])
    return (CiscoAclParser((pair / 'cisco.cfg').read_text()).policies(),
            AwsSgParser(json.loads((pair / 'aws_export.json').read_text())).policies())


@pytest.mark.parametrize('category', ['B', 'C', 'D'])
def test_unknown_noop_fix_is_never_resolved(tmp_path, monkeypatch, category):
    onprem, cloud = policies(tmp_path, category)
    original = verify_policies(onprem, cloud)
    control = rq4.judge_policies('fixture', category, onprem, cloud,
                                 onprem, cloud, verdict_o=original)
    assert control.resolved is False
    monkeypatch.setattr(smt_pass, '_check', lambda solver: z3.unknown)
    result = rq4.judge_policies('fixture', category, onprem, cloud,
                                onprem, cloud, verdict_o=original)
    assert result.target_before > 0 and result.target_remaining == 0
    assert result.resolved is False
    assert 'post-repair verification inconclusive' in result.note


def test_unknown_original_is_not_evidence_of_no_target(tmp_path, monkeypatch):
    onprem, cloud = policies(tmp_path, 'B')
    monkeypatch.setattr(smt_pass, '_check', lambda solver: z3.unknown)
    result = rq4.judge_policies('fixture', 'B', onprem, cloud, onprem, cloud)
    assert result.resolved is None
    assert 'original verification inconclusive' in result.note
    assert 'nothing to resolve' not in result.note
