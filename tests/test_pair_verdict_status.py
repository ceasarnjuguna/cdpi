"""Detection, conclusive consistency and UNKNOWN are separate outcomes."""
from dataclasses import replace
import pytest
from cdpi.engine import PairVerdict,ConflictFinding,UndecidedQuery,verify_policies
from cdpi.eval import harness


def verdict(conflicts=(),undecided=()):
    return PairVerdict('fixture',False,conflicts,undecided,1,0.,0.)


def label(category,conflict):
    return {'pair_id':'fixture','category':category,'conflict_present':conflict,'status':'agreed','blind':True}


def test_unknown_only_is_not_a_false_conflict_free_verdict_or_true_negative():
    v=verdict(undecided=(UndecidedQuery('boundary',('cloud','deny'),0.),))
    assert v.conflict_present is None and not v.conclusive and not v.verified_conflict_free
    assert v.verification_status=='inconclusive'
    score=harness.score_pair(label('A',False),v)
    assert score.outcome=='INCONCLUSIVE' and score.engine_conflict is None
    m=harness.metrics_from_scores([score])
    assert (m.tp,m.fp,m.fn,m.tn)==(0,0,0,0)
    assert m.inconclusive_pairs==m.unscored_pairs==1
    assert score.as_row()['verification_status']=='inconclusive'


def test_unknown_conflict_miss_keeps_original_RQ1_false_negative_definition():
    v=verdict(undecided=(UndecidedQuery('boundary',('cloud','deny'),0.),))
    score=harness.score_pair(label('B',True),v)
    assert score.outcome=='FN' and score.verification_status=='inconclusive'
    m=harness.metrics_from_scores([score])
    assert m.fn==1 and m.inconclusive_pairs==1 and m.unscored_pairs==0


def test_confirmed_conflict_with_other_unknown_is_detected_but_not_conclusive():
    v=verdict((ConflictFinding('B',('cloud','deny'),None,0.),),(UndecidedQuery('shadow',('subject',),0.),))
    assert v.conflict_present is True and not v.conclusive and not v.verified_conflict_free
    score=harness.score_pair(label('B',True),v)
    assert score.outcome=='TP' and score.verification_status=='inconclusive'
    assert 'inconclusive' in score.note


def test_only_conclusive_empty_verdict_is_verified_conflict_free():
    v=verdict()
    assert v.conflict_present is False and v.conclusive and v.verified_conflict_free
    assert v.verification_status=='conflict_free'


@pytest.mark.parametrize('op,cl',[([],[]),([],['placeholder']),(['placeholder'],[])])
def test_missing_domain_cannot_be_verified_clean(op,cl):
    with pytest.raises(ValueError,match='requires nonempty'):verify_policies(op,cl)
