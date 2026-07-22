"""Evaluation harness package (work-plan activity O2 part 2).

Scores `cdpi.engine.verify_pair` against the reconciled ground truth
(`label_final.json`) over the development corpus, answering RQ1 (detection
accuracy, F1 with Clopper-Pearson intervals) and RQ2 (verification latency
against the 5 s per 100-rule budget). Development partition only: the
sealed held-out set is never read (sealed until milestone M5).

`python -m cdpi.eval` (or `python scripts/evaluate.py`) runs the full pass
and writes the result CSVs.
"""

from cdpi.eval.harness import (EvalReport, Metrics, PairLatency, PairScore,
                               count_rules, evaluate_corpus, find_dev_pairs,
                               load_label, main, measure_latency,
                               metrics_from_scores, score_pair)
from cdpi.eval.stats import clopper_pearson

__all__ = [
    "EvalReport", "Metrics", "PairLatency", "PairScore",
    "count_rules", "evaluate_corpus", "find_dev_pairs", "load_label",
    "main", "measure_latency", "metrics_from_scores", "score_pair",
    "clopper_pearson",
]
