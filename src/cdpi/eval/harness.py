"""Evaluation harness (work-plan activity O2 part 2).

Scores the two-pass verification engine (`cdpi.engine.verify_pair`)
against the reconciled ground truth produced by the O1.5 labelling tool
(`label_final.json`), realising two of the proposal's research questions
over the development corpus:

RQ1 - detection accuracy (proposal target F1 >= 0.90)
    For each dev pair the engine's verdict is matched against the pair's
    labelled DOMINANT category. Match rule (fixed by the task brief):
      * a pair labelled with a conflict (B/C/D) is a TRUE POSITIVE when the
        engine reports a conflict AND the labelled dominant category is
        among the categories the engine reports;
      * extra, incidental findings on such a pair (e.g. a B pair on which
        the engine also flags a shadow C) are recorded as SECONDARY
        findings, never counted as false positives;
      * a conflict-free pair (labelled A) is a TRUE NEGATIVE when the
        engine reports no conflict, and a FALSE POSITIVE when it does;
      * a labelled conflict the engine misses - because it reports nothing,
        leaves the candidate UNDECIDED (solver budget exhausted), or names
        only the wrong category - is a FALSE NEGATIVE.
    An unconfirmed/undecided A-labelled pair is INCONCLUSIVE, not TN.
    Verification incompleteness is reported independently of detection
    scoring; a confirmed dominant finding can still be a detection TP.
    From the confusion matrix we report precision, recall and F1, each with
    a Clopper-Pearson exact confidence interval (see `cdpi.eval.stats`). The
    F1 interval treats F1 = 2TP / (2TP + FP + FN) in its proportion form
    (2TP successes out of 2TP + FP + FN trials), which is the standard way
    to put an exact binomial interval on F1.

HISTORICAL RQ2 SMALL-CORPUS TIMING — superseded for final scalability
    Each pair's wall-clock cost is a five-run median measured with
    time.perf_counter, reported beside the pair's rule count (total CPM
    rules across both domains, after the materialised implicit/default
    denies, since that is the work the engine actually performs) and a
    size-scaled budget of 5 s * rules / 100. The graph and SMT passes are
    reported separately so latency can be disaggregated by pass.
    These legacy counts/budgets are retained for historical compatibility.
    Final RQ2 uses an external versioned two-pass/SMT-only benchmark with
    written rules per domain and a strict five-second objective through
    100 rules per domain. This scaled CSV cannot establish that objective.

Seal discipline
    The harness reads ONLY the development partition. It never enumerates,
    opens or resolves a path inside the sealed held-out partition: the dev
    and sealed directory NAMES come from `cdpi.corpus.partition` (the one
    module permitted to name the sealed set), so this module's own source
    contains no reference to it and a defensive guard raises on any path
    that lies within it. The repo-wide seal test covers this package.

Reproducibility
    `python scripts/evaluate.py` (or `python -m cdpi.eval`) runs the whole
    scoring pass and writes three CSVs under `results/`: the per-pair RQ1
    results, the RQ1 summary (confusion matrix + metrics + intervals), and
    the RQ2 per-pair timings. Everything destined for Chapter 4 is
    reproducible from that single command.
"""

from __future__ import annotations

import argparse
import csv
import json
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from statistics import median
from time import perf_counter
from typing import Dict, List, Optional, Sequence, Tuple

from cdpi.corpus.partition import DEV_PARTITION, SEALED_PARTITION
from cdpi.engine import verify_pair
from cdpi.eval.stats import clopper_pearson
from cdpi.parsers.aws import AwsSgParser
from cdpi.parsers.cisco import CiscoAclParser

__all__ = [
    "PairScore", "PairLatency", "Metrics", "EvalReport",
    "score_pair", "metrics_from_scores", "measure_latency", "count_rules",
    "load_label", "find_dev_pairs", "evaluate_corpus", "main",
    "DEFAULT_RUNS", "DEFAULT_ALPHA", "RQ1_F1_TARGET", "BUDGET_SECONDS_PER_100",
]

DEFAULT_RUNS = 5                 # five-run median (RQ2 protocol)
DEFAULT_ALPHA = 0.05             # 95% Clopper-Pearson intervals (RQ1)
RQ1_F1_TARGET = 0.90             # proposal acceptance threshold for RQ1
BUDGET_SECONDS_PER_100 = 5.0     # < 5 s per 100-rule pair (RQ2)
CONFLICT_CATEGORIES = ("B", "C", "D")


# ===========================================================================
# Seal discipline: development partition only (sealed until M5)
# ===========================================================================
def _require_unsealed(pair_dir: Path) -> Path:
    """Raise if `pair_dir` lies inside the sealed partition. Defence in
    depth: callers also only ever enumerate the development partition."""
    resolved = Path(pair_dir).resolve()
    if SEALED_PARTITION in (p.lower() for p in resolved.parts):
        raise PermissionError(
            f"refusing to read sealed partition: {pair_dir} "
            f"(sealed until milestone M5)")
    return resolved


def find_dev_pairs(corpus_root) -> List[Path]:
    """Every pair directory under the development partition (sorted). The
    sealed held-out partition is deliberately never enumerated."""
    base = Path(corpus_root) / DEV_PARTITION
    if not base.exists():
        return []
    return [d for d in sorted(base.iterdir())
            if d.is_dir() and d.name.startswith("pair_")]


def pair_id(pair_dir: Path) -> str:
    name = Path(pair_dir).name
    return name[len("pair_"):] if name.startswith("pair_") else name


# ===========================================================================
# Inputs: ground-truth label and rule count
# ===========================================================================
def load_label(pair_dir) -> Optional[dict]:
    """Read a pair's reconciled label (`label_final.json`); return None if
    the pair has not been labelled and reconciled yet. The reconciled
    top-level `category` / `conflict_present` are the ground truth."""
    path = _require_unsealed(pair_dir) / "label_final.json"
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def count_rules(pair_dir) -> int:
    """Total CPM rules across both domains, after the parsers materialise
    the implicit/default denies - i.e. the rule count the engine works on,
    which the RQ2 budget is expressed against. Reads ONLY the two engine
    inputs."""
    pair_dir = _require_unsealed(pair_dir)
    cisco_text = (pair_dir / "cisco.cfg").read_text(encoding="utf-8")
    aws_text = (pair_dir / "aws_export.json").read_text(encoding="utf-8")
    onprem = CiscoAclParser(cisco_text).policies()
    cloud = AwsSgParser(json.loads(aws_text)).policies()
    return sum(len(p.rules) for p in onprem + cloud)


# ===========================================================================
# RQ1: per-pair scoring against the labelled dominant category
# ===========================================================================
@dataclass(frozen=True)
class PairScore:
    """One pair's RQ1 outcome: TP/FP/FN/TN or INCONCLUSIVE. `secondary` lists
    incidental engine categories beyond a matched dominant (recorded, never
    penalised); `engine_categories` is the full set the engine reported."""
    pair_id: str
    labelled_category: str
    labelled_conflict: bool
    label_status: str
    blind: bool
    engine_conflict: Optional[bool]
    engine_categories: Tuple[str, ...]
    dominant_matched: bool
    outcome: str
    secondary: Tuple[str, ...]
    undecided: int
    note: str
    uncompared_cloud_permits: int = 0

    @property
    def verification_status(self) -> str:
        return ("inconclusive" if self.undecided else
                "conflict" if self.engine_conflict else "conflict_free")

    def as_row(self) -> Dict[str, object]:
        return {
            "pair_id": self.pair_id,
            "labelled_category": self.labelled_category,
            "labelled_conflict": self.labelled_conflict,
            "label_status": self.label_status,
            "blind": self.blind,
            "engine_conflict": self.engine_conflict,
            "engine_categories": ";".join(self.engine_categories),
            "dominant_matched": self.dominant_matched,
            "outcome": self.outcome,
            "secondary_findings": ";".join(self.secondary),
            "undecided": self.undecided,
            "note": self.note,
            "verification_status": self.verification_status,
            "uncompared_cloud_permits": self.uncompared_cloud_permits,
            "comparison_scope": "partial" if self.uncompared_cloud_permits else "direction-matched",
        }


def score_pair(label: dict, verdict) -> PairScore:
    """Apply the match rule to one pair's reconciled label and engine
    verdict. Pure: no I/O, deterministic."""
    labelled_category = str(label["category"]).upper()
    labelled_conflict = bool(label["conflict_present"])
    engine_categories = tuple(sorted({f.category for f in verdict.conflicts}))
    engine_conflict = verdict.conflict_present
    undecided = len(verdict.undecided)

    if not labelled_conflict:
        # Conflict-free pair (labelled A): the only way to score a false
        # positive is for the engine to flag a conflict here.
        if undecided and not engine_conflict:
            outcome, note = "INCONCLUSIVE", f"{undecided} candidate(s) undecided; conflict absence unproved"
        elif engine_conflict:
            outcome, note = "FP", (
                "spurious conflict on conflict-free pair: "
                + ",".join(engine_categories))
        else:
            outcome, note = "TN", "correctly reported clean"
        return PairScore(
            pair_id=str(label["pair_id"]), labelled_category=labelled_category,
            labelled_conflict=False, label_status=str(label.get("status", "")),
            blind=bool(label.get("blind", False)),
            engine_conflict=engine_conflict,
            engine_categories=engine_categories, dominant_matched=False,
            outcome=outcome, secondary=(), undecided=undecided, note=note,
            uncompared_cloud_permits=verdict.uncompared_cloud_permits)

    # Conflict pair (labelled B/C/D).
    if engine_conflict and labelled_category in engine_categories:
        secondary = tuple(c for c in engine_categories
                          if c != labelled_category)
        outcome, matched = "TP", True
        note = "dominant matched" + (
            "; secondary " + ",".join(secondary) if secondary else "")
    else:
        secondary, matched, outcome = (), False, "FN"
        if not engine_conflict and undecided:
            note = (f"missed: {undecided} candidate(s) undecided "
                    f"(solver budget exhausted)")
        elif not engine_conflict:
            note = "missed: engine reported no conflict"
        else:
            note = (f"dominant {labelled_category} not detected; engine "
                    f"reported {','.join(engine_categories) or 'none'}")
    if undecided and engine_conflict:
        note += f"; verification inconclusive: {undecided} candidate(s) undecided"
    return PairScore(
        pair_id=str(label["pair_id"]), labelled_category=labelled_category,
        labelled_conflict=True, label_status=str(label.get("status", "")),
        blind=bool(label.get("blind", False)), engine_conflict=engine_conflict,
        engine_categories=engine_categories, dominant_matched=matched,
        outcome=outcome, secondary=secondary, undecided=undecided, note=note,
        uncompared_cloud_permits=verdict.uncompared_cloud_permits)


@dataclass(frozen=True)
class Metrics:
    tp: int
    fp: int
    fn: int
    tn: int
    precision: float
    recall: float
    f1: float
    precision_ci: Tuple[float, float]
    recall_ci: Tuple[float, float]
    f1_ci: Tuple[float, float]
    alpha: float
    inconclusive_pairs: int = 0
    unscored_pairs: int = 0
    partially_compared_pairs: int = 0


def metrics_from_scores(scores: Sequence[PairScore],
                        alpha: float = DEFAULT_ALPHA) -> Metrics:
    """Confusion matrix, precision/recall/F1 and exact intervals. The F1
    interval uses the proportion form 2TP / (2TP + FP + FN)."""
    counts = Counter(s.outcome for s in scores)
    tp, fp, fn, tn = (counts["TP"], counts["FP"], counts["FN"], counts["TN"])
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1_den = 2 * tp + fp + fn
    f1 = (2 * tp) / f1_den if f1_den else 0.0
    return Metrics(
        tp=tp, fp=fp, fn=fn, tn=tn,
        precision=precision, recall=recall, f1=f1,
        precision_ci=clopper_pearson(tp, tp + fp, alpha) if (tp + fp)
        else (0.0, 1.0),
        recall_ci=clopper_pearson(tp, tp + fn, alpha) if (tp + fn)
        else (0.0, 1.0),
        f1_ci=clopper_pearson(2 * tp, f1_den, alpha) if f1_den else (0.0, 1.0),
        alpha=alpha,
        inconclusive_pairs=sum(bool(s.undecided) for s in scores),
        unscored_pairs=counts["INCONCLUSIVE"],
        partially_compared_pairs=sum(s.uncompared_cloud_permits > 0 for s in scores))


# ===========================================================================
# RQ2: per-pair latency
# ===========================================================================
@dataclass(frozen=True)
class PairLatency:
    pair_id: str
    rule_count: int
    runs: int
    median_seconds: float
    min_seconds: float
    max_seconds: float
    graph_median_seconds: float
    smt_median_seconds: float
    budget_seconds: float
    within_budget: bool

    def as_row(self) -> Dict[str, object]:
        return {
            "pair_id": self.pair_id,
            "rule_count": self.rule_count,
            "runs": self.runs,
            "median_seconds": f"{self.median_seconds:.6f}",
            "min_seconds": f"{self.min_seconds:.6f}",
            "max_seconds": f"{self.max_seconds:.6f}",
            "graph_median_seconds": f"{self.graph_median_seconds:.6f}",
            "smt_median_seconds": f"{self.smt_median_seconds:.6f}",
            "budget_seconds": f"{self.budget_seconds:.6f}",
            "within_budget": self.within_budget,
        }


def measure_latency(pair_dir, runs: int = DEFAULT_RUNS):
    """Historical small-corpus timing, not the final RQ2 benchmark.

    Time `verify_pair` over `runs` repetitions (wall clock, perf_counter)
    and return (PairLatency, verdict). The verdict is deterministic, so any
    run's verdict is returned for RQ1 scoring; the timings give the median.
    The size-scaled budget is 5 s * rule_count / 100."""
    if runs < 1:
        raise ValueError("runs must be >= 1")
    pair_dir = _require_unsealed(pair_dir)
    rule_count = count_rules(pair_dir)
    totals: List[float] = []
    graphs: List[float] = []
    smts: List[float] = []
    verdict = None
    for _ in range(runs):
        start = perf_counter()
        verdict = verify_pair(pair_dir)
        totals.append(perf_counter() - start)
        graphs.append(verdict.graph_seconds)
        smts.append(verdict.smt_seconds)
    budget = BUDGET_SECONDS_PER_100 * rule_count / 100.0
    med = median(totals)
    latency = PairLatency(
        pair_id=pair_id(pair_dir), rule_count=rule_count, runs=runs,
        median_seconds=med, min_seconds=min(totals), max_seconds=max(totals),
        graph_median_seconds=median(graphs), smt_median_seconds=median(smts),
        budget_seconds=budget, within_budget=med <= budget)
    return latency, verdict


# ===========================================================================
# Corpus-level evaluation + CSV output
# ===========================================================================
@dataclass(frozen=True)
class EvalReport:
    scores: Tuple[PairScore, ...]
    latencies: Tuple[PairLatency, ...]
    metrics: Metrics
    dev_pairs_total: int
    scored: int
    unlabelled: Tuple[str, ...]


RQ1_PAIR_FIELDS = ["pair_id", "labelled_category", "labelled_conflict",
                   "label_status", "blind", "engine_conflict",
                   "engine_categories", "dominant_matched", "outcome",
                   "secondary_findings", "undecided", "note", "verification_status",
                   "uncompared_cloud_permits", "comparison_scope"]
RQ2_PAIR_FIELDS = ["pair_id", "rule_count", "runs", "median_seconds",
                   "min_seconds", "max_seconds", "graph_median_seconds",
                   "smt_median_seconds", "budget_seconds", "within_budget"]


def _write_csv(path: Path, fieldnames: Sequence[str],
               rows: Sequence[Dict[str, object]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(fieldnames))
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def write_rq1_pairs_csv(path: Path, scores: Sequence[PairScore]) -> None:
    _write_csv(path, RQ1_PAIR_FIELDS, [s.as_row() for s in scores])


def write_rq2_latency_csv(path: Path, latencies: Sequence[PairLatency]) -> None:
    _write_csv(path, RQ2_PAIR_FIELDS, [lat.as_row() for lat in latencies])


def write_rq1_summary_csv(path: Path, report: EvalReport) -> None:
    """Long-format summary: one (metric, value, ci_low, ci_high) row each,
    so the confusion matrix, the point estimates with their exact intervals
    and the run provenance all sit in one tidy table."""
    m = report.metrics

    def row(metric, value, lo="", hi=""):
        return {"metric": metric, "value": value, "ci_low": lo, "ci_high": hi}

    rows = [
        row("ci_method", "clopper-pearson"),
        row("ci_alpha", m.alpha),
        row("dev_pairs_total", report.dev_pairs_total),
        row("pairs_scored", report.scored),
        row("pairs_unlabelled", len(report.unlabelled)),
        row("pairs_verification_inconclusive", m.inconclusive_pairs),
        row("pairs_unscored_inconclusive", m.unscored_pairs),
        row("pairs_partially_compared", m.partially_compared_pairs),
        row("true_positives", m.tp),
        row("false_positives", m.fp),
        row("false_negatives", m.fn),
        row("true_negatives", m.tn),
        row("precision", f"{m.precision:.6f}",
            f"{m.precision_ci[0]:.6f}", f"{m.precision_ci[1]:.6f}"),
        row("recall", f"{m.recall:.6f}",
            f"{m.recall_ci[0]:.6f}", f"{m.recall_ci[1]:.6f}"),
        row("f1", f"{m.f1:.6f}", f"{m.f1_ci[0]:.6f}", f"{m.f1_ci[1]:.6f}"),
        row("rq1_f1_target", RQ1_F1_TARGET),
        row("f1_meets_target", m.f1 >= RQ1_F1_TARGET),
    ]
    _write_csv(path, ["metric", "value", "ci_low", "ci_high"], rows)


def evaluate_corpus(corpus_root, out_dir=None, runs: int = DEFAULT_RUNS,
                    alpha: float = DEFAULT_ALPHA,
                    output_fn=print) -> EvalReport:
    """Score the engine over every labelled development pair, write the
    three CSVs (RQ1 per-pair, RQ1 summary, RQ2 latency) under `out_dir`, and
    return an EvalReport. Development partition only; unlabelled pairs are
    skipped and counted, not failed."""
    corpus_root = Path(corpus_root)
    dev_pairs = find_dev_pairs(corpus_root)
    scores: List[PairScore] = []
    latencies: List[PairLatency] = []
    unlabelled: List[str] = []

    for pair in dev_pairs:
        label = load_label(pair)
        if label is None:
            unlabelled.append(pair_id(pair))
            continue
        latency, verdict = measure_latency(pair, runs=runs)
        latencies.append(latency)
        scores.append(score_pair(label, verdict))

    metrics = metrics_from_scores(scores, alpha=alpha)
    report = EvalReport(
        scores=tuple(scores), latencies=tuple(latencies), metrics=metrics,
        dev_pairs_total=len(dev_pairs), scored=len(scores),
        unlabelled=tuple(unlabelled))

    if out_dir is not None:
        out_dir = Path(out_dir)
        write_rq1_pairs_csv(out_dir / "rq1_pairs.csv", scores)
        write_rq1_summary_csv(out_dir / "rq1_summary.csv", report)
        write_rq2_latency_csv(out_dir / "rq2_latency.csv", latencies)
        _print_report(report, out_dir, output_fn)
    return report


def _print_report(report: EvalReport, out_dir: Path, output_fn) -> None:
    m = report.metrics
    over = [lat.pair_id for lat in report.latencies if not lat.within_budget]
    output_fn("=" * 64)
    output_fn("O2 part 2 - engine evaluation over the development corpus")
    output_fn("-" * 64)
    output_fn(f"dev pairs total   : {report.dev_pairs_total}")
    output_fn(f"scored (labelled) : {report.scored}")
    if report.unlabelled:
        output_fn(f"unlabelled (skip) : {len(report.unlabelled)} "
                  f"-> {', '.join(report.unlabelled)}")
    output_fn("-" * 64)
    output_fn(f"RQ1  TP={m.tp} FP={m.fp} FN={m.fn} TN={m.tn}")
    output_fn(f"     verification inconclusive {m.inconclusive_pairs}; unscored {m.unscored_pairs}")
    output_fn(f"     partial direction coverage {m.partially_compared_pairs} pair(s)")
    output_fn(f"     precision {m.precision:.3f} "
              f"[{m.precision_ci[0]:.3f}, {m.precision_ci[1]:.3f}]")
    output_fn(f"     recall    {m.recall:.3f} "
              f"[{m.recall_ci[0]:.3f}, {m.recall_ci[1]:.3f}]")
    output_fn(f"     F1        {m.f1:.3f} "
              f"[{m.f1_ci[0]:.3f}, {m.f1_ci[1]:.3f}]  "
              f"(target >= {RQ1_F1_TARGET}: "
              f"{'met' if m.f1 >= RQ1_F1_TARGET else 'NOT met'})")
    output_fn("-" * 64)
    if report.latencies:
        worst = max(report.latencies, key=lambda lat: lat.median_seconds)
        output_fn(f"HISTORICAL TIMING: slowest median {worst.median_seconds:.4f}s "
                  f"on {worst.pair_id} ({worst.rule_count} rules)")
        output_fn(f"     within legacy scaled budget (not final RQ2): "
                  f"{report.scored - len(over)}/{report.scored}")
        if over:
            output_fn(f"     OVER budget: {', '.join(over)}")
    output_fn("-" * 64)
    output_fn(f"CSVs written to {out_dir}")
    output_fn("=" * 64)


# ===========================================================================
# CLI
# ===========================================================================
def _repo_root() -> Path:
    # src/cdpi/eval/harness.py -> parents[3] is the repository root.
    return Path(__file__).resolve().parents[3]


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Score the verification engine against the reconciled "
                    "ground truth (development corpus only). Timing is "
                    "historical; use the external benchmark for final RQ2.")
    p.add_argument("--corpus-root", type=Path, default=None,
                   help="corpus directory (default: <repo>/corpus)")
    p.add_argument("--out-dir", type=Path, default=None,
                   help="CSV output directory (default: <repo>/results)")
    p.add_argument("--runs", type=int, default=DEFAULT_RUNS,
                   help=f"latency repetitions for the median "
                        f"(default {DEFAULT_RUNS})")
    p.add_argument("--alpha", type=float, default=DEFAULT_ALPHA,
                   help=f"1-alpha Clopper-Pearson intervals "
                        f"(default {DEFAULT_ALPHA})")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)
    corpus_root = args.corpus_root or (_repo_root() / "corpus")
    out_dir = args.out_dir or (_repo_root() / "results")
    evaluate_corpus(corpus_root, out_dir=out_dir, runs=args.runs,
                    alpha=args.alpha)
    return 0
