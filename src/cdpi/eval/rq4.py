"""RQ4 time-reduction evaluation harness (work-plan activity O4).

Realises the proposal's fourth research question over the development
corpus: RQ4 - automated remediation must reduce operator time by >= 50%
against the documented single-operator manual baseline.

Tool side (measured here):
    A seeded, documented random sample of ten development pairs (B=4,
    C=3, D=3; category A has no conflict to remediate) is remediated end
    to end: parse -> verify -> synthesise repair -> reverify -> emit
    artefact. Each pair's wall-clock cost is a five-run median measured
    with time.perf_counter (the RQ2 convention), disaggregated by stage,
    and written to one CSV with per-pair rows and a summary row.

Manual side (the researcher's experiment; this module only supports it):
    * a manual_times.csv template (pair_id, category, manual_minutes,
      fix_matches_tool) the researcher fills in AFTER running the manual
      baseline - this module never fills it and never runs that
      experiment;
    * a one-page manual repair reference card (markdown) listing the
      legal security-preserving repair moves per category with exact
      Cisco/AWS syntax templates;
    * `report`: with manual_times.csv filled in, per-pair and median time
      reduction against the RQ4 >= 50% target; without it, tool times
      beside configurable literature baselines (benchmarks.csv: source,
      task_description, reported_time_low, reported_time_high, times in
      MINUTES) with the reduction range against each;
    * `check-manual-fixes`: each hand-written fix (a patched cisco.cfg
      and/or aws_export.json under results/manual_fixes/pair_<id>/) is
      re-verified with the EXISTING engine and reported resolved or
      unresolved per pair, under the same resolution criteria as the O3
      spike. For Category C that includes the Z3 permit-growth security
      check, and a reorder that reveals a latent cross-domain conflict
      is reported, never counted as a failure.

Blindness and seal discipline:
    Timing reads ONLY cisco.cfg and aws_export.json, and the sample is
    drawn from directory names alone, so no ground-truth annotation
    artefact in a pair directory is ever opened (a textual test enforces
    this over the module source). The sealed partition is never
    enumerated or read: enumeration and the path guard are inherited from
    the O2 harness, and the repo-wide seal test covers this package.
"""

from __future__ import annotations

import argparse
import csv
import json
import random
from dataclasses import dataclass
from pathlib import Path
from statistics import median
from time import perf_counter
from typing import Dict, List, Optional, Sequence, Tuple

from cdpi.corpus.generator import CATEGORIES, DEFAULT_SEED
from cdpi.corpus.partition import DEV_PARTITION
from cdpi.engine import verify_policies
from cdpi.eval.harness import (DEFAULT_RUNS, _repo_root, _require_unsealed,
                               _write_csv, find_dev_pairs, pair_id)
from cdpi.parsers.aws import AwsSgParser
from cdpi.parsers.cisco import CiscoAclParser
from cdpi.synth import (EmissionError, emit_aws_delta,
                        emit_aws_security_group, emit_cisco_acl, reverify,
                        reverify_shadow, synthesise_b_repair,
                        synthesise_c_repair, synthesise_d_repair)
from cdpi.synth.emitters import dump_json
from cdpi.synth.shadow_pass import TIMEOUT_MS, _permits_grow

__all__ = [
    "PairTiming", "FixCheck",
    "sample_pairs", "measure_pair", "check_manual_fix", "judge_policies",
    "write_tool_times_csv", "write_manual_template",
    "command_sample", "command_time", "command_report",
    "command_check_manual_fixes", "command_reference_card", "main",
    "RQ4_TARGET", "SAMPLE_SEED", "SAMPLE_COUNTS", "SAMPLE_RULE", "STAGES",
]

RQ4_TARGET = 0.50               # proposal acceptance threshold for RQ4
SAMPLE_SEED = DEFAULT_SEED      # ISR 6892, the documented project run seed
SAMPLE_COUNTS = {"B": 4, "C": 3, "D": 3}
SAMPLE_RULE = (
    "Per category, take the sorted development pair ids, shuffle them with "
    "random.Random(seed*100000 + 40000 + category_index) (Fisher-Yates via "
    "random.shuffle) and take the FIRST N of the shuffle: B=4, C=3, D=3. "
    "Fully deterministic from the run seed. Category A is conflict-free and "
    "has nothing to remediate, so it is not sampled."
)
STAGES = ("parse", "verify", "synthesise", "reverify", "emit")

TOOL_TIMES_CSV = "rq4_tool_times.csv"
MANUAL_TIMES_CSV = "manual_times.csv"
BENCHMARKS_CSV = "benchmarks.csv"
REPORT_CSV = "rq4_report.csv"
FIX_CHECKS_CSV = "rq4_manual_fix_checks.csv"
EMIT_DIRNAME = "rq4_emitted"
FIXES_DIRNAME = "manual_fixes"
REFERENCE_CARD_NAME = "manual_repair_reference.md"

MANUAL_TIMES_FIELDS = ["pair_id", "category", "manual_minutes",
                       "fix_matches_tool"]
BENCHMARK_FIELDS = ["source", "task_description", "reported_time_low",
                    "reported_time_high"]
TOOL_TIMES_FIELDS = ["row", "pair_id", "category", "sample_seed", "runs",
                     "findings", "resolved", "emitted", "median_seconds",
                     "min_seconds", "max_seconds", "parse_median_seconds",
                     "verify_median_seconds", "synthesise_median_seconds",
                     "reverify_median_seconds", "emit_median_seconds"]
MANUAL_REPORT_FIELDS = ["mode", "row", "pair_id", "category", "tool_seconds",
                        "manual_minutes", "manual_seconds", "reduction",
                        "meets_target", "fix_matches_tool", "note"]
BENCH_REPORT_FIELDS = ["mode", "row", "source", "task_description",
                       "reported_time_low_minutes",
                       "reported_time_high_minutes", "tool_median_seconds",
                       "reduction_vs_low", "reduction_vs_high",
                       "meets_target_vs_low", "meets_target_vs_high"]
FIX_CHECK_FIELDS = ["pair_id", "category", "patched_files",
                    "target_findings_before", "target_findings_remaining",
                    "new_findings", "revealed_conflicts", "security_ok",
                    "resolved", "note"]


def _fmt(seconds: float) -> str:
    return f"{seconds:.6f}"


# ===========================================================================
# Sampling: seeded, documented, from directory names only
# ===========================================================================
def sample_pairs(corpus_root, seed: int = SAMPLE_SEED) -> List[Path]:
    """The RQ4 sample (B=4, C=3, D=3) drawn per SAMPLE_RULE. Deterministic
    from `seed`; enumerates the development partition only and never opens
    any file, so the draw cannot depend on ground-truth content."""
    by_cat: Dict[str, List[Path]] = {}
    for pair in find_dev_pairs(corpus_root):
        by_cat.setdefault(pair_id(pair)[:1].upper(), []).append(pair)
    chosen: List[Path] = []
    for cat, count in SAMPLE_COUNTS.items():
        available = by_cat.get(cat, [])
        if len(available) < count:
            raise ValueError(
                f"need {count} category-{cat} development pairs to sample, "
                f"found {len(available)}")
        rng = random.Random(seed * 100_000 + 40_000 + CATEGORIES.index(cat))
        shuffled = list(available)          # find_dev_pairs is sorted
        rng.shuffle(shuffled)
        chosen.extend(sorted(shuffled[:count], key=lambda p: p.name))
    return chosen


def _print_sample(sample: Sequence[Path], seed: int, output_fn) -> None:
    output_fn(f"sample seed : {seed}")
    output_fn(f"sample rule : {SAMPLE_RULE}")
    by_cat: Dict[str, List[str]] = {}
    for pair in sample:
        pid = pair_id(pair)
        by_cat.setdefault(pid[:1].upper(), []).append(pid)
    for cat in sorted(by_cat):
        output_fn(f"  {cat} ({len(by_cat[cat])}): {' '.join(by_cat[cat])}")


# ===========================================================================
# End-to-end remediation pipeline timing (tool side of RQ4)
# ===========================================================================
@dataclass(frozen=True)
class PairTiming:
    """One sampled pair's end-to-end tool time: five-run median wall clock
    over parse -> verify -> synthesise -> reverify -> emit, with per-stage
    medians for disaggregation. `findings` counts the engine's findings of
    the pair's own category (the conflict the manual operator would fix)."""
    pair_id: str
    category: str
    sample_seed: int
    runs: int
    findings: int
    resolved: int
    emitted: int
    median_seconds: float
    min_seconds: float
    max_seconds: float
    parse_median_seconds: float
    verify_median_seconds: float
    synthesise_median_seconds: float
    reverify_median_seconds: float
    emit_median_seconds: float

    def as_row(self) -> Dict[str, object]:
        return {
            "row": "pair",
            "pair_id": self.pair_id,
            "category": self.category,
            "sample_seed": self.sample_seed,
            "runs": self.runs,
            "findings": self.findings,
            "resolved": self.resolved,
            "emitted": self.emitted,
            "median_seconds": _fmt(self.median_seconds),
            "min_seconds": _fmt(self.min_seconds),
            "max_seconds": _fmt(self.max_seconds),
            "parse_median_seconds": _fmt(self.parse_median_seconds),
            "verify_median_seconds": _fmt(self.verify_median_seconds),
            "synthesise_median_seconds": _fmt(self.synthesise_median_seconds),
            "reverify_median_seconds": _fmt(self.reverify_median_seconds),
            "emit_median_seconds": _fmt(self.emit_median_seconds),
        }


def _emit_finding(category: str, idx: int, repair, cloud, export,
                  target_dir: Path) -> bool:
    """Write the operator-applicable artefact(s) for one resolved finding
    (part of the timed pipeline). Returns True on success; an EmissionError
    (round-trip failure, loud by design) yields False and is counted."""
    try:
        if category == "C":
            text = emit_cisco_acl(repair.repaired_onprem_policy)
            target_dir.mkdir(parents=True, exist_ok=True)
            (target_dir / f"finding{idx}_acl.cfg").write_text(
                text, encoding="utf-8")
        else:
            original = next((p for p in cloud
                             if p.name == repair.cloud_policy_name), None)
            if original is None:
                raise EmissionError(
                    f"repaired group {repair.cloud_policy_name} not found "
                    f"in the parsed cloud policies")
            template = next((g for g in export.get("SecurityGroups", [])
                             if g.get("GroupId") == repair.cloud_policy_name),
                            None)
            shaped = emit_aws_security_group(repair.repaired_cloud_policy,
                                             template)
            delta = emit_aws_delta(original, repair.repaired_cloud_policy)
            target_dir.mkdir(parents=True, exist_ok=True)
            (target_dir / f"finding{idx}_sg.json").write_text(
                dump_json(shaped), encoding="utf-8")
            (target_dir / f"finding{idx}_delta.json").write_text(
                dump_json(delta), encoding="utf-8")
        return True
    except EmissionError:
        return False


def _pipeline_once(pair_dir: Path, category: str, emit_dir: Path):
    """One end-to-end remediation run over a pair. Reads ONLY cisco.cfg and
    aws_export.json. Returns (total_seconds, stage_seconds, findings,
    resolved, emitted)."""
    stage: Dict[str, float] = {}
    start = perf_counter()

    t = perf_counter()
    cisco_text = (pair_dir / "cisco.cfg").read_text(encoding="utf-8")
    export = json.loads(
        (pair_dir / "aws_export.json").read_text(encoding="utf-8"))
    onprem = CiscoAclParser(cisco_text).policies()
    cloud = AwsSgParser(export).policies()
    stage["parse"] = perf_counter() - t

    t = perf_counter()
    verdict = verify_policies(onprem, cloud, pair_id=pair_dir.name)
    stage["verify"] = perf_counter() - t

    findings = [f for f in verdict.conflicts if f.category == category]

    t = perf_counter()
    repairs: List[Optional[object]] = []
    for finding in findings:
        try:
            if category == "B":
                repairs.append(synthesise_b_repair(onprem, cloud, finding))
            elif category == "D":
                repairs.append(synthesise_d_repair(onprem, cloud, finding))
            else:
                repairs.append(synthesise_c_repair(onprem, finding))
        except ValueError:                  # formulation failure: unresolved
            repairs.append(None)
    stage["synthesise"] = perf_counter() - t

    t = perf_counter()
    outcomes: List[Optional[object]] = []
    for finding, repair in zip(findings, repairs):
        if repair is None:
            outcomes.append(None)
        elif category == "C":
            outcomes.append(reverify_shadow(onprem, cloud, repair, finding,
                                            verdict, pair_dir.name))
        else:
            outcomes.append(reverify(onprem, cloud, repair, finding,
                                     verdict, pair_dir.name))
    stage["reverify"] = perf_counter() - t

    t = perf_counter()
    emitted = 0
    target_dir = emit_dir / pair_dir.name
    for idx, (repair, outcome) in enumerate(zip(repairs, outcomes)):
        if outcome is not None and outcome.resolved is True:
            if _emit_finding(category, idx, repair, cloud, export, target_dir):
                emitted += 1
    stage["emit"] = perf_counter() - t

    resolved = sum(1 for o in outcomes
                   if o is not None and o.resolved is True)
    return perf_counter() - start, stage, len(findings), resolved, emitted


def measure_pair(pair_dir, emit_dir, runs: int = DEFAULT_RUNS,
                 sample_seed: int = SAMPLE_SEED) -> PairTiming:
    """Time the end-to-end remediation pipeline over `runs` repetitions
    (wall clock, perf_counter; five-run median per the RQ2 convention).
    The engine and solver are deterministic, so finding/resolution counts
    are taken from the final run."""
    if runs < 1:
        raise ValueError("runs must be >= 1")
    pair_dir = _require_unsealed(pair_dir)
    pid = pair_id(pair_dir)
    category = pid[:1].upper()
    if category not in SAMPLE_COUNTS:
        raise ValueError(
            f"pair {pid}: no remediation pipeline for category "
            f"{category!r} (only {sorted(SAMPLE_COUNTS)} are sampled)")
    totals: List[float] = []
    per_stage: Dict[str, List[float]] = {s: [] for s in STAGES}
    findings = resolved = emitted = 0
    for _ in range(runs):
        total, stage, findings, resolved, emitted = _pipeline_once(
            pair_dir, category, Path(emit_dir))
        totals.append(total)
        for name in STAGES:
            per_stage[name].append(stage[name])
    return PairTiming(
        pair_id=pid, category=category, sample_seed=sample_seed, runs=runs,
        findings=findings, resolved=resolved, emitted=emitted,
        median_seconds=median(totals), min_seconds=min(totals),
        max_seconds=max(totals),
        parse_median_seconds=median(per_stage["parse"]),
        verify_median_seconds=median(per_stage["verify"]),
        synthesise_median_seconds=median(per_stage["synthesise"]),
        reverify_median_seconds=median(per_stage["reverify"]),
        emit_median_seconds=median(per_stage["emit"]))


def _summary_row(timings: Sequence[PairTiming], runs: int,
                 seed: int) -> Dict[str, object]:
    """The CSV summary row: the median (and min/max) of the per-pair
    MEDIANS, per-stage medians of medians, and finding totals."""
    meds = [t.median_seconds for t in timings]
    return {
        "row": "summary", "pair_id": "ALL", "category": "",
        "sample_seed": seed, "runs": runs,
        "findings": sum(t.findings for t in timings),
        "resolved": sum(t.resolved for t in timings),
        "emitted": sum(t.emitted for t in timings),
        "median_seconds": _fmt(median(meds)),
        "min_seconds": _fmt(min(meds)),
        "max_seconds": _fmt(max(meds)),
        "parse_median_seconds": _fmt(
            median(t.parse_median_seconds for t in timings)),
        "verify_median_seconds": _fmt(
            median(t.verify_median_seconds for t in timings)),
        "synthesise_median_seconds": _fmt(
            median(t.synthesise_median_seconds for t in timings)),
        "reverify_median_seconds": _fmt(
            median(t.reverify_median_seconds for t in timings)),
        "emit_median_seconds": _fmt(
            median(t.emit_median_seconds for t in timings)),
    }


def write_tool_times_csv(path: Path, timings: Sequence[PairTiming],
                         runs: int, seed: int) -> None:
    rows = [t.as_row() for t in timings]
    if timings:
        rows.append(_summary_row(timings, runs, seed))
    _write_csv(Path(path), TOOL_TIMES_FIELDS, rows)


def write_manual_template(path: Path, sample: Sequence[Path]) -> bool:
    """Write the manual_times.csv template (one row per sampled pair,
    manual_minutes and fix_matches_tool left blank for the researcher).
    NEVER overwrites an existing file: filled-in manual results are the
    researcher's data. Returns True when the template was written."""
    path = Path(path)
    if path.exists():
        return False
    rows = [{"pair_id": pair_id(p), "category": pair_id(p)[:1].upper(),
             "manual_minutes": "", "fix_matches_tool": ""} for p in sample]
    _write_csv(path, MANUAL_TIMES_FIELDS, rows)
    return True


# ===========================================================================
# Commands: sample, time
# ===========================================================================
def command_sample(corpus_root, seed: int = SAMPLE_SEED,
                   output_fn=print) -> dict:
    """Print the seeded RQ4 sample without timing anything."""
    sample = sample_pairs(corpus_root, seed)
    output_fn("=" * 64)
    output_fn("O4 - RQ4 sampled development pairs")
    output_fn("-" * 64)
    _print_sample(sample, seed, output_fn)
    output_fn("=" * 64)
    return {"sample": [pair_id(p) for p in sample], "seed": seed}


def command_time(corpus_root, out_dir, runs: int = DEFAULT_RUNS,
                 seed: int = SAMPLE_SEED, output_fn=print) -> dict:
    """Sample the pairs, print the sample, time the end-to-end remediation
    pipeline per pair (five-run median), and write the tool-times CSV plus
    the manual_times.csv template. The manual experiment itself is the
    researcher's to run; nothing here measures or estimates it."""
    out_dir = Path(out_dir)
    sample = sample_pairs(corpus_root, seed)

    output_fn("=" * 64)
    output_fn("O4 - RQ4 tool-side remediation timing (development corpus)")
    output_fn("-" * 64)
    _print_sample(sample, seed, output_fn)
    output_fn("-" * 64)

    emit_dir = out_dir / EMIT_DIRNAME
    timings: List[PairTiming] = []
    for pair in sample:
        timing = measure_pair(pair, emit_dir, runs=runs, sample_seed=seed)
        timings.append(timing)
        output_fn(f"  {timing.pair_id}: findings {timing.findings}, "
                  f"resolved {timing.resolved}, emitted {timing.emitted}, "
                  f"median {timing.median_seconds:.4f}s over {runs} run(s)")
        if timing.emitted < timing.resolved:
            output_fn(f"  {timing.pair_id}: EMISSION FAILURES "
                      f"({timing.resolved - timing.emitted} resolved "
                      f"finding(s) without an artefact)")

    out_csv = out_dir / TOOL_TIMES_CSV
    write_tool_times_csv(out_csv, timings, runs, seed)
    template = out_dir / MANUAL_TIMES_CSV
    template_written = write_manual_template(template, sample)

    meds = [t.median_seconds for t in timings]
    output_fn("-" * 64)
    output_fn(f"median end-to-end tool time : {median(meds):.4f}s "
              f"(median of {len(timings)} pair medians)")
    output_fn(f"findings {sum(t.findings for t in timings)}, "
              f"resolved {sum(t.resolved for t in timings)}, "
              f"emitted {sum(t.emitted for t in timings)}")
    if template_written:
        output_fn(f"manual baseline template written to {template} "
                  f"(fill in manual_minutes after the manual experiment)")
    else:
        output_fn(f"manual times file left untouched at {template}")
    output_fn(f"CSV written to {out_csv}")
    output_fn("=" * 64)
    return {"sample": [pair_id(p) for p in sample], "seed": seed,
            "timings": timings, "out_csv": str(out_csv),
            "template_written": template_written}


# ===========================================================================
# Report: manual baseline when available, literature baselines otherwise
# ===========================================================================
def _read_csv_rows(path: Path) -> List[Dict[str, str]]:
    with Path(path).open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def _load_tool_pair_rows(path: Path) -> List[Dict[str, str]]:
    path = Path(path)
    if not path.exists():
        raise ValueError(
            f"tool times CSV not found at {path}; run "
            f"'python scripts/evaluate_o4.py time' first")
    rows = [r for r in _read_csv_rows(path) if r.get("row") == "pair"]
    if not rows:
        raise ValueError(f"{path} contains no per-pair timing rows")
    return rows


def _positive_minutes(value: str, context: str) -> float:
    try:
        minutes = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{context}: not a number: {value!r}") from exc
    if minutes <= 0:
        raise ValueError(f"{context}: must be positive, got {minutes}")
    return minutes


def _report_manual(tool_rows, manual_rows, out_csv: Path,
                   output_fn) -> dict:
    tool_by_id = {r["pair_id"]: float(r["median_seconds"]) for r in tool_rows}
    filled = [r for r in manual_rows if (r.get("manual_minutes") or "").strip()]
    unfilled = [r["pair_id"] for r in manual_rows
                if not (r.get("manual_minutes") or "").strip()]

    rows: List[Dict[str, object]] = []
    reductions: List[float] = []
    matches = {"yes": 0, "no": 0, "unrecorded": 0}
    for row in filled:
        pid = row["pair_id"]
        if pid not in tool_by_id:
            raise ValueError(
                f"manual times name pair {pid} with no tool timing row; "
                f"re-run the time command or fix the pair id")
        minutes = _positive_minutes(row["manual_minutes"],
                                    f"manual_minutes for {pid}")
        manual_seconds = minutes * 60.0
        tool_seconds = tool_by_id[pid]
        reduction = (manual_seconds - tool_seconds) / manual_seconds
        reductions.append(reduction)
        match = (row.get("fix_matches_tool") or "").strip().lower()
        if match in ("y", "yes", "true", "1"):
            matches["yes"] += 1
        elif match in ("n", "no", "false", "0"):
            matches["no"] += 1
        else:
            matches["unrecorded"] += 1
        rows.append({
            "mode": "manual", "row": "pair", "pair_id": pid,
            "category": row.get("category", ""),
            "tool_seconds": _fmt(tool_seconds),
            "manual_minutes": f"{minutes:.3f}",
            "manual_seconds": _fmt(manual_seconds),
            "reduction": f"{reduction:.6f}",
            "meets_target": reduction >= RQ4_TARGET,
            "fix_matches_tool": row.get("fix_matches_tool", ""),
            "note": ""})

    med_reduction = median(reductions)
    meets = med_reduction >= RQ4_TARGET
    rows.append({
        "mode": "manual", "row": "summary", "pair_id": "ALL", "category": "",
        "tool_seconds": _fmt(median(tool_by_id[r["pair_id"]]
                                    for r in filled)),
        "manual_minutes": "",
        "manual_seconds": _fmt(median(
            _positive_minutes(r["manual_minutes"], r["pair_id"]) * 60.0
            for r in filled)),
        "reduction": f"{med_reduction:.6f}",
        "meets_target": meets,
        "fix_matches_tool": (f"yes={matches['yes']};no={matches['no']};"
                             f"unrecorded={matches['unrecorded']}"),
        "note": (f"median per-pair reduction over {len(filled)} pair(s); "
                 f"RQ4 target >= {RQ4_TARGET:.0%}; "
                 f"{len(unfilled)} sampled pair(s) without manual times")})
    _write_csv(out_csv, MANUAL_REPORT_FIELDS, rows)

    output_fn("=" * 64)
    output_fn("O4 - RQ4 time-reduction report (manual baseline)")
    output_fn("-" * 64)
    output_fn(f"pairs with manual times : {len(filled)}"
              f"/{len(manual_rows)}")
    if unfilled:
        output_fn(f"awaiting manual times   : {', '.join(unfilled)}")
    for row in rows[:-1]:
        output_fn(f"  {row['pair_id']}: tool {row['tool_seconds']}s vs "
                  f"manual {row['manual_minutes']}min -> reduction "
                  f"{float(row['reduction']):.1%}")
    output_fn(f"median time reduction   : {med_reduction:.1%} "
              f"(RQ4 target >= {RQ4_TARGET:.0%}: "
              f"{'met' if meets else 'NOT met'})")
    output_fn(f"fix matches tool        : yes {matches['yes']}, "
              f"no {matches['no']}, unrecorded {matches['unrecorded']}")
    output_fn(f"CSV written to {out_csv}")
    output_fn("=" * 64)
    return {"mode": "manual", "pairs": len(filled),
            "median_reduction": med_reduction, "meets_target": meets,
            "out_csv": str(out_csv)}


def _report_benchmarks(tool_rows, benchmarks_path: Path, out_csv: Path,
                       output_fn) -> dict:
    benchmarks_path = Path(benchmarks_path)
    if not benchmarks_path.exists():
        _write_csv(benchmarks_path, BENCHMARK_FIELDS, [])
        output_fn("=" * 64)
        output_fn("O4 - RQ4 report: no manual times and no benchmarks yet")
        output_fn("-" * 64)
        output_fn(f"Wrote an empty literature-baseline template to "
                  f"{benchmarks_path}.")
        output_fn("Fill it with published manual remediation times, one row "
                  "per source: source, task_description, reported_time_low, "
                  "reported_time_high (times in MINUTES). No values are "
                  "pre-filled: statistics and citations are never invented.")
        output_fn("=" * 64)
        return {"mode": "benchmark-template", "template": str(benchmarks_path)}

    tool_median = median(float(r["median_seconds"]) for r in tool_rows)
    bench_rows = _read_csv_rows(benchmarks_path)
    if not bench_rows:
        raise ValueError(
            f"{benchmarks_path} has no baseline rows; fill it in "
            f"(times in minutes) or provide manual_times.csv")

    rows: List[Dict[str, object]] = []
    results = []
    for row in bench_rows:
        source = row.get("source", "")
        low = _positive_minutes(row.get("reported_time_low"),
                                f"reported_time_low for {source!r}")
        high = _positive_minutes(row.get("reported_time_high"),
                                 f"reported_time_high for {source!r}")
        if high < low:
            raise ValueError(
                f"benchmark {source!r}: reported_time_high < "
                f"reported_time_low")
        red_low = (low * 60.0 - tool_median) / (low * 60.0)
        red_high = (high * 60.0 - tool_median) / (high * 60.0)
        results.append((source, row.get("task_description", ""),
                        low, high, red_low, red_high))
        rows.append({
            "mode": "benchmark", "row": "benchmark", "source": source,
            "task_description": row.get("task_description", ""),
            "reported_time_low_minutes": f"{low:.3f}",
            "reported_time_high_minutes": f"{high:.3f}",
            "tool_median_seconds": _fmt(tool_median),
            "reduction_vs_low": f"{red_low:.6f}",
            "reduction_vs_high": f"{red_high:.6f}",
            "meets_target_vs_low": red_low >= RQ4_TARGET,
            "meets_target_vs_high": red_high >= RQ4_TARGET})
    _write_csv(out_csv, BENCH_REPORT_FIELDS, rows)

    output_fn("=" * 64)
    output_fn("O4 - RQ4 time-reduction report (literature baselines; "
              "no manual times yet)")
    output_fn("-" * 64)
    output_fn("per-pair tool times (five-run medians):")
    for r in tool_rows:
        output_fn(f"  {r['pair_id']}: {float(r['median_seconds']):.4f}s")
    output_fn(f"tool median over {len(tool_rows)} pairs: {tool_median:.4f}s")
    output_fn("-" * 64)
    for source, task, low, high, red_low, red_high in results:
        output_fn(f"  {source} ({task}): {low:g}-{high:g} min -> "
                  f"reduction {red_low:.1%} to {red_high:.1%} "
                  f"(target >= {RQ4_TARGET:.0%}: "
                  f"{'met' if red_low >= RQ4_TARGET else 'NOT met'} at the "
                  f"conservative end)")
    output_fn(f"CSV written to {out_csv}")
    output_fn("=" * 64)
    return {"mode": "benchmark", "tool_median_seconds": tool_median,
            "benchmarks": results, "out_csv": str(out_csv)}


def command_report(out_dir, tool_times=None, manual=None, benchmarks=None,
                   output_fn=print) -> dict:
    """RQ4 report. If manual_times.csv exists and has at least one filled
    row, compute per-pair and median time reduction against the >= 50%
    target; otherwise present the tool times against the configurable
    literature baselines in benchmarks.csv (creating an EMPTY template if
    that file is missing - baseline values are the researcher's to source,
    never invented here)."""
    out_dir = Path(out_dir)
    tool_rows = _load_tool_pair_rows(
        Path(tool_times) if tool_times else out_dir / TOOL_TIMES_CSV)
    manual_path = Path(manual) if manual else out_dir / MANUAL_TIMES_CSV
    out_csv = out_dir / REPORT_CSV

    if manual_path.exists():
        manual_rows = _read_csv_rows(manual_path)
        if any((r.get("manual_minutes") or "").strip() for r in manual_rows):
            return _report_manual(tool_rows, manual_rows, out_csv, output_fn)
    return _report_benchmarks(
        tool_rows, Path(benchmarks) if benchmarks else out_dir / BENCHMARKS_CSV,
        out_csv, output_fn)


# ===========================================================================
# check-manual-fixes: the researcher's hand-written fixes, re-verified
# ===========================================================================
@dataclass(frozen=True)
class FixCheck:
    """One hand-written fix, judged by the EXISTING engine under the same
    resolution criteria as the tool's own repairs. `resolved` is None when
    there was nothing to judge (no fix artefacts, or the original pair has
    no finding of its category)."""
    pair_id: str
    category: str
    patched_files: Tuple[str, ...]
    target_before: int
    target_remaining: int
    new_findings: Tuple[str, ...]
    revealed_conflicts: Tuple[str, ...]
    security_ok: Optional[bool]
    resolved: Optional[bool]
    note: str

    def as_row(self) -> Dict[str, object]:
        return {
            "pair_id": self.pair_id,
            "category": self.category,
            "patched_files": ";".join(self.patched_files),
            "target_findings_before": self.target_before,
            "target_findings_remaining": self.target_remaining,
            "new_findings": ";".join(self.new_findings),
            "revealed_conflicts": ";".join(self.revealed_conflicts),
            "security_ok": "" if self.security_ok is None
            else self.security_ok,
            "resolved": "" if self.resolved is None else self.resolved,
            "note": self.note,
        }


def _keys(verdict) -> set:
    """(category, on-prem rule ref) per finding - the reverify oracle's
    stable conflict key."""
    return {(f.category, f.rules[-1]) for f in verdict.conflicts}


def _c_security(original_onprem, patched_onprem):
    """Z3 permit-growth certification for a manual Category C fix, reusing
    the shadow pass's check. Returns (security_ok, note); security_ok is
    None when it could not be decided (unmatched ACL or solver budget)."""
    by_name = {p.name: p for p in patched_onprem}
    matched = [(o, by_name[o.name]) for o in original_onprem
               if o.name in by_name]
    if not matched and len(original_onprem) == len(patched_onprem) == 1:
        matched = [(original_onprem[0], patched_onprem[0])]
    if len(matched) != len(original_onprem):
        return None, ("could not match every original ACL to the fix; "
                      "permit growth not certifiable")
    for orig, patched in matched:
        grows, undecided, _seconds = _permits_grow(orig, patched, TIMEOUT_MS)
        if undecided:
            return None, "permit-growth check undecided (solver budget)"
        if grows:
            return False, (f"fix GROWS the effective permit set of "
                           f"{orig.name} (security violation)")
    return True, ""


def judge_policies(pid: str, category: str, onprem_o, cloud_o,
                   onprem_p, cloud_p, patched_files=(),
                   verdict_o=None) -> FixCheck:
    """Judge patched CPM policies against the originals with the EXISTING
    engine. This is the single resolution oracle shared by
    `check_manual_fix` (patched artefact files, re-parsed) and the
    manual-experiment tool (structured CPM edits); there is no parallel
    checker.

    Resolution criteria mirror the tool's own (O3 spike sign-off):
      * B/D: every finding of the pair's category is gone and no new
        finding of any category appears;
      * C: no shadow remains, the Z3 permit-growth check certifies the fix
        security-preserving, and a newly visible cross-domain conflict is
        recorded as revealed, not as a failure.
    Both paths require conclusive post-repair verification.
    Refs are only stable when the fix edits the side the legal moves allow
    (cloud for B/D, on-prem order for C); an off-side edit shows up in
    `patched_files` and typically fails the comparison, which is correct.
    """
    patched = tuple(patched_files)
    if verdict_o is None:
        verdict_o = verify_policies(list(onprem_o), list(cloud_o), pid)
    target_before = sum(1 for f in verdict_o.conflicts
                        if f.category == category)

    def result(target_remaining=0, new=(), revealed=(), security_ok=None,
               resolved=None, note=""):
        return FixCheck(pid, category, patched, target_before,
                        target_remaining, tuple(new), tuple(revealed),
                        security_ok, resolved, note)

    verdict_p = verify_policies(list(onprem_p), list(cloud_p), pid)

    if target_before == 0:
        if verdict_o.undecided:
            return result(note="original verification inconclusive; "
                               "target absence unproved")
        return result(note=f"engine flags no Category {category} finding "
                           f"on the original pair; nothing to resolve")

    target_remaining = sum(1 for f in verdict_p.conflicts
                           if f.category == category)
    new_keys = _keys(verdict_p) - _keys(verdict_o)
    note_bits: List[str] = []
    if verdict_p.undecided:
        note_bits.append(f"post-repair verification inconclusive: "
                         f"{len(verdict_p.undecided)} undecided query(s)")

    if category == "C":
        revealed = tuple(sorted(f"{c}:{r}" for c, r in new_keys
                                if c in ("B", "D")))
        new = tuple(sorted(f"{c}:{r}" for c, r in new_keys if c == "C"))
        security_ok, sec_note = _c_security(list(onprem_o), list(onprem_p))
        if sec_note:
            note_bits.append(sec_note)
        if revealed:
            note_bits.append("reorder revealed a latent cross-domain "
                             "conflict (reported, not a failure)")
        resolved = (not verdict_p.undecided and target_remaining == 0 and not new
                    and security_ok is True)
    else:
        revealed = ()
        new = tuple(sorted(f"{c}:{r}" for c, r in new_keys))
        security_ok = None
        if any("cisco" in f or "onprem" in f for f in patched):
            note_bits.append("on-prem artefact edited: the legal B/D moves "
                             "are cloud-side only")
        resolved = not verdict_p.undecided and target_remaining == 0 and not new

    if target_remaining:
        note_bits.append(f"{target_remaining} Category {category} "
                         f"finding(s) remain")
    if new:
        note_bits.append("fix introduces new finding(s)")
    return result(target_remaining=target_remaining, new=new,
                  revealed=revealed, security_ok=security_ok,
                  resolved=resolved, note="; ".join(note_bits))


def check_manual_fix(pair_dir, fix_dir) -> FixCheck:
    """Judge one hand-written fix left as patched artefact files: the
    patched cisco.cfg and/or aws_export.json replace the pair's originals,
    both variants are parsed with the O1 parsers, and `judge_policies`
    (the shared oracle) compares the verdicts."""
    pair_dir = _require_unsealed(pair_dir)
    fix_dir = Path(fix_dir)
    pid = pair_id(pair_dir)
    category = pid[:1].upper()

    cisco_text = (pair_dir / "cisco.cfg").read_text(encoding="utf-8")
    aws_text = (pair_dir / "aws_export.json").read_text(encoding="utf-8")
    patched: List[str] = []
    patched_cisco, patched_aws = cisco_text, aws_text
    if (fix_dir / "cisco.cfg").exists():
        patched_cisco = (fix_dir / "cisco.cfg").read_text(encoding="utf-8")
        patched.append("cisco.cfg")
    if (fix_dir / "aws_export.json").exists():
        patched_aws = (fix_dir / "aws_export.json").read_text(
            encoding="utf-8")
        patched.append("aws_export.json")

    if not patched:
        return FixCheck(pid, category, (), 0, 0, (), (), None, None,
                        "no fix artefacts found (expected cisco.cfg "
                        "and/or aws_export.json)")

    onprem_o = CiscoAclParser(cisco_text).policies()
    cloud_o = AwsSgParser(json.loads(aws_text)).policies()
    verdict_o = verify_policies(onprem_o, cloud_o, pid)
    target_before = sum(1 for f in verdict_o.conflicts
                        if f.category == category)

    try:
        onprem_p = CiscoAclParser(patched_cisco).policies()
        cloud_p = AwsSgParser(json.loads(patched_aws)).policies()
    except Exception as exc:
        return FixCheck(pid, category, tuple(patched), target_before, 0,
                        (), (), None, False,
                        f"fix failed to parse: {exc}")
    return judge_policies(pid, category, onprem_o, cloud_o,
                          onprem_p, cloud_p, tuple(patched),
                          verdict_o=verdict_o)


def command_check_manual_fixes(corpus_root, fixes_dir, out_dir,
                               output_fn=print) -> dict:
    """Check every hand-written fix under `fixes_dir` (one sub-directory
    per pair, named pair_<id> or <id>) against its development pair and
    report resolved/unresolved per pair. Development partition only."""
    corpus_root = Path(corpus_root)
    fixes_dir = Path(fixes_dir)
    out_dir = Path(out_dir)
    if not fixes_dir.exists():
        output_fn(f"no fixes directory at {fixes_dir}; place each fix in "
                  f"{fixes_dir / 'pair_<ID>'} as a patched cisco.cfg "
                  f"and/or aws_export.json")
        return {"checked": 0, "resolved": 0, "out_csv": None}

    checks: List[FixCheck] = []
    for sub in sorted(d for d in fixes_dir.iterdir() if d.is_dir()):
        pid = (sub.name[len("pair_"):] if sub.name.startswith("pair_")
               else sub.name)
        pair_dir = corpus_root / DEV_PARTITION / f"pair_{pid}"
        if not pair_dir.exists():
            checks.append(FixCheck(pid, pid[:1].upper(), (), 0, 0, (), (),
                                   None, None,
                                   "no such development pair"))
            continue
        checks.append(check_manual_fix(pair_dir, sub))

    out_csv = out_dir / FIX_CHECKS_CSV
    _write_csv(out_csv, FIX_CHECK_FIELDS, [c.as_row() for c in checks])

    resolved = sum(1 for c in checks if c.resolved is True)
    judged = sum(1 for c in checks if c.resolved is not None)
    output_fn("=" * 64)
    output_fn("O4 - manual fixes re-verified with the existing engine")
    output_fn("-" * 64)
    for c in checks:
        if c.resolved is True:
            status = "RESOLVED"
        elif c.resolved is False:
            status = "UNRESOLVED"
        else:
            status = "NOT JUDGED"
        detail = f" ({'; '.join(filter(None, [', '.join(c.patched_files), c.note]))})"
        output_fn(f"  {c.pair_id}: {status}{detail}")
    output_fn(f"resolved {resolved}/{judged} judged fix(es) "
              f"({len(checks)} directory(ies) scanned)")
    output_fn(f"CSV written to {out_csv}")
    output_fn("=" * 64)
    return {"checked": len(checks), "judged": judged, "resolved": resolved,
            "out_csv": str(out_csv), "checks": checks}


# ===========================================================================
# Reference card for the manual baseline experiment
# ===========================================================================
REFERENCE_CARD = r"""# Manual repair reference card (O4 baseline experiment)

The legal, security-preserving repair moves per conflict category, with
the exact syntax the tool itself emits. The manual-baseline operator may
use ONLY these moves; anything that widens reachable traffic is out of
bounds. The timed baseline experiment is driven by
`python scripts/manual_experiment.py`, which presents each sampled pair,
runs the clock internally (pauses excluded) and records the fix; its
`--check` mode judges every recorded fix once all pairs are complete.
For ad-hoc checks outside the experiment, save a fix under
`results/manual_fixes/pair_<ID>/` as a patched `cisco.cfg` and/or
`aws_export.json`, then judge it with
`python scripts/evaluate_o4.py check-manual-fixes`.

## Ground rules (all categories)

- Tighten only. Never widen a permit; never delete or weaken a deny.
- Categories B and D are cloud-side repairs: the on-prem ACL is
  authoritative and must not be edited.
- Category C is an on-prem ordering repair: the ACL's effective permit
  set must not grow (a Z3 check certifies this during judging).
- A fix counts as resolved when the verifier reports the pair's
  category finding gone with nothing new introduced (for C, a newly
  visible cross-domain conflict is a reportable outcome, not a failure).

## Category B - permit/deny boundary (cloud permit vs explicit on-prem deny)

Moves (pick the smallest that clears the overlap):

1. Revoke the offending security-group permission outright.
2. Narrow its source CIDR out of the denied space (revoke the wide
   grant, authorise the narrower replacement).
3. Narrow its port range to exclude the denied ports (revoke and
   authorise likewise).

AWS CLI templates:

    aws ec2 revoke-security-group-ingress --group-id sg-XXXX \
      --ip-permissions '[{"IpProtocol":"tcp","FromPort":3306,"ToPort":3306,"IpRanges":[{"CidrIp":"0.0.0.0/0"}]}]'
    aws ec2 authorize-security-group-ingress --group-id sg-XXXX \
      --ip-permissions '[{"IpProtocol":"tcp","FromPort":3306,"ToPort":3306,"IpRanges":[{"CidrIp":"10.0.0.0/24"}]}]'

`aws_export.json` edit template (one entry in `IpPermissions` or
`IpPermissionsEgress` of the offending group):

    {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
     "IpRanges": [{"CidrIp": "10.0.0.0/24"}],
     "UserIdGroupPairs": [], "Ipv6Ranges": [], "PrefixListIds": []}

## Category D - policy drift (cloud permit with no on-prem counterpart)

Moves:

1. Narrow the drifting permit's source to the CIDR the on-prem ACL
   actually permits (revoke and authorise, templates as above).
2. Revoke the permit entirely when the ACL has no counterpart at all.

## Category C - shadow rule (ACL rule masked by an earlier rule)

Moves:

1. Reorder: move the masked rule ABOVE the first rule that masks it.
   Safe only when matching cannot grow the permit set (the usual case:
   a masked DENY moved above a broad permit). Making a masked deny fire
   may reveal a latent cross-domain conflict the shadow was hiding;
   report it, it is not a failed repair.
2. Remove: delete the masked rule when it is fully redundant (an
   earlier rule with the SAME action already covers it entirely).
   Never delete a deny to clear a shadow.

Cisco IOS template (full replacement ACL; the new order IS the fix):

    no ip access-list extended HYBRID-EDGE-IN
    ip access-list extended HYBRID-EDGE-IN
     deny tcp any 172.16.1.0 0.0.0.255 eq 3306
     permit tcp 10.0.0.0 0.0.0.255 172.16.1.0 0.0.0.255 eq 443
    !
    interface GigabitEthernet0/1
     ip access-group HYBRID-EDGE-IN in

Syntax notes (what the parser accepts): addresses are `any`,
`host A.B.C.D`, or `A.B.C.D wildcard-mask` (wildcard is the inverted
mask, /24 -> 0.0.0.255); ports are absent (all ports), `eq N`, or
`range LOW HIGH`; the implicit deny at the end of every ACL stays
implicit - do not write it.
"""


def command_reference_card(dest, output_fn=print) -> dict:
    """Write the one-page manual repair reference card (markdown)."""
    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(REFERENCE_CARD, encoding="utf-8")
    output_fn(f"manual repair reference card written to {dest}")
    return {"dest": str(dest)}


# ===========================================================================
# CLI
# ===========================================================================
def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="evaluate_o4",
        description="RQ4 time-reduction evaluation harness (work-plan O4); "
                    "development corpus only.")
    p.add_argument("--corpus-root", type=Path, default=None,
                   help="corpus directory (default: <repo>/corpus)")
    p.add_argument("--out-dir", type=Path, default=None,
                   help="results directory (default: <repo>/results)")
    sub = p.add_subparsers(dest="command", required=True)

    t = sub.add_parser("time", help="sample the pairs and measure the "
                                    "tool's end-to-end remediation time")
    t.add_argument("--runs", type=int, default=DEFAULT_RUNS,
                   help=f"repetitions for the median (default {DEFAULT_RUNS})")
    t.add_argument("--seed", type=int, default=SAMPLE_SEED,
                   help=f"documented sampling seed (default {SAMPLE_SEED}, "
                        f"the proposal run seed)")

    s = sub.add_parser("sample", help="print the seeded sample only")
    s.add_argument("--seed", type=int, default=SAMPLE_SEED)

    r = sub.add_parser("report", help="RQ4 reduction report (manual times "
                                      "when filled in, else literature "
                                      "baselines)")
    r.add_argument("--tool-times", type=Path, default=None)
    r.add_argument("--manual", type=Path, default=None)
    r.add_argument("--benchmarks", type=Path, default=None)

    c = sub.add_parser("check-manual-fixes", aliases=["check_manual_fixes"],
                       help="re-verify hand-written fixes and report "
                            "resolved/unresolved per pair")
    c.add_argument("--fixes-dir", type=Path, default=None,
                   help=f"fix directory (default: "
                        f"<repo>/results/{FIXES_DIRNAME})")

    rc = sub.add_parser("reference-card", aliases=["reference_card"],
                        help="write the manual repair reference card")
    rc.add_argument("--dest", type=Path, default=None,
                    help=f"output path (default: "
                         f"<repo>/docs/{REFERENCE_CARD_NAME})")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)
    repo = _repo_root()
    corpus_root = args.corpus_root or (repo / "corpus")
    out_dir = args.out_dir or (repo / "results")
    command = args.command.replace("_", "-")
    if command == "time":
        command_time(corpus_root, out_dir, runs=args.runs, seed=args.seed)
    elif command == "sample":
        command_sample(corpus_root, seed=args.seed)
    elif command == "report":
        command_report(out_dir, tool_times=args.tool_times,
                       manual=args.manual, benchmarks=args.benchmarks)
    elif command == "check-manual-fixes":
        fixes_dir = args.fixes_dir or (out_dir / FIXES_DIRNAME)
        command_check_manual_fixes(corpus_root, fixes_dir, out_dir)
    elif command == "reference-card":
        dest = args.dest or (repo / "docs" / REFERENCE_CARD_NAME)
        command_reference_card(dest)
    return 0
