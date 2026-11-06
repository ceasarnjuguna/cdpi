#!/usr/bin/env python3
"""Verify CDPI's recorded evidence and recompute its descriptive results.

The script reads committed records only. It does not import the CDPI
package, run a solver, read the held-out partition, use the network or
contact a cloud API. It writes nothing unless --out names a new directory
outside the repository.

Run from any directory:

    python -B tools/verify_recorded_evidence.py            # text report
    python -B tools/verify_recorded_evidence.py --json     # JSON report
    python -B tools/verify_recorded_evidence.py --out /tmp/cdpi-evidence-check-1

The exit status is 0 only when every check matches the accepted values.
Checks that need Git history (the frozen-core comparison) are reported as
skipped, not passed, when Git or commit b310a25 is unavailable.
"""
import argparse
import csv
import gzip
import hashlib
import json
import math
import statistics
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FROZEN = "b310a2548d90157210fafd2f79aaefcf51c18910"
SUMS = ROOT / "evidence" / "RECORDED-EVIDENCE-SHA256SUMS"
DEV_REPRO = ROOT / "evidence" / "dev-reproduction-20261105T090120Z-31b4c38d"
CURATED = ("analysis/rq1-comparison.json", "analysis/rq3-attempts.json",
           "analysis/rq3-summary.json")


class Report:
    def __init__(self):
        self.rows = []

    def check(self, section, name, observed, expected):
        ok = observed == expected
        self.rows.append({"section": section, "check": name, "observed": observed,
                          "expected": expected, "status": "pass" if ok else "FAIL"})

    def note(self, section, name, value):
        self.rows.append({"section": section, "check": name, "observed": value,
                          "expected": None, "status": "info"})

    def skip(self, section, name, reason):
        self.rows.append({"section": section, "check": name, "observed": reason,
                          "expected": None, "status": "skipped"})

    @property
    def failed(self):
        return [r for r in self.rows if r["status"] == "FAIL"]


def path(rel):
    """Resolve a repository path and refuse the held-out partition."""
    p = (ROOT / rel).resolve()
    if "heldout" in p.relative_to(ROOT).parts:
        raise PermissionError(f"refusing to read the held-out partition: {rel}")
    return p


def sha256(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def rows(rel):
    with path(rel).open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def load(rel):
    return json.loads(path(rel).read_text(encoding="utf-8"))


# Exact Clopper-Pearson interval using only the standard library.
def _binom_cdf(k, n, p):
    if k < 0:
        return 0.0
    if k >= n:
        return 1.0
    return sum(math.comb(n, i) * p ** i * (1 - p) ** (n - i) for i in range(k + 1))


def _solve(f, target):
    """Find p in [0, 1] where the decreasing function f(p) equals target."""
    lo, hi = 0.0, 1.0
    for _ in range(200):
        mid = (lo + hi) / 2
        if f(mid) > target:
            lo = mid
        else:
            hi = mid
    return (lo + hi) / 2


def clopper_pearson(x, n, alpha=0.05):
    lower = 0.0 if x == 0 else _solve(lambda p: _binom_cdf(x - 1, n, p), 1 - alpha / 2)
    upper = 1.0 if x == n else _solve(lambda p: _binom_cdf(x, n, p), alpha / 2)
    return [round(lower, 3), round(upper, 3)]


def git(*args):
    return subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, check=True)


def git_available():
    try:
        git("cat-file", "-e", f"{FROZEN}^{{commit}}")
        return True
    except (OSError, subprocess.CalledProcessError):
        return False


def check_hashes(r, have_git):
    s = "integrity"
    entries = [line.split("  ", 1) for line in SUMS.read_text(encoding="utf-8").splitlines()
               if line and not line.startswith("#")]
    bad = [name for digest, name in entries if sha256(path(name)) != digest]
    r.check(s, "recorded files matching RECORDED-EVIDENCE-SHA256SUMS",
            len(entries) - len(bad), len(entries))
    if bad:
        r.note(s, "mismatched files", bad[:20])

    sums = (DEV_REPRO / "SHA256SUMS").read_text(encoding="utf-8").splitlines()
    listed = {name: digest for digest, name in (line.split("  ", 1) for line in sums)}
    r.check(s, "development-reproduction package manifest SHA-256",
            sha256(DEV_REPRO / "SHA256SUMS"),
            "dcf4619180fc3a94ed24890e89f36b1625eaffdd517c30b33ef633ca203f51d0")
    r.check(s, "curated reproduction files listed in that manifest",
            sum(listed.get(name) == sha256(DEV_REPRO / name) for name in CURATED), len(CURATED))

    if not have_git:
        r.skip(s, "unchanged since frozen commit b310a25", "Git history unavailable")
        r.skip(s, "55-file RQ2 source snapshot equals b310a25", "Git history unavailable")
        return
    same = total = 0
    for digest, name in entries:
        try:
            blob = git("cat-file", "blob", f"{FROZEN}:{name}").stdout
        except subprocess.CalledProcessError:
            continue  # added after the frozen commit (curated evidence)
        total += 1
        same += hashlib.sha256(blob).hexdigest() == digest
    r.check(s, "recorded results/corpus files identical at b310a25", same, total)
    fingerprint = load("benchmarks/rq2/source-fingerprint.json")["files"]
    match = sum(hashlib.sha256(git("cat-file", "blob", f"{FROZEN}:{name}").stdout).hexdigest()
                == digest for name, digest in fingerprint.items())
    r.check(s, "55-file RQ2 source snapshot equals b310a25", match, 55)


def check_rq1(r):
    s = "RQ1 development"
    data = rows("results/rq1_pairs.csv")
    out = Counter(row["outcome"] for row in data)
    tp, fp, fn, tn = out["TP"], out["FP"], out["FN"], out["TN"]
    r.check(s, "pairs", len(data), 90)
    r.check(s, "labelled A/B/C/D", dict(Counter(row["labelled_category"] for row in data)),
            {"A": 23, "B": 23, "C": 22, "D": 22})
    r.check(s, "TP/FP/FN/TN", [tp, fp, fn, tn], [67, 0, 0, 23])
    r.check(s, "F1", round(2 * tp / (2 * tp + fp + fn), 3), 1.0)
    r.check(s, "precision 95% Clopper-Pearson", clopper_pearson(tp, tp + fp), [0.946, 1.0])
    comparison = load(DEV_REPRO.relative_to(ROOT) / "analysis/rq1-comparison.json")
    r.check(s, "individual findings B/C/D", comparison["findings_by_category"],
            {"B": 33, "C": 32, "D": 22})
    r.check(s, "secondary C findings on B pairs",
            len(comparison["secondary_C_detected_not_attempted"]), 10)
    agree = 0
    pairs = sorted(p for p in path("corpus/dev").iterdir() if p.is_dir())
    for p in pairs:
        final = json.loads((p / "label_final.json").read_text(encoding="utf-8"))
        intent = json.loads((p / "intended.json").read_text(encoding="utf-8"))
        agree += final["category"] == intent["category"]
    r.check(s, "final reference label equals construction intent", agree, len(pairs))


def check_rq2(r):
    s = "RQ2"
    proc = subprocess.run([sys.executable, "-B", str(path("benchmarks/rq2/reproduce.py")),
                           "verify"], capture_output=True, text=True)
    if proc.returncode:
        r.check(s, "benchmark package verify", proc.stderr.strip()[-300:], "ok")
    else:
        v = json.loads(proc.stdout)
        r.check(s, "benchmark inventory and 96 regenerated workloads",
                [v["generated_workloads_identical"], v["execution_authorised"]], [96, False])
    with gzip.open(path("benchmarks/rq2/results/raw-primary.jsonl.gz"), "rt",
                   encoding="utf-8") as f:
        recs = [json.loads(line) for line in f]
    timed = [x for x in recs if x["phase"] == "timed"]
    two = [x for x in timed if x["architecture"] == "two_pass"]
    smt = [x for x in timed if x["architecture"] == "smt_only"]
    r.check(s, "executions including warm-ups", len(recs), 2112)
    r.check(s, "workloads", len({x["workload"] for x in recs}), 96)
    r.check(s, "measured two-pass runs ok and under 5 s",
            [len(two), sum(x["status"] == "ok" and x["wall_seconds"] < 5.0 for x in two)],
            [960, 960])
    r.check(s, "maximum two-pass latency (s)", round(max(x["wall_seconds"] for x in two), 6),
            2.636803)
    r.check(s, "maximum SMT-only latency (s)", round(max(x["wall_seconds"] for x in smt), 6),
            2.918878)
    med = defaultdict(dict)
    for x in timed:
        med[x["workload"]].setdefault(x["architecture"], []).append(x["wall_seconds"])
    lower = Counter("two_pass" if statistics.median(v["two_pass"]) < statistics.median(v["smt_only"])
                    else "smt_only" for v in med.values())
    r.check(s, "lower workload median: two-pass / SMT-only",
            [lower["two_pass"], lower["smt_only"]], [69, 27])
    comps = load("benchmarks/rq2/results/comparisons.json")
    r.check(s, "architecture comparisons with matching findings",
            [len(comps), sum(c["findings_match"] for c in comps)], [1056, 1056])


def check_rq3(r):
    s = "RQ3 development"
    attempts = load(DEV_REPRO.relative_to(ROOT) / "analysis/rq3-attempts.json")
    by = defaultdict(Counter)
    for a in attempts:
        c = a["category"]
        by["attempts"][c] += 1
        by["eliminated"][c] += a["condition2_target_eliminated"]
        by["strict"][c] += a["strict_three_condition_success"]
        by["whole_pair"][c] += a["whole_pair_conflict_free_in_scope"]
        derived = (a["condition1_valid_output"] and a["condition2_target_eliminated"]
                   and a["condition3_no_new_findings"] and a["patched_conclusive"])
        by["derived_agrees"]["all"] += derived == a["strict_three_condition_success"]
    n = len(attempts)
    strict = sum(by["strict"].values())
    whole = sum(by["whole_pair"].values())
    r.check(s, "attempts B/C/D", dict(by["attempts"]), {"B": 33, "C": 22, "D": 22})
    r.check(s, "targets eliminated", sum(by["eliminated"].values()), 77)
    r.check(s, "strict three-condition successes B/C/D",
            [by["strict"]["B"], by["strict"]["C"], by["strict"]["D"]], [33, 0, 22])
    r.check(s, "strict success and 95% CI", [strict, n, clopper_pearson(strict, n)],
            [55, 77, [0.6, 0.812]])
    r.check(s, "strict flag equals its three conditions", by["derived_agrees"]["all"], n)
    r.check(s, "whole pair conflict-free (in scope) and 95% CI",
            [whole, clopper_pearson(whole, n)], [35, [0.341, 0.572]])
    c_new = Counter(str(k[0]) for a in attempts if a["category"] == "C"
                    for k in a["new_finding_keys"])
    r.check(s, "C reorder repairs introducing a new B finding", dict(c_new), {"B": 22})
    historical = sum(row["resolved"] == "True" for cat in "bcd"
                     for row in rows(f"results/synth_{cat}_spike.csv"))
    r.check(s, "historical runner 'resolved' indicator", historical, 77)

    change = {(row["pair_id"], int(row["finding_index"])): row["corrective_cpm"]
              for row in rows("results/synth_b_spike.csv")}
    seen, distinct, distinct_strict = set(), 0, 0
    for a in attempts:
        key = (a["pair_id"], change.get((a["pair_id"], a["finding_index"]), a["finding_index"])) \
            if a["category"] == "B" else (a["pair_id"], a["category"], a["finding_index"])
        if key in seen:
            continue
        seen.add(key)
        distinct += 1
        distinct_strict += a["strict_three_condition_success"]
    r.check(s, "distinct-repair sensitivity and 95% CI",
            [distinct_strict, distinct, clopper_pearson(distinct_strict, distinct)],
            [45, 67, [0.546, 0.782]])
    r.check(s, "all-detected-finding sensitivity (87 findings) and 95% CI",
            [strict, 87, clopper_pearson(strict, 87)], [55, 87, [0.522, 0.733]])


def check_rq4(r):
    s = "RQ4"
    manual = {row["pair_id"]: float(row["manual_minutes"]) * 60
              for row in rows("results/manual_times.csv")}
    tool = {row["pair_id"]: float(row["median_seconds"])
            for row in rows("results/rq4_tool_times.csv") if row["row"] == "pair"}
    r.check(s, "cases B/C/D", dict(Counter(p[0] for p in manual)), {"B": 4, "C": 3, "D": 3})
    r.check(s, "median manual time (s)", round(statistics.median(manual.values()), 2), 113.22)
    r.check(s, "median tool time (s)", round(statistics.median(tool.values()), 4), 0.1707)
    total = 1 - sum(tool.values()) / sum(manual.values())
    r.check(s, "total elapsed-time reduction (%)", round(100 * total, 2), 99.87)
    per_case = statistics.median(1 - tool[p] / manual[p] for p in manual)
    r.check(s, "median per-case reduction (%)", round(100 * per_case, 2), 99.88)
    check = rows("manual_experiment/check_report.csv")
    eliminated = [c for c in check if c["resolved"] == "True"]
    strict = [c for c in eliminated if "revealed" not in c["note"]]
    diagnosis = [c for c in check if c["category_match"] == "True"]
    joint = [c for c in strict if c["category_match"] == "True"]
    r.check(s, "manual edits eliminating their target", len(eliminated), 6)
    r.check(s, "manual edits meeting the strict no-new-finding criterion", len(strict), 3)
    r.check(s, "manual diagnoses matching the reference", len(diagnosis), 7)
    r.check(s, "strict manual repair with correct diagnosis", len(joint), 2)


def render(r):
    lines, section = [], None
    for row in r.rows:
        if row["section"] != section:
            section = row["section"]
            lines.append(f"\n[{section}]")
        mark = {"pass": "ok  ", "FAIL": "FAIL", "info": "info", "skipped": "skip"}[row["status"]]
        detail = row["observed"] if row["status"] != "FAIL" else \
            f"{row['observed']} (expected {row['expected']})"
        lines.append(f"  {mark} {row['check']}: {detail}")
    counts = Counter(row["status"] for row in r.rows)
    lines.append(f"\n{counts['pass']} passed, {len(r.failed)} failed, "
                 f"{counts['skipped']} skipped. No evaluation was executed.")
    return "\n".join(lines).lstrip()


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    parser.add_argument("--out", type=Path,
                        help="new directory, outside the repository, for a JSON receipt")
    args = parser.parse_args()
    if args.out is not None:
        out = args.out.resolve()
        if out == ROOT or ROOT in out.parents:
            parser.error("--out must be outside the repository so recorded evidence is never touched")
        if out.exists():
            parser.error("--out must name a directory that does not exist yet")

    r = Report()
    have_git = git_available()
    check_hashes(r, have_git)
    check_rq1(r)
    check_rq2(r)
    check_rq3(r)
    check_rq4(r)

    if args.json:
        print(json.dumps(r.rows, indent=1))
    else:
        print(render(r))
    if args.out is not None:
        args.out.mkdir(parents=True)
        receipt = {"frozen_commit": FROZEN, "git_checks": have_git, "rows": r.rows,
                   "failed": len(r.failed), "evaluation_executed": False}
        (args.out / "evidence-check.json").write_text(json.dumps(receipt, indent=1) + "\n",
                                                      encoding="utf-8")
    return 1 if r.failed else 0


if __name__ == "__main__":
    sys.exit(main())
