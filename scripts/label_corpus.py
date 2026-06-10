"""Two-step corpus labelling tool (work-plan activity O1.5).

The corpus ships with a constructed ground-truth label per pair
(`intended.json`, written by the generator). To guard against the
generator and the evaluation sharing a blind spot, O1.5 adds an
independent human label produced WITHOUT sight of the ground truth, then
reconciles the two. This is the inter-rater style check described in the
proposal's evaluation protocol (Chapter 3): a blind human pass, followed
by adjudication against the constructed intent, with every disagreement
explicitly resolved.

Step one (blind), default mode
------------------------------
Iterates the development pairs in a seeded random order (so the labeller
is not primed by the A.., B.., C.., D.. category ordering), shows
`cisco.cfg` and `aws_export.json` side by side, and prompts for: conflict
present (y/n), category (A/B/C/D), the rules involved (free text) and a
one-line rationale. Each verdict is written to `label_step1.json` in the
pair folder with a timestamp. This mode NEVER reads or displays
`intended.json`. You may quit at any prompt (progress is saved) and
resume later; pairs that already have `label_step1.json` are skipped.

Step two (--reconcile)
----------------------
Compares each `label_step1.json` against `intended.json` and writes
`label_final.json`: an agreed label where the blind category and
conflict verdict match the ground truth, or a disagreement record that
requires a resolution note from you before it counts as done. Prints a
summary: agreement rate and disagreements broken down by ground-truth
category. Re-running skips pairs already settled and re-prompts any
deferred disagreement.

Seal discipline (CLAUDE.md constraint 7)
----------------------------------------
Only `corpus/dev/` is ever touched. The held-out pairs are NOT labelled
until milestone M5; this tool never enumerates `corpus/heldout/`.
"""

from __future__ import annotations

import argparse
import json
import random
import sys
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence

DEFAULT_SEED = 6892        # same documented seed as the corpus build
CATEGORIES = ("A", "B", "C", "D")

# sentinels returned by the per-pair prompt loop
QUIT = object()
SKIP = object()

InputFn = Callable[[str], str]
OutputFn = Callable[..., None]
NowFn = Callable[[], str]


# ===========================================================================
# Filesystem helpers (development partition only -- never heldout)
# ===========================================================================
def default_corpus_root() -> Path:
    return Path(__file__).resolve().parents[1] / "corpus"


def find_dev_pairs(corpus_root: Path) -> List[Path]:
    """Every pair directory under corpus/dev (sorted). The held-out
    partition is deliberately not enumerated (sealed until M5)."""
    base = Path(corpus_root) / "dev"
    if not base.exists():
        return []
    return [d for d in sorted(base.iterdir())
            if d.is_dir() and d.name.startswith("pair_")]


def pair_id(pair_dir: Path) -> str:
    return pair_dir.name[len("pair_"):]


def step1_order(corpus_root: Path, seed: int) -> List[Path]:
    """Deterministic seeded shuffle of the dev pairs for blind labelling."""
    pairs = find_dev_pairs(corpus_root)
    random.Random(seed).shuffle(pairs)
    return pairs


def _utc_now() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat()


# ===========================================================================
# Display (step one). NB: intended.json is never read here.
# ===========================================================================
def render_side_by_side(left: str, right: str, width: int = 120) -> str:
    half = max(20, (width - 3) // 2)
    L = left.splitlines() or [""]
    R = right.splitlines() or [""]
    rows = []
    for i in range(max(len(L), len(R))):
        l = (L[i] if i < len(L) else "")[:half].ljust(half)
        r = (R[i] if i < len(R) else "")[:half]
        rows.append(f"{l} | {r}")
    return "\n".join(rows)


def display_pair(pair_dir: Path, output_fn: OutputFn, width: int = 120) -> None:
    """Show the on-prem and cloud halves side by side. Reads ONLY
    cisco.cfg and aws_export.json -- never intended.json."""
    cisco_p = pair_dir / "cisco.cfg"
    aws_p = pair_dir / "aws_export.json"
    cisco = (cisco_p.read_text(encoding="utf-8")
             if cisco_p.exists() else "(cisco.cfg missing)")
    aws = (aws_p.read_text(encoding="utf-8")
           if aws_p.exists()
           else "(aws_export.json missing - run realise_corpus.py)")
    half = max(20, (width - 3) // 2)
    output_fn("=" * width)
    output_fn(f"PAIR {pair_id(pair_dir)}   [{pair_dir.parent.name}]")
    output_fn("-" * width)
    output_fn(f"{'cisco.cfg (on-prem ACL)'.ljust(half)} | "
              f"aws_export.json (cloud SG)")
    output_fn(render_side_by_side(cisco, aws, width))
    output_fn("=" * width)


# ===========================================================================
# Step one: blind verdict collection
# ===========================================================================
def _ask_choice(input_fn: InputFn, output_fn: OutputFn, prompt: str,
                choices: set, allow_quit_skip: bool = False):
    while True:
        ans = input_fn(prompt).strip().lower()
        if allow_quit_skip and ans == "q":
            return QUIT
        if allow_quit_skip and ans == "s":
            return SKIP
        if ans in choices:
            return ans
        extra = " (or q=quit, s=skip)" if allow_quit_skip else ""
        output_fn(f"  please enter one of: "
                  f"{', '.join(sorted(choices))}{extra}")


def collect_verdict(pair_dir: Path, input_fn: InputFn, output_fn: OutputFn,
                    now_fn: NowFn):
    """Prompt for one blind verdict. Returns a verdict dict, or the QUIT
    / SKIP sentinel. Does not consult any ground truth."""
    cp = _ask_choice(input_fn, output_fn,
                     "Conflict present? (y/n, q=quit, s=skip): ",
                     {"y", "n"}, allow_quit_skip=True)
    if cp is QUIT or cp is SKIP:
        return cp
    cat = _ask_choice(input_fn, output_fn, "Category (A/B/C/D): ",
                      {"a", "b", "c", "d"})
    involved = input_fn("Involved rules (free text): ").strip()
    rationale = input_fn("One-line rationale: ").strip()
    return {
        "pair_id": pair_id(pair_dir),
        "conflict_present": cp == "y",
        "category": cat.upper(),
        "involved_rules": involved,
        "rationale": rationale,
        "labelled_at": now_fn(),
        "step": "step1-blind",
    }


def run_step1(corpus_root: Path, seed: int = DEFAULT_SEED,
              input_fn: InputFn = input, output_fn: OutputFn = print,
              now_fn: NowFn = _utc_now, width: int = 120) -> int:
    """Blind labelling pass. Returns the number of pairs newly labelled."""
    order = step1_order(corpus_root, seed)
    pending = [p for p in order if not (p / "label_step1.json").exists()]
    done = len(order) - len(pending)
    output_fn(f"O1.5 step one (blind): {len(pending)} pair(s) to label, "
              f"{done} already done.")
    labelled = 0
    for pair in pending:
        display_pair(pair, output_fn, width)
        verdict = collect_verdict(pair, input_fn, output_fn, now_fn)
        if verdict is QUIT:
            output_fn("quitting; progress saved.")
            break
        if verdict is SKIP:
            output_fn(f"skipped {pair.name} (not written).")
            continue
        (pair / "label_step1.json").write_text(
            json.dumps(verdict, indent=2) + "\n", encoding="utf-8")
        labelled += 1
        output_fn(f"saved {pair.name}/label_step1.json")
    output_fn(f"step one complete: {labelled} new label(s) this session.")
    return labelled


# ===========================================================================
# Step two: reconciliation against the constructed ground truth
# ===========================================================================
def _is_done(final: dict) -> bool:
    return (final.get("status") == "agreed"
            or bool(final.get("resolution_note")))


def reconcile_pair(pair_dir: Path, input_fn: InputFn, output_fn: OutputFn,
                   now_fn: NowFn) -> dict:
    step1 = json.loads(
        (pair_dir / "label_step1.json").read_text(encoding="utf-8"))
    intended_p = pair_dir / "intended.json"
    if not intended_p.exists():
        raise FileNotFoundError(
            f"{pair_dir.name}: intended.json missing; cannot reconcile")
    intended = json.loads(intended_p.read_text(encoding="utf-8"))

    truth_cat = intended["category"]
    truth_cp = bool(intended["conflict_present"])
    agree = (step1["category"] == truth_cat
             and bool(step1["conflict_present"]) == truth_cp)

    base = {
        "pair_id": step1["pair_id"],
        "human": {
            "category": step1["category"],
            "conflict_present": bool(step1["conflict_present"]),
            "involved_rules": step1.get("involved_rules", ""),
            "rationale": step1.get("rationale", ""),
        },
        "ground_truth": {
            "category": truth_cat,
            "conflict_present": truth_cp,
            "conflict_type": intended.get("conflict_type"),
            "rationale": intended.get("rationale"),
        },
        "reconciled_at": now_fn(),
    }

    if agree:
        final = {**base, "status": "agreed", "category": truth_cat,
                 "conflict_present": truth_cp, "resolution_note": None}
    else:
        note = input_fn(
            f"DISAGREEMENT on {step1['pair_id']}: you said "
            f"{step1['category']}/conflict={bool(step1['conflict_present'])}, "
            f"ground truth {truth_cat}/conflict={truth_cp}.\n"
            f"Resolution note (blank to defer): ").strip()
        final = {**base,
                 "status": "resolved" if note else "disagreement",
                 "category": truth_cat, "conflict_present": truth_cp,
                 "resolution_note": note or None}

    (pair_dir / "label_final.json").write_text(
        json.dumps(final, indent=2) + "\n", encoding="utf-8")
    return final


def summarise(dev_pairs: Sequence[Path], step1_pairs: Sequence[Path],
              results: Sequence[dict]) -> dict:
    agreements = [r for r in results if r["status"] == "agreed"]
    disagreements = [r for r in results if r["status"] != "agreed"]
    resolved = [r for r in disagreements if r.get("resolution_note")]
    unresolved = [r for r in disagreements if not r.get("resolution_note")]
    by_cat: Dict[str, int] = {}
    for r in disagreements:
        c = r["ground_truth"]["category"]
        by_cat[c] = by_cat.get(c, 0) + 1
    reconciled = len(results)
    rate = len(agreements) / reconciled if reconciled else 0.0
    return {
        "dev_pairs_total": len(dev_pairs),
        "step1_labelled": len(step1_pairs),
        "reconciled": reconciled,
        "agreements": len(agreements),
        "disagreements": len(disagreements),
        "resolved_disagreements": len(resolved),
        "unresolved_disagreements": len(unresolved),
        "agreement_rate": rate,
        "disagreements_by_category": by_cat,
    }


def _print_report(s: dict, output_fn: OutputFn) -> None:
    output_fn("")
    output_fn("=" * 60)
    output_fn("O1.5 reconciliation report")
    output_fn("-" * 60)
    output_fn(f"dev pairs total        : {s['dev_pairs_total']}")
    output_fn(f"blind-labelled (step1) : {s['step1_labelled']}")
    output_fn(f"reconciled             : {s['reconciled']}")
    output_fn(f"agreements             : {s['agreements']}")
    output_fn(f"disagreements          : {s['disagreements']} "
              f"(resolved {s['resolved_disagreements']}, "
              f"unresolved {s['unresolved_disagreements']})")
    output_fn(f"agreement rate         : {s['agreement_rate']:.1%}")
    if s["disagreements_by_category"]:
        output_fn("disagreements by ground-truth category:")
        for c in sorted(s["disagreements_by_category"]):
            output_fn(f"    {c}: {s['disagreements_by_category'][c]}")
    if s["unresolved_disagreements"]:
        output_fn(f"NOTE: {s['unresolved_disagreements']} disagreement(s) "
                  f"await a resolution note before counting as done.")
    output_fn("=" * 60)


def run_reconcile(corpus_root: Path, input_fn: InputFn = input,
                  output_fn: OutputFn = print,
                  now_fn: NowFn = _utc_now) -> dict:
    dev_pairs = find_dev_pairs(corpus_root)
    step1_pairs = [p for p in dev_pairs if (p / "label_step1.json").exists()]
    if not step1_pairs:
        output_fn("no label_step1.json found; run step one (blind) first.")
    results: List[dict] = []
    for pair in step1_pairs:
        final_p = pair / "label_final.json"
        if final_p.exists():
            existing = json.loads(final_p.read_text(encoding="utf-8"))
            if _is_done(existing):
                results.append(existing)        # resume: already settled
                continue
        results.append(reconcile_pair(pair, input_fn, output_fn, now_fn))
    summary = summarise(dev_pairs, step1_pairs, results)
    _print_report(summary, output_fn)
    return summary


# ===========================================================================
# CLI
# ===========================================================================
def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Two-step blind labelling of the development corpus.")
    p.add_argument("--reconcile", action="store_true",
                   help="step two: reconcile blind labels against intended.json")
    p.add_argument("--corpus-root", type=Path, default=None,
                   help="corpus directory (default: <repo>/corpus)")
    p.add_argument("--seed", type=int, default=DEFAULT_SEED,
                   help=f"shuffle seed for blind order (default {DEFAULT_SEED})")
    p.add_argument("--width", type=int, default=120,
                   help="side-by-side display width (default 120)")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)
    corpus_root = args.corpus_root or default_corpus_root()
    if args.reconcile:
        run_reconcile(corpus_root)
    else:
        run_step1(corpus_root, seed=args.seed, width=args.width)
    return 0


if __name__ == "__main__":
    sys.exit(main())
