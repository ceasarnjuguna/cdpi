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
is not primed by the A.., B.., C.., D.. category ordering) and shows, for
each pair: an anonymised sequential identity ("pair 17 of 90"), the full
`cisco.cfg` (untruncated), and a mechanically summarised cloud-rule table
derived from `aws_export.json` (one row per rule peer: direction,
protocol, port range, CIDR). The raw cloud JSON is available on demand by
pressing 'j'. Then prompts for: conflict present (y/n), category
(A/B/C/D), the rules involved (free text) and a one-line rationale. Each
verdict is written to `label_step1.json` in the pair folder with a
timestamp and the REAL pair id (so step two can match it).

Blinding (display only; corpus files are never modified)
--------------------------------------------------------
Anything that encodes the category or the generator's construction intent
is masked on screen:
  * the real pair id is replaced by the sequential index (the first
    letter of the pair id IS the category), including where the id is
    embedded in the Cisco hostname and ACL name;
  * the cloud summary and the raw-JSON view suppress GroupName, the SG
    Description, Tags, and per-rule IpRange Descriptions, because the
    generator authors those strings with the intent baked in (e.g.
    "(permit/deny boundary conflict)", "CONFLICT allow postgresql").
Summarising is mechanical reformatting only; no judgement is applied.

Known unblinded pairs
---------------------
Pair C25 was displayed in full during tool debugging (a smoke test) and
therefore cannot be treated as a genuine blind observation. It is listed
in UNBLINDED_PAIRS: its labels are stamped `blind=false`, and step two
reports such pairs separately so they can be excluded from the blind
agreement statistic. Any other pair ever seen unblinded must be added to
that set.

Step two (--reconcile)
----------------------
Compares each `label_step1.json` against `intended.json` and writes
`label_final.json`: an agreed label where the blind category and conflict
verdict match the ground truth, or a disagreement record that requires a
resolution note before it counts as done. Prints a summary: agreement
rate (overall and blind-only), non-blind count, and disagreements broken
down by ground-truth category. Re-running skips settled pairs and
re-prompts any deferred disagreement.

Seal discipline (CLAUDE.md constraint 7)
----------------------------------------
Only `corpus/dev/` is ever touched. The held-out pairs are NOT labelled
until milestone M5; this tool never enumerates `corpus/heldout/`.
"""

from __future__ import annotations

import argparse
import json
import random
import re
import sys
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence

DEFAULT_SEED = 6892        # same documented seed as the corpus build
DEFAULT_WIDTH = 100
CATEGORIES = ("A", "B", "C", "D")

# Pairs that have been seen unblinded and so cannot count as blind labels.
# C25 was shown in full during a tool smoke test (see module docstring).
UNBLINDED_PAIRS = frozenset({"C25"})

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
# Blinding + mechanical cloud summary (step one display)
# ===========================================================================
def mask_pair_id_in_text(text: str, real_pid: str, anon: str) -> str:
    """Display-only: replace the real pair id (which encodes the category)
    wherever it appears, e.g. in the Cisco hostname and ACL name."""
    return re.sub(re.escape(real_pid), anon, text, flags=re.IGNORECASE)


def mask_export_for_display(export: dict) -> dict:
    """Deep-copy the export with all intent-bearing strings removed:
    GroupName, SG Description, Tags, and per-range Descriptions. Leaves the
    policy-bearing structure (protocols, ports, CIDRs) intact."""
    data = json.loads(json.dumps(export))
    for sg in data.get("SecurityGroups", []):
        for k in ("GroupName", "Description", "Tags"):
            sg.pop(k, None)
        for key in ("IpPermissions", "IpPermissionsEgress"):
            for perm in sg.get(key, []):
                for rng in perm.get("IpRanges", []):
                    rng.pop("Description", None)
                for rng in perm.get("Ipv6Ranges", []):
                    rng.pop("Description", None)
    return data


def _ports_of(perm: dict) -> str:
    if str(perm.get("IpProtocol", "-1")) == "-1":
        return "all"
    fp, tp = perm.get("FromPort"), perm.get("ToPort")
    if fp is None:
        return "all"
    return str(fp) if fp == tp else f"{fp}-{tp}"


def summarise_cloud_rules(export: dict) -> List[dict]:
    """Mechanical reformat: one row per rule peer with direction,
    protocol, port range and CIDR. No descriptions, names or tags are
    read, so no construction intent can leak."""
    rows: List[dict] = []
    for sg in export.get("SecurityGroups", []):
        for key, direction in (("IpPermissions", "ingress"),
                               ("IpPermissionsEgress", "egress")):
            for perm in sg.get(key, []):
                proto = str(perm.get("IpProtocol", "-1"))
                proto_disp = "all" if proto == "-1" else proto
                ports = _ports_of(perm)
                peers = [r.get("CidrIp") for r in perm.get("IpRanges", [])]
                peers += [r.get("CidrIpv6")
                          for r in perm.get("Ipv6Ranges", [])]
                peers += [f"sg:{u.get('GroupId', '?')}"
                          for u in perm.get("UserIdGroupPairs", [])]
                peers += [f"pl:{p.get('PrefixListId', '?')}"
                          for p in perm.get("PrefixListIds", [])]
                for peer in (peers or ["(none)"]):
                    rows.append({"direction": direction, "protocol": proto_disp,
                                 "ports": ports, "cidr": peer})
    return rows


def render_cloud_table(rows: List[dict]) -> str:
    out = ["cloud security-group rules "
           "(mechanical summary; names/descriptions/tags suppressed):",
           f"    {'DIR':<8}{'PROTO':<6}{'PORTS':<12}PEER"]
    for r in rows:
        out.append(f"    {r['direction']:<8}{r['protocol']:<6}"
                   f"{r['ports']:<12}{r['cidr']}")
    if not rows:
        out.append("    (no rules)")
    return "\n".join(out)


def display_pair(pair_dir: Path, index: int, total: int,
                 output_fn: OutputFn, width: int = DEFAULT_WIDTH) -> None:
    """Show the anonymised pair: full cisco.cfg (masked id) then the cloud
    summary. Reads ONLY cisco.cfg and aws_export.json, never intended.json."""
    real = pair_id(pair_dir)
    anon = f"{index:02d}"
    cisco_p = pair_dir / "cisco.cfg"
    cisco = (cisco_p.read_text(encoding="utf-8")
             if cisco_p.exists() else "(cisco.cfg missing)")
    output_fn("=" * width)
    output_fn(f"PAIR {index} of {total}")          # anonymised; real id hidden
    output_fn("-" * width)
    output_fn("cisco.cfg (on-prem ACL, full):")
    output_fn(mask_pair_id_in_text(cisco, real, anon))
    output_fn("-" * width)
    aws_p = pair_dir / "aws_export.json"
    if aws_p.exists():
        export = json.loads(aws_p.read_text(encoding="utf-8"))
        output_fn(render_cloud_table(summarise_cloud_rules(export)))
    else:
        output_fn("(aws_export.json missing - run realise_corpus.py)")
    output_fn("=" * width)


# ===========================================================================
# Step one: blind verdict collection
# ===========================================================================
def _ask_choice(input_fn: InputFn, output_fn: OutputFn, prompt: str,
                choices: set, allow_quit_skip: bool = False,
                on_extra: Optional[Dict[str, Callable[[], None]]] = None):
    on_extra = on_extra or {}
    while True:
        ans = input_fn(prompt).strip().lower()
        if ans in on_extra:
            on_extra[ans]()
            continue
        if allow_quit_skip and ans == "q":
            return QUIT
        if allow_quit_skip and ans == "s":
            return SKIP
        if ans in choices:
            return ans
        extra = " (or j=raw JSON, q=quit, s=skip)" if allow_quit_skip else ""
        output_fn(f"  please enter one of: "
                  f"{', '.join(sorted(choices))}{extra}")


def collect_verdict(pair_dir: Path, index: int, input_fn: InputFn,
                    output_fn: OutputFn, now_fn: NowFn):
    """Prompt for one blind verdict. Returns a verdict dict, or the QUIT
    / SKIP sentinel. Does not consult any ground truth. Pressing 'j' shows
    the raw cloud JSON, masked."""
    real = pair_id(pair_dir)
    anon = f"{index:02d}"

    def show_raw():
        aws_p = pair_dir / "aws_export.json"
        if not aws_p.exists():
            output_fn("  (aws_export.json missing)")
            return
        masked = mask_export_for_display(
            json.loads(aws_p.read_text(encoding="utf-8")))
        txt = mask_pair_id_in_text(json.dumps(masked, indent=2), real, anon)
        output_fn("  --- raw cloud JSON (masked) ---")
        output_fn(txt)
        output_fn("  --- end raw JSON ---")

    cp = _ask_choice(input_fn, output_fn,
                     "Conflict present? (y/n, j=raw JSON, q=quit, s=skip): ",
                     {"y", "n"}, allow_quit_skip=True, on_extra={"j": show_raw})
    if cp is QUIT or cp is SKIP:
        return cp
    cat = _ask_choice(input_fn, output_fn, "Category (A/B/C/D): ",
                      {"a", "b", "c", "d"}, on_extra={"j": show_raw})
    involved = input_fn("Involved rules (free text): ").strip()
    rationale = input_fn("One-line rationale: ").strip()
    return {
        "pair_id": real,                       # REAL id, for reconcile only
        "conflict_present": cp == "y",
        "category": cat.upper(),
        "involved_rules": involved,
        "rationale": rationale,
        "blind": real not in UNBLINDED_PAIRS,
        "labelled_at": now_fn(),
        "step": "step1-blind",
    }


def run_step1(corpus_root: Path, seed: int = DEFAULT_SEED,
              input_fn: InputFn = input, output_fn: OutputFn = print,
              now_fn: NowFn = _utc_now, width: int = DEFAULT_WIDTH) -> int:
    """Blind labelling pass. Returns the number of pairs newly labelled.
    Ctrl+C exits cleanly with progress saved."""
    order = step1_order(corpus_root, seed)
    total = len(order)
    pending = [(i, p) for i, p in enumerate(order, 1)
               if not (p / "label_step1.json").exists()]
    output_fn(f"O1.5 step one (blind): {len(pending)} pair(s) to label, "
              f"{total - len(pending)} already done.")
    labelled = 0
    try:
        for index, pair in pending:
            display_pair(pair, index, total, output_fn, width)
            verdict = collect_verdict(pair, index, input_fn, output_fn, now_fn)
            if verdict is QUIT:
                output_fn("quitting; progress saved, resume anytime.")
                break
            if verdict is SKIP:
                output_fn(f"skipped pair {index} (not written).")
                continue
            (pair / "label_step1.json").write_text(
                json.dumps(verdict, indent=2) + "\n", encoding="utf-8")
            labelled += 1
            output_fn(f"saved label for pair {index}.")
    except KeyboardInterrupt:
        output_fn("\ninterrupted; progress saved, resume anytime.")
        return labelled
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
    # a label is blind only if it said so AND the pair is not known-unblinded
    blind = (bool(step1.get("blind", True))
             and step1["pair_id"] not in UNBLINDED_PAIRS)

    base = {
        "pair_id": step1["pair_id"],
        "blind": blind,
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
    non_blind = [r for r in results if not r.get("blind", True)]
    by_cat: Dict[str, int] = {}
    for r in disagreements:
        c = r["ground_truth"]["category"]
        by_cat[c] = by_cat.get(c, 0) + 1
    reconciled = len(results)
    rate = len(agreements) / reconciled if reconciled else 0.0
    blind_results = [r for r in results if r.get("blind", True)]
    blind_agree = [r for r in blind_results if r["status"] == "agreed"]
    blind_rate = len(blind_agree) / len(blind_results) if blind_results else 0.0
    return {
        "dev_pairs_total": len(dev_pairs),
        "step1_labelled": len(step1_pairs),
        "reconciled": reconciled,
        "agreements": len(agreements),
        "disagreements": len(disagreements),
        "resolved_disagreements": len(resolved),
        "unresolved_disagreements": len(unresolved),
        "non_blind": len(non_blind),
        "agreement_rate": rate,
        "blind_agreement_rate": blind_rate,
        "disagreements_by_category": by_cat,
    }


def _print_report(s: dict, output_fn: OutputFn) -> None:
    output_fn("")
    output_fn("=" * 60)
    output_fn("O1.5 reconciliation report")
    output_fn("-" * 60)
    output_fn(f"dev pairs total        : {s['dev_pairs_total']}")
    output_fn(f"blind-labelled (step1) : {s['step1_labelled']}")
    output_fn(f"reconciled             : {s['reconciled']} "
              f"(non-blind: {s['non_blind']})")
    output_fn(f"agreements             : {s['agreements']}")
    output_fn(f"disagreements          : {s['disagreements']} "
              f"(resolved {s['resolved_disagreements']}, "
              f"unresolved {s['unresolved_disagreements']})")
    output_fn(f"agreement rate         : {s['agreement_rate']:.1%}")
    output_fn(f"blind agreement rate   : {s['blind_agreement_rate']:.1%}")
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
    try:
        for pair in step1_pairs:
            final_p = pair / "label_final.json"
            if final_p.exists():
                existing = json.loads(final_p.read_text(encoding="utf-8"))
                if _is_done(existing):
                    results.append(existing)        # resume: already settled
                    continue
            results.append(reconcile_pair(pair, input_fn, output_fn, now_fn))
    except KeyboardInterrupt:
        output_fn("\ninterrupted; progress saved, resume anytime.")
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
    p.add_argument("--width", type=int, default=DEFAULT_WIDTH,
                   help=f"display width (default {DEFAULT_WIDTH})")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)
    corpus_root = args.corpus_root or default_corpus_root()
    try:
        if args.reconcile:
            run_reconcile(corpus_root)
        else:
            run_step1(corpus_root, seed=args.seed, width=args.width)
    except KeyboardInterrupt:        # backstop if raised outside the loops
        print("\ninterrupted; progress saved, resume anytime.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
