"""Category C synthesis spike runner (work-plan activity O3, de-risking).

Sweeps the DEVELOPMENT Category C (shadow) pairs, and for every shadow the
engine flags, synthesises an ordering repair (`cdpi.synth.synthesise_c_repair`:
reorder the masked rule to fire, or remove a redundant one), certified
security-preserving by Z3, then re-verifies with the existing engine
(`reverify_shadow`). Per finding it records resolved/unresolved, the move,
whether the security invariant held, any cross-domain conflict the reorder
REVEALED (a latent conflict the shadow was hiding - reported, not a failure),
the corrective set in CPM form, solver time, and on failure one of the four
RQ3 tags. One reproducible CSV under `results/`.

"Resolved" for a shadow (no cross-domain witness): the subject is no longer
shadowed, no new shadow is introduced, and the effective permit set did not
grow. See spike/synth_b_formulation.md, Category C section.

Seal discipline (CLAUDE.md constraint 7): development partition only.
Category C only; reverse emitters out of scope pending review.

    python scripts/synth_spike_c.py            # writes results/synth_c_spike.csv
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path
from typing import List, Optional, Sequence

_SRC = Path(__file__).resolve().parents[1] / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from cdpi.engine import verify_policies                       # noqa: E402
from cdpi.parsers.aws import AwsSgParser                      # noqa: E402
from cdpi.parsers.cisco import CiscoAclParser                 # noqa: E402
from cdpi.synth import (STATUS_TIMEOUT, STATUS_INSECURE,      # noqa: E402
                        synthesise_c_repair, reverify_shadow)
from cdpi.synth.shadow_pass import STATUS_SYNTHESISED         # noqa: E402
from cdpi.synth.reverify import (TAG_PARSER, TAG_REGRESSION,  # noqa: E402
                                 TAG_SEMANTIC, TAG_TIMEOUT)

RQ3_RESOLUTION_TARGET = 0.80

CSV_FIELDS = ["pair_id", "finding_index", "move", "synth_status", "resolved",
              "security_ok", "shadow_gone", "new_shadows",
              "revealed_conflicts", "failure_tag", "solver_seconds",
              "subject_ref", "corrective_cpm"]


def find_dev_c_pairs(corpus_root: Path) -> List[Path]:
    """Category C pair directories under corpus/dev (sorted). The held-out
    partition is deliberately never enumerated (sealed until M5)."""
    dev = Path(corpus_root) / "dev"
    if not dev.exists():
        return []
    return [d for d in sorted(dev.iterdir())
            if d.is_dir() and d.name.startswith("pair_C")]


def _load_policies(pair_dir: Path):
    onprem = CiscoAclParser(
        (pair_dir / "cisco.cfg").read_text(encoding="utf-8")).policies()
    cloud = AwsSgParser(
        json.loads((pair_dir / "aws_export.json").read_text(
            encoding="utf-8"))).policies()
    return onprem, cloud


def _row(pair_id, idx, move, status, resolved, sec_ok, gone, new_shadows,
         revealed, tag, seconds, subject_ref, cpm):
    return {"pair_id": pair_id, "finding_index": idx, "move": move or "",
            "synth_status": status, "resolved": resolved,
            "security_ok": sec_ok, "shadow_gone": gone,
            "new_shadows": ";".join(new_shadows),
            "revealed_conflicts": ";".join(f"{c}:{r}" for c, r in revealed),
            "failure_tag": tag or "", "solver_seconds": f"{seconds:.6f}",
            "subject_ref": subject_ref, "corrective_cpm": cpm}


def run_pair(pair_dir: Path, output_fn=print) -> List[dict]:
    pair_id = pair_dir.name[len("pair_"):]
    try:
        onprem, cloud = _load_policies(pair_dir)
        verdict = verify_policies(onprem, cloud, pair_id)
    except Exception as exc:
        output_fn(f"  {pair_id}: parser failure ({exc})")
        return [_row(pair_id, -1, "", "parser-error", False, False, False,
                     (), (), TAG_PARSER, 0.0, "", str(exc))]

    c_findings = [f for f in verdict.conflicts if f.category == "C"]
    if not c_findings:
        output_fn(f"  {pair_id}: engine flagged no Category C finding")
        return [_row(pair_id, -1, "", "no-c-finding", "", "", "", (), (),
                     "", 0.0, "", "")]

    rows: List[dict] = []
    for idx, finding in enumerate(c_findings):
        subject_ref = finding.rules[-1]
        try:
            repair = synthesise_c_repair(onprem, finding)
        except ValueError as exc:
            rows.append(_row(pair_id, idx, "", "formulation-error", False,
                             False, False, (), (), TAG_SEMANTIC, 0.0,
                             subject_ref, str(exc)))
            continue
        outcome = reverify_shadow(onprem, cloud, repair, finding, verdict,
                                  pair_id)
        rows.append(_row(
            pair_id, idx, repair.move, repair.status, outcome.resolved,
            outcome.security_ok, outcome.shadow_gone, outcome.new_shadows,
            outcome.revealed_conflicts, outcome.failure_tag,
            repair.solver_seconds, subject_ref, repair.corrective_cpm()))
    return rows


def run(corpus_root: Path, out_csv: Path, output_fn=print) -> dict:
    pairs = find_dev_c_pairs(corpus_root)
    output_fn(f"Category C synthesis spike: {len(pairs)} dev C pair(s)")
    rows: List[dict] = []
    for pair in pairs:
        rows.extend(run_pair(pair, output_fn))

    out_csv.parent.mkdir(parents=True, exist_ok=True)
    with out_csv.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS)
        writer.writeheader()
        writer.writerows(rows)

    attempts = [r for r in rows if r["synth_status"] in
                (STATUS_SYNTHESISED, STATUS_TIMEOUT, STATUS_INSECURE,
                 "formulation-error")]
    resolved = [r for r in attempts if r["resolved"] is True]
    revealed = [r for r in attempts if r["revealed_conflicts"]]
    tags = {}
    for r in attempts:
        if r["resolved"] is not True and r["failure_tag"]:
            tags[r["failure_tag"]] = tags.get(r["failure_tag"], 0) + 1
    rate = len(resolved) / len(attempts) if attempts else 0.0
    summary = {"pairs": len(pairs), "findings": len(attempts),
               "resolved": len(resolved), "revealed": len(revealed),
               "rate": rate, "tags": tags, "out_csv": str(out_csv)}
    _report(summary, output_fn)
    return summary


def _report(s: dict, output_fn) -> None:
    output_fn("=" * 60)
    output_fn("O3 Category C synthesis spike - resolution summary")
    output_fn("-" * 60)
    output_fn(f"dev C pairs            : {s['pairs']}")
    output_fn(f"C findings repaired    : {s['findings']}")
    output_fn(f"resolved (shadow)      : {s['resolved']}")
    output_fn(f"resolution rate        : {s['rate']:.1%} "
              f"(RQ3 target >= {RQ3_RESOLUTION_TARGET:.0%}: "
              f"{'met' if s['rate'] >= RQ3_RESOLUTION_TARGET else 'NOT met'})")
    output_fn(f"reorders revealing a latent cross-domain conflict: "
              f"{s['revealed']} (reported, not a resolution failure)")
    if s["tags"]:
        output_fn("failure taxonomy:")
        for tag in (TAG_PARSER, TAG_SEMANTIC, TAG_REGRESSION, TAG_TIMEOUT):
            if s["tags"].get(tag):
                output_fn(f"    {tag}: {s['tags'][tag]}")
    output_fn(f"CSV written to {s['out_csv']}")
    output_fn("=" * 60)


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Category C synthesis spike over the development corpus.")
    p.add_argument("--corpus-root", type=Path, default=None)
    p.add_argument("--out-csv", type=Path, default=None)
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)
    repo = Path(__file__).resolve().parents[1]
    corpus_root = args.corpus_root or (repo / "corpus")
    out_csv = args.out_csv or (repo / "results" / "synth_c_spike.csv")
    run(corpus_root, out_csv)
    return 0


if __name__ == "__main__":
    sys.exit(main())
