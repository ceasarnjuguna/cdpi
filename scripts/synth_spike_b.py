"""Category B synthesis spike runner (work-plan activity O3, de-risking).

Sweeps the DEVELOPMENT Category B pairs, and for every Category B conflict
the verification engine flags, synthesises a minimal tightening repair
(`cdpi.synth.synthesise_b_repair`), applies it, and re-verifies with the
existing engine (`cdpi.synth.reverify`). Per finding it records
resolved/unresolved, the corrective rule set in CPM form, the solver time,
and on failure one of the four RQ3 tags (parser / semantic / regression /
timeout). Output is a single reproducible CSV under `results/`.

Every RESOLVED finding is additionally emitted as an operator-applicable
artefact (`cdpi.synth.emitters`): the repaired security group in
describe-security-groups JSON shape plus the minimal revoke/authorise
delta, written under `results/emitted/<pair_id>/` and referenced from the
CSV row. Round-trip fidelity through the O1 parsers is enforced inside the
emitter; a repair that fails it is recorded as a failed emission, loudly.

Seal discipline: development partition only. Only
`corpus/dev` is enumerated, and only its Category B pairs (ids beginning
"B"); the sealed held-out partition is never named, opened, or resolved.

Scope: Category B only.

    python scripts/synth_spike_b.py            # writes results/synth_b_spike.csv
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
from cdpi.synth import (EmissionError, STATUS_SYNTHESISED,    # noqa: E402
                        STATUS_TIMEOUT, emit_aws_delta,
                        emit_aws_security_group, synthesise_b_repair,
                        reverify)
from cdpi.synth.emitters import dump_json                     # noqa: E402
from cdpi.synth.reverify import (TAG_PARSER, TAG_REGRESSION,  # noqa: E402
                                 TAG_SEMANTIC, TAG_TIMEOUT)

RQ3_RESOLUTION_TARGET = 0.80          # proposal acceptance threshold for RQ3

EMIT_OK = "emitted"
EMIT_FAILED = "emission-failed"

CSV_FIELDS = ["pair_id", "finding_index", "synth_status", "resolved",
              "failure_tag", "solver_seconds", "n_involved", "n_removed",
              "n_narrowed", "target_cloud_ref", "target_deny_ref",
              "corrective_cpm", "emit_status", "emitted_sg", "emitted_delta",
              "eligible_finding", "attempted", "original_verification_status",
              "original_undecided"]


def find_dev_b_pairs(corpus_root: Path) -> List[Path]:
    """Category B pair directories under corpus/dev (sorted). The held-out
    partition is deliberately never enumerated (sealed until M5)."""
    dev = Path(corpus_root) / "dev"
    if not dev.exists():
        return []
    return [d for d in sorted(dev.iterdir())
            if d.is_dir() and d.name.startswith("pair_B")]


def _load_policies(pair_dir: Path):
    export = json.loads((pair_dir / "aws_export.json").read_text(
        encoding="utf-8"))
    onprem = CiscoAclParser(
        (pair_dir / "cisco.cfg").read_text(encoding="utf-8")).policies()
    cloud = AwsSgParser(export).policies()
    return onprem, cloud, export


def _row(pair_id, idx, status, resolved, tag, seconds, n_inv, n_rem, n_nar,
         cloud_ref, deny_ref, cpm, emit_status="", emitted_sg="",
         emitted_delta=""):
    return {"pair_id": pair_id, "finding_index": idx, "synth_status": status,
            "resolved": resolved, "failure_tag": tag or "",
            "solver_seconds": f"{seconds:.6f}", "n_involved": n_inv,
            "n_removed": n_rem, "n_narrowed": n_nar,
            "target_cloud_ref": cloud_ref, "target_deny_ref": deny_ref,
            "corrective_cpm": cpm, "emit_status": emit_status,
            "emitted_sg": emitted_sg, "emitted_delta": emitted_delta,
            "eligible_finding": idx >= 0, "attempted": idx >= 0,
            "original_verification_status": "not-evaluated",
            "original_undecided": 0}


def _emit_artefacts(pair_id, idx, repair, cloud, export, emit_dir, output_fn):
    """Emit the repaired group (describe shape) and its revoke/authorise
    delta for one resolved finding. Round-trip fidelity is enforced inside
    the emitter; a failure is recorded and reported loudly, never hidden.
    Returns (emit_status, sg_path, delta_path), paths relative to the
    results directory."""
    try:
        original = next(p for p in cloud if p.name == repair.cloud_policy_name)
        template = next((g for g in export.get("SecurityGroups", [])
                         if g.get("GroupId") == repair.cloud_policy_name),
                        None)
        shaped = emit_aws_security_group(repair.repaired_cloud_policy,
                                         template)
        delta = emit_aws_delta(original, repair.repaired_cloud_policy)
    except EmissionError as exc:
        output_fn(f"  {pair_id}: EMISSION FAILED (finding {idx}): {exc}")
        return f"{EMIT_FAILED}: {exc}", "", ""
    target = emit_dir / pair_id
    target.mkdir(parents=True, exist_ok=True)
    sg_path = target / f"finding{idx}_sg.json"
    delta_path = target / f"finding{idx}_delta.json"
    sg_path.write_text(dump_json(shaped), encoding="utf-8")
    delta_path.write_text(dump_json(delta), encoding="utf-8")
    rel = emit_dir.parent
    return (EMIT_OK, sg_path.relative_to(rel).as_posix(),
            delta_path.relative_to(rel).as_posix())


def run_pair(pair_dir: Path, output_fn=print,
             emit_dir: Optional[Path] = None) -> List[dict]:
    """Repair every Category B finding in one dev pair; return CSV rows."""
    pair_id = pair_dir.name[len("pair_"):]
    try:
        onprem, cloud, export = _load_policies(pair_dir)
        verdict = verify_policies(onprem, cloud, pair_id)
    except Exception as exc:                       # forward parse / load failure
        output_fn(f"  {pair_id}: parser failure ({exc})")
        return [_row(pair_id, -1, "parser-error", False, TAG_PARSER, 0.0,
                     0, 0, 0, "", "", str(exc))]

    b_findings = [f for f in verdict.conflicts if f.category == "B"]
    rows: List[dict] = []
    if verdict.undecided:
        output_fn(f"  {pair_id}: original verification inconclusive "
                  f"({len(verdict.undecided)} undecided queries)")
        rows.append(_row(pair_id, -1, "verification-inconclusive", "",
                         TAG_TIMEOUT, 0.0, 0, 0, 0, "", "",
                         "original verification inconclusive; finding population unproved"))
    elif not b_findings:
        output_fn(f"  {pair_id}: engine flagged no Category B finding")
        rows.append(_row(pair_id, -1, "no-b-finding", "", "", 0.0,
                         0, 0, 0, "", "", ""))
    for idx, finding in enumerate(b_findings):
        cloud_ref, deny_ref = finding.rules[0], finding.rules[-1]
        try:
            repair = synthesise_b_repair(onprem, cloud, finding)
        except ValueError as exc:                  # could not formulate a repair
            rows.append(_row(pair_id, idx, "formulation-error", False,
                             TAG_SEMANTIC, 0.0, 0, 0, 0, cloud_ref, deny_ref,
                             str(exc)))
            continue
        outcome = reverify(onprem, cloud, repair, finding, verdict, pair_id)
        emit_status, sg_path, delta_path = "", "", ""
        if outcome.resolved is True and emit_dir is not None:
            emit_status, sg_path, delta_path = _emit_artefacts(
                pair_id, idx, repair, cloud, export, emit_dir, output_fn)
        rows.append(_row(
            pair_id, idx, repair.status, outcome.resolved, outcome.failure_tag,
            repair.solver_seconds, len(repair.edits), len(repair.removed),
            len(repair.narrowed), cloud_ref, deny_ref, repair.corrective_cpm(),
            emit_status, sg_path, delta_path))
    for row in rows:
        row["original_verification_status"] = verdict.verification_status
        row["original_undecided"] = len(verdict.undecided)
    return rows


def run(corpus_root: Path, out_csv: Path, output_fn=print) -> dict:
    pairs = find_dev_b_pairs(corpus_root)
    output_fn(f"Category B synthesis spike: {len(pairs)} dev B pair(s)")
    emit_dir = out_csv.parent / "emitted"
    rows: List[dict] = []
    for pair in pairs:
        rows.extend(run_pair(pair, output_fn, emit_dir))

    out_csv.parent.mkdir(parents=True, exist_ok=True)
    with out_csv.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS)
        writer.writeheader()
        writer.writerows(rows)

    # Every invoked synthesis is an attempt, including unsupported results.
    attempts = [r for r in rows if r["attempted"]]
    inconclusive = {r["pair_id"] for r in rows if r["original_undecided"]}
    resolved = [r for r in attempts if r["resolved"] is True]
    emitted = [r for r in resolved if r["emit_status"] == EMIT_OK]
    emit_failures = [r for r in resolved
                     if r["emit_status"].startswith(EMIT_FAILED)]
    tags = {}
    for r in attempts:
        if r["resolved"] is not True and r["failure_tag"]:
            tags[r["failure_tag"]] = tags.get(r["failure_tag"], 0) + 1
    rate = len(resolved) / len(attempts) if attempts else 0.0
    summary = {"pairs": len(pairs), "findings": len(attempts),
               "eligible_findings": sum(r["eligible_finding"] for r in rows),
               "attempted": len(attempts),
               "unsupported": sum(r["synth_status"] == "unsupported" for r in attempts),
               "inconclusive_evaluations": len(inconclusive),
               "evaluation_conclusive": not inconclusive,
               "resolved": len(resolved), "emitted": len(emitted),
               "emit_failures": len(emit_failures), "rate": rate,
               "tags": tags, "out_csv": str(out_csv)}
    _report(summary, output_fn)
    return summary


def _report(s: dict, output_fn) -> None:
    output_fn("=" * 60)
    output_fn("O3 Category B synthesis spike - resolution summary")
    output_fn("-" * 60)
    output_fn(f"dev B pairs            : {s['pairs']}")
    output_fn(f"eligible B findings    : {s['eligible_findings']}")
    output_fn(f"repairs attempted      : {s['attempted']}")
    output_fn(f"unsupported attempts  : {s['unsupported']}")
    output_fn(f"inconclusive pairs     : {s['inconclusive_evaluations']}")
    output_fn(f"resolved               : {s['resolved']}")
    output_fn(f"resolution rate        : {s['rate']:.1%} "
              f"(RQ3 target >= {RQ3_RESOLUTION_TARGET:.0%}: "
              f"{'INCONCLUSIVE' if not s['evaluation_conclusive'] else 'met' if s['rate'] >= RQ3_RESOLUTION_TARGET else 'NOT met'})")
    output_fn(f"artefacts emitted      : {s['emitted']}/{s['resolved']} "
              f"resolved (round trip enforced)")
    if s["emit_failures"]:
        output_fn(f"EMISSION FAILURES      : {s['emit_failures']} "
                  f"(round trip failed; see emit_status column)")
    if s["tags"]:
        output_fn("failure taxonomy:")
        for tag in (TAG_PARSER, TAG_SEMANTIC, TAG_REGRESSION, TAG_TIMEOUT):
            if s["tags"].get(tag):
                output_fn(f"    {tag}: {s['tags'][tag]}")
    output_fn(f"CSV written to {s['out_csv']}")
    output_fn("=" * 60)


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Category B synthesis spike over the development corpus.")
    p.add_argument("--corpus-root", type=Path, default=None,
                   help="corpus directory (default: <repo>/corpus)")
    p.add_argument("--out-csv", type=Path, default=None,
                   help="CSV path (default: <repo>/results/synth_b_spike.csv)")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)
    repo = Path(__file__).resolve().parents[1]
    corpus_root = args.corpus_root or (repo / "corpus")
    out_csv = args.out_csv or (repo / "results" / "synth_b_spike.csv")
    run(corpus_root, out_csv)
    return 0


if __name__ == "__main__":
    sys.exit(main())
