#!/usr/bin/env python3
"""Compare independent reviewer labels with the researcher's labels.

RESEARCHER-ONLY, LOCAL-ONLY. Never copy into app/ or deploy.

Do NOT run on real data until both human reviews are complete and the
researcher has authorised the comparison. The script refuses to run
without ``--confirm-labelling-complete``.

Inputs
------
* two FINAL reviewer exports (JSON, unmodified, as received);
* the private case mapping (researcher/private/case_mapping.json);
* the CDPI repository root, from which the researcher's labels for the
  mapped DEVELOPMENT pairs are read READ-ONLY (label_final.json and/or
  label_step1.json). Held-out pairs are refused.

Outputs (written to --out, which must be outside app/)
------------------------------------------------------
* report.md          human-readable summary
* per_case.csv       every case: reference label(s), each reviewer's
                     primary, additional categories, observations,
                     confidence and explanation (verbatim)
* confusion_*.csv    confusion matrices
* manifest.json      sha256 of every input, parameters and timestamp

Nothing is collapsed or discarded: Cannot-determine answers, additional
categories and observations are reported separately from the primary
category agreement.

Usage
-----
    python3 researcher/analysis/compare_reviews.py \
        --reviews evidence/RV-A_FINAL.json evidence/RV-B_FINAL.json \
        --mapping researcher/private/case_mapping.json \
        --cdpi-root /path/to/cdpi \
        --reference both --out researcher/analysis_output \
        --confirm-labelling-complete
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

EXPORT_FORMAT = "cdpi-independent-labelling-export"
SCHEMA_VERSION = 2
PRIMARY_REFERENCE = "final"   # reconciled labels; step1 (blind first pass) is secondary
PRIMARY = ("A", "B", "C", "D", "CANNOT_DETERMINE")
FINDING_CATS = ("B", "C", "D")
FORBIDDEN_HELDOUT = frozenset(
    {"A02", "A03", "B04", "B22", "C11", "C15", "C23", "D07", "D08", "D12"})
# First-pass labels whose blindness is not demonstrable from repository
# evidence (labelled before the blinding fix commit b1d515d; C25 is
# explicitly non-blind). See researcher/audits/LABELLING_BLINDNESS_AUDIT.md.
STEP1_BLINDING_NOT_DEMONSTRABLE = frozenset(
    {"C25", "D06", "C22", "D22", "B05", "C06", "A13", "A01", "B01", "B16"})
REFERENCE_FILES = {"final": "label_final.json", "step1": "label_step1.json"}
PAIR_ID_RE = re.compile(r"^[A-D]\d{2}$")


class AnalysisError(RuntimeError):
    pass


# ===========================================================================
# Loading and verification
# ===========================================================================
def canonical_json(obj) -> str:
    """Must match app/src/lib/canonical.ts."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def load_review(path: Path, dataset_sha256: str) -> dict:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if data.get("format") != EXPORT_FORMAT:
        raise AnalysisError(f"{path}: not a labelling export")
    if data.get("schema_version") != SCHEMA_VERSION:
        raise AnalysisError(f"{path}: unsupported schema version")
    if data.get("export_type") != "final":
        raise AnalysisError(f"{path}: not a FINAL export")
    integrity = data.get("integrity") or {}
    body = {k: v for k, v in data.items() if k != "integrity"}
    actual = hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()
    if actual != integrity.get("sha256"):
        raise AnalysisError(f"{path}: integrity check failed (file modified)")
    if data.get("dataset_sha256") != dataset_sha256:
        raise AnalysisError(f"{path}: made for a different dataset")
    comp = data.get("completeness", {})
    if comp.get("complete") != comp.get("total") or comp.get("incomplete_case_ids"):
        raise AnalysisError(f"{path}: export is incomplete")
    return data


def reference_path(cdpi_root: Path, pair_id: str, which: str) -> Path:
    if pair_id in FORBIDDEN_HELDOUT or not PAIR_ID_RE.match(pair_id):
        raise AnalysisError(f"refusing to read labels for {pair_id!r}")
    base = (Path(cdpi_root) / "corpus" / "dev").resolve()
    p = (base / f"pair_{pair_id}" / REFERENCE_FILES[which]).resolve()
    if base not in p.parents:
        raise AnalysisError(f"path escapes corpus/dev: {p}")
    return p


def load_reference(cdpi_root: Path, mapping: dict, which: str
                   ) -> Tuple[Dict[str, str], Dict[str, dict], Dict[str, str]]:
    """Return ({case_id: category}, {case_id: meta}, {file: sha256})."""
    labels, meta, hashes = {}, {}, {}
    for c in mapping["cases"]:
        p = reference_path(cdpi_root, c["pair_id"], which)
        rec = json.loads(p.read_text(encoding="utf-8"))  # read-only
        cat = rec.get("category")
        if cat not in ("A", "B", "C", "D"):
            raise AnalysisError(f"{p}: unexpected category {cat!r}")
        labels[c["case_id"]] = cat
        meta[c["case_id"]] = {k: rec.get(k) for k in ("status", "blind")}
        hashes[str(p)] = sha256_file(p)
    return labels, meta, hashes


# ===========================================================================
# Statistics
# ===========================================================================
def confusion(a: Sequence[str], b: Sequence[str], rows: Sequence[str],
              cols: Sequence[str]) -> List[List[int]]:
    m = [[0] * len(cols) for _ in rows]
    for x, y in zip(a, b):
        m[rows.index(x)][cols.index(y)] += 1
    return m


def cohen_kappa(a: Sequence[str], b: Sequence[str]) -> Optional[float]:
    """Unweighted Cohen's kappa; None when undefined (n=0 or p_e = 1)."""
    n = len(a)
    if n == 0 or n != len(b):
        return None
    po = sum(x == y for x, y in zip(a, b)) / n
    ca, cb = Counter(a), Counter(b)
    pe = sum((ca[k] / n) * (cb[k] / n) for k in set(ca) | set(cb))
    if pe >= 1.0:
        return None
    return (po - pe) / (1 - pe)


def agreement(a: Sequence[str], b: Sequence[str]) -> Tuple[int, int]:
    return sum(x == y for x, y in zip(a, b)), len(a)


def pair_stats(a: Sequence[str], b: Sequence[str]) -> dict:
    agree, n = agreement(a, b)
    keep = [(x, y) for x, y in zip(a, b)
            if x != "CANNOT_DETERMINE" and y != "CANNOT_DETERMINE"]
    ka = [x for x, _ in keep]
    kb = [y for _, y in keep]
    k_agree, k_n = agreement(ka, kb)
    return {
        "n": n,
        "agree": agree,
        "percent_agreement": (agree / n * 100) if n else None,
        "kappa_all_cd_as_category": cohen_kappa(a, b),
        "n_excluding_cd": k_n,
        "agree_excluding_cd": k_agree,
        "kappa_excluding_cd": cohen_kappa(ka, kb),
        "cannot_determine_counts": [a.count("CANNOT_DETERMINE"),
                                    b.count("CANNOT_DETERMINE")],
    }


def finding_set(r: dict) -> List[str]:
    """CONFIRMED categories a reviewer recorded (primary or additional),
    restricted to B/C/D. Reported separately from primary agreement.

    RUBRIC-v1.0 section 6 (decision M3): additional categories ticked with
    Cannot determine are SUSPECTED findings. They are preserved verbatim
    but excluded here; see suspected_set."""
    if r.get("primary_category") == "CANNOT_DETERMINE":
        return []
    s = set(r.get("additional_categories", []))
    if r.get("primary_category") in FINDING_CATS:
        s.add(r["primary_category"])
    return sorted(s)


def suspected_set(r: dict) -> List[str]:
    """Categories ticked as additional under Cannot determine (suspected)."""
    if r.get("primary_category") != "CANNOT_DETERMINE":
        return []
    return sorted(set(r.get("additional_categories", [])))


def consistency_issues(r: dict) -> List[str]:
    """Descriptive check of confirmed categories against the reviewer's own
    observations (decision M6: computed in analysis, never enforced in the
    app). 'Unsure' observations are reported, not treated as conflicts."""
    out = []
    cats = set(finding_set(r))
    o1, mech = r["cloud_permits_onprem_denies"], set(r["onprem_denial_mechanism"])
    o3 = r["opposing_shadow_present"]
    explicit = o1 == "yes" and "explicit_deny" in mech
    implicit = o1 == "yes" and "implicit_deny" in mech
    if "B" in cats and not explicit:
        out.append("B_without_O1_explicit" + ("_unsure" if o1 == "unsure" else ""))
    if "D" in cats and not implicit:
        out.append("D_without_O1_implicit" + ("_unsure" if o1 == "unsure" else ""))
    if "C" in cats and o3 != "yes":
        out.append("C_without_O3" + ("_unsure" if o3 == "unsure" else ""))
    if r.get("primary_category") in FINDING_CATS or r.get("primary_category") == "A":
        if explicit and "B" not in cats:
            out.append("O1_explicit_without_B")
        if implicit and "D" not in cats:
            out.append("O1_implicit_without_D")
        if o3 == "yes" and "C" not in cats:
            out.append("O3_without_C")
    return out


# ===========================================================================
# Analysis
# ===========================================================================
def analyse(reviews: List[dict], references: Dict[str, Dict[str, str]],
            ref_meta: Dict[str, Dict[str, dict]], mapping: dict) -> dict:
    case_ids = [c["case_id"] for c in mapping["cases"]]
    pair_of = {c["case_id"]: c["pair_id"] for c in mapping["cases"]}
    codes = [r["reviewer_code"] for r in reviews]
    by = [{x["case_id"]: x for x in r["responses"]} for r in reviews]
    for code, b in zip(codes, by):
        missing = set(case_ids) - set(b)
        if missing:
            raise AnalysisError(f"{code}: missing cases {sorted(missing)}")

    prim = [[b[c]["primary_category"] for c in case_ids] for b in by]
    out: dict = {"reviewers": codes, "case_ids": case_ids, "comparisons": {}}

    # Reviewer vs reviewer (primary category).
    out["comparisons"]["reviewer_vs_reviewer"] = {
        **pair_stats(prim[0], prim[1]),
        "matrix_rows": list(PRIMARY), "matrix_cols": list(PRIMARY),
        "matrix": confusion(prim[0], prim[1], PRIMARY, PRIMARY),
    }
    # Each reviewer vs each reference.
    for which, labels in references.items():
        ref = [labels[c] for c in case_ids]
        for code, p in zip(codes, prim):
            out["comparisons"][f"{code}_vs_reference_{which}"] = {
                **pair_stats(ref, p),
                "matrix_rows": ["A", "B", "C", "D"],
                "matrix_cols": list(PRIMARY),
                "matrix": confusion(ref, p, ("A", "B", "C", "D"), PRIMARY),
            }

    # Sensitivity: step1 comparison restricted to demonstrably blind labels.
    if "step1" in references:
        keep = [i for i, c in enumerate(case_ids)
                if pair_of[c] not in STEP1_BLINDING_NOT_DEMONSTRABLE]
        ref = [references["step1"][case_ids[i]] for i in keep]
        for code, p in zip(codes, prim):
            sub_p = [p[i] for i in keep]
            out["comparisons"][f"{code}_vs_reference_step1_demonstrably_blind"] = {
                **pair_stats(ref, sub_p),
                "matrix_rows": ["A", "B", "C", "D"], "matrix_cols": list(PRIMARY),
                "matrix": confusion(ref, sub_p, ("A", "B", "C", "D"), PRIMARY),
            }
        out["step1_excluded_not_demonstrably_blind"] = [
            c for c in case_ids if pair_of[c] in STEP1_BLINDING_NOT_DEMONSTRABLE]

    # Additional findings, reported separately and never merged into primary.
    sets = [[finding_set(b[c]) for c in case_ids] for b in by]
    per_cat = {}
    for cat in FINDING_CATS:
        x = ["yes" if cat in s else "no" for s in sets[0]]
        y = ["yes" if cat in s else "no" for s in sets[1]]
        agree, n = agreement(x, y)
        per_cat[cat] = {
            "reviewer_counts": [x.count("yes"), y.count("yes")],
            "agree": agree, "n": n, "kappa": cohen_kappa(x, y),
        }
    confirmed_add = [{c: [a for a in b[c].get("additional_categories", [])]
                      if b[c]["primary_category"] != "CANNOT_DETERMINE" else []
                      for c in case_ids} for b in by]
    add_counts = [Counter(a for c in case_ids for a in ca[c]) for ca in confirmed_add]
    suspected = [{c: suspected_set(b[c]) for c in case_ids if suspected_set(b[c])}
                 for b in by]
    out["additional_findings"] = {
        "presence_agreement_by_category": per_cat,
        "additional_category_counts": [dict(c) for c in add_counts],
        "cases_with_additional": [sum(bool(ca[c]) for c in case_ids)
                                  for ca in confirmed_add],
        "suspected_under_cannot_determine": {
            code: s for code, s in zip(codes, suspected)},
        "suspected_category_counts": [
            dict(Counter(a for v in s.values() for a in v)) for s in suspected],
    }
    for which, labels in references.items():
        out["additional_findings"][f"reference_{which}_found_anywhere"] = [
            sum(labels[c] in s or (labels[c] == "A" and not s and
                                    b[c]["primary_category"] == "A")
                for c, s in zip(case_ids, st))
            for b, st in zip(by, sets)]

    # Observations (O1-O3) cross-tabulated between reviewers.
    obs = {}
    for f in ("cloud_permits_onprem_denies", "onprem_permits_cloud_denies",
              "opposing_shadow_present", "redundancy_present"):
        x = [by[0][c][f] for c in case_ids]
        y = [by[1][c][f] for c in case_ids]
        obs[f] = {"agree": agreement(x, y)[0], "n": len(x),
                  "kappa": cohen_kappa(x, y),
                  "pairs": dict(Counter(f"{p}/{q}" for p, q in zip(x, y)))}
    out["observations"] = obs

    # Observations outside the B/C/D category scope, flagged for
    # methodological review (never folded into B/C/D statistics).
    review = {}
    for field, label in (("onprem_permits_cloud_denies", "O2_reverse_direction"),
                         ("redundancy_present", "O4_same_action_redundancy")):
        review[label] = {
            code: [c for c in case_ids if b[c][field] in ("yes", "unsure")]
            for code, b in zip(codes, by)}
    review["primary_A_with_review_observation"] = {
        code: [c for c in case_ids if b[c]["primary_category"] == "A" and (
            b[c]["onprem_permits_cloud_denies"] == "yes"
            or b[c]["redundancy_present"] == "yes")]
        for code, b in zip(codes, by)}
    out["methodological_review"] = review

    # Observation-category consistency (descriptive; decision M6).
    cons = {}
    for code, b in zip(codes, by):
        issues = {c: consistency_issues(b[c]) for c in case_ids}
        cons[code] = {
            "cases_consistent": sum(not v for v in issues.values()),
            "n": len(case_ids),
            "issues": {c: v for c, v in issues.items() if v},
        }
    out["observation_category_consistency"] = cons

    # Per-case rows (verbatim answers).
    rows = []
    for i, c in enumerate(case_ids):
        row = {"case_id": c, "pair_id": pair_of[c]}
        for which, labels in references.items():
            row[f"reference_{which}"] = labels[c]
            meta = ref_meta[which][c]
            row[f"reference_{which}_status"] = meta.get("status")
            row[f"reference_{which}_blind"] = meta.get("blind")
        for code, b in zip(codes, by):
            r = b[c]
            row[f"{code}_primary"] = r["primary_category"]
            row[f"{code}_additional"] = ";".join(r["additional_categories"])
            row[f"{code}_additional_status"] = (
                "" if not r["additional_categories"] else
                "suspected" if r["primary_category"] == "CANNOT_DETERMINE"
                else "confirmed")
            row[f"{code}_o1"] = r["cloud_permits_onprem_denies"]
            row[f"{code}_o1_mechanism"] = ";".join(r["onprem_denial_mechanism"])
            row[f"{code}_o2"] = r["onprem_permits_cloud_denies"]
            row[f"{code}_o3_opposing_shadow"] = r["opposing_shadow_present"]
            row[f"{code}_o3_unreachable"] = ";".join(r["opposing_shadowed_rules"])
            row[f"{code}_o3_covering"] = ";".join(r["opposing_shadowing_rules"])
            row[f"{code}_o4_redundancy"] = r["redundancy_present"]
            row[f"{code}_o4_redundant"] = ";".join(r["redundant_rules"])
            row[f"{code}_o4_covering"] = ";".join(r["redundancy_covering_rules"])
            row[f"{code}_acl_rules"] = ";".join(r["acl_rules"])
            row[f"{code}_sg_rules"] = ";".join(r["sg_rules"])
            row[f"{code}_confidence"] = r["confidence"]
            row[f"{code}_explanation"] = r["explanation"]
            row[f"{code}_cannot_determine_reason"] = r["cannot_determine_reason"]
        row["reviewers_agree_primary"] = prim[0][i] == prim[1][i]
        rows.append(row)
    out["per_case"] = rows
    out["disagreements"] = {
        "reviewer_vs_reviewer": [r["case_id"] for r in rows
                                 if not r["reviewers_agree_primary"]],
    }
    for which in references:
        for code in codes:
            out["disagreements"][f"{code}_vs_reference_{which}"] = [
                r["case_id"] for r in rows
                if r[f"{code}_primary"] != r[f"reference_{which}"]]
    return out


# ===========================================================================
# Reporting
# ===========================================================================
def _fmt(x) -> str:
    if x is None:
        return "undefined"
    if isinstance(x, float):
        return f"{x:.3f}"
    return str(x)


def render_report(res: dict, reviews: List[dict], params: dict) -> str:
    L = []
    pilot = any(r.get("rubric_status") != "approved" for r in reviews)
    L.append("# Independent labelling comparison report\n")
    if pilot:
        L.append("> **PILOT DATA**: at least one export was made under a "
                 "provisional rubric.\n")
    L.append(f"Generated {params['generated_at']}. Reference label set(s): "
             f"{', '.join(params['references'])}. PRIMARY reference: "
             f"reconciled final labels (label_final.json); secondary: blind "
             f"first-pass labels (label_step1.json). Reviewers: "
             f"{', '.join(res['reviewers'])}. n = {len(res['case_ids'])}.\n")
    L.append(f"Kappa is unweighted Cohen's kappa. With n = {len(res['case_ids'])} it is imprecise; "
             "report it alongside raw agreement and the matrices. "
             "'Excluding CD' drops cases where either rater chose Cannot "
             "determine (the reference never does).\n")
    L.append("## Primary category agreement\n")
    L.append("| Comparison | n | Agree | % | Kappa (CD as category) | "
             "n excl. CD | Kappa excl. CD | CD counts |")
    L.append("| --- | --- | --- | --- | --- | --- | --- | --- |")
    for name, s in res["comparisons"].items():
        tag = " (PRIMARY)" if name.endswith(f"reference_{PRIMARY_REFERENCE}") else ""
        L.append(f"| {name}{tag} | {s['n']} | {s['agree']} | "
                 f"{_fmt(s['percent_agreement'])} | "
                 f"{_fmt(s['kappa_all_cd_as_category'])} | "
                 f"{s['n_excluding_cd']} | {_fmt(s['kappa_excluding_cd'])} | "
                 f"{s['cannot_determine_counts']} |")
    for name, s in res["comparisons"].items():
        L.append(f"\n### Confusion matrix: {name}\n")
        L.append("Rows: " + ("first reviewer" if name == "reviewer_vs_reviewer"
                             else "reference") + "; columns: "
                 + ("second reviewer" if name == "reviewer_vs_reviewer"
                    else "reviewer") + ".\n")
        L.append("| | " + " | ".join(s["matrix_cols"]) + " |")
        L.append("| --- " * (len(s["matrix_cols"]) + 1) + "|")
        for rname, row in zip(s["matrix_rows"], s["matrix"]):
            L.append(f"| **{rname}** | " + " | ".join(map(str, row)) + " |")

    L.append("\n## Disagreements (primary category)\n")
    for name, ids in res["disagreements"].items():
        L.append(f"- **{name}**: {', '.join(ids) if ids else 'none'}")

    af = res["additional_findings"]
    L.append("\n## Additional findings (reported separately)\n")
    L.append("Confirmed finding sets are primary ∪ additional, restricted to "
             "B/C/D. Additional categories ticked under Cannot determine are "
             "SUSPECTED (RUBRIC-v1.0 §6) and are excluded here; they are "
             "listed below.\n")
    L.append("| Category | Reviewer counts | Agree | n | Kappa |")
    L.append("| --- | --- | --- | --- | --- |")
    for cat, s in af["presence_agreement_by_category"].items():
        L.append(f"| {cat} | {s['reviewer_counts']} | {s['agree']} | "
                 f"{s['n']} | {_fmt(s['kappa'])} |")
    L.append(f"\nCases with any additional category: "
             f"{af['cases_with_additional']}. Additional category counts: "
             f"{af['additional_category_counts']}.")
    L.append(f"\nSuspected categories under Cannot determine (not in the "
             f"agreement figures): {af['suspected_under_cannot_determine']}; "
             f"counts {af['suspected_category_counts']}.")
    for k, v in af.items():
        if k.startswith("reference_"):
            L.append(f"\nReference label present anywhere in reviewer's "
                     f"findings ({k}): {v} of {len(res['case_ids'])}.")

    L.append("\n## Observations O1–O3 (reviewer vs reviewer)\n")
    L.append("| Observation | Agree | n | Kappa | Answer pairs (first/second reviewer) |")
    L.append("| --- | --- | --- | --- | --- |")
    for f, s in res["observations"].items():
        L.append(f"| {f} | {s['agree']} | {s['n']} | {_fmt(s['kappa'])} | "
                 f"{s['pairs']} |")
    L.append("\n## Observations requiring methodological review\n")
    L.append("Outside the B/C/D category scope; listed per reviewer, not "
             "counted as B/C/D. 'unsure' answers are included.\n")
    for k, v in res["methodological_review"].items():
        L.append(f"- **{k}**: " + "; ".join(
            f"{code}: {', '.join(ids) if ids else 'none'}" for code, ids in v.items()))
    L.append("\n## Observation–category consistency (descriptive)\n")
    L.append("Confirmed categories checked against the reviewer's own "
             "observations. Never enforced in the app; 'unsure' is reported, "
             "not counted as a conflict. Nothing is corrected.\n")
    for code, c in res["observation_category_consistency"].items():
        L.append(f"- **{code}**: {c['cases_consistent']} of {c['n']} cases "
                 f"consistent. Issues: {c['issues'] or 'none'}")
    L.append("\nFull verbatim answers are in per_case.csv. No answer has been "
             "altered or reconciled by this script.\n")
    return "\n".join(L) + "\n"


def write_outputs(out_dir: Path, res: dict, reviews: List[dict],
                  manifest: dict) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "report.md").write_text(
        render_report(res, reviews, manifest), encoding="utf-8")
    rows = res["per_case"]
    with open(out_dir / "per_case.csv", "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    for name, s in res["comparisons"].items():
        with open(out_dir / f"confusion_{name}.csv", "w", newline="",
                  encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow([""] + s["matrix_cols"])
            for rname, row in zip(s["matrix_rows"], s["matrix"]):
                w.writerow([rname] + row)
    summary = {k: v for k, v in res.items() if k != "per_case"}
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2),
                                          encoding="utf-8")
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2),
                                           encoding="utf-8")


# ===========================================================================
# CLI
# ===========================================================================
def main(argv: Optional[List[str]] = None) -> int:
    project = Path(__file__).resolve().parents[2]
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--reviews", nargs=2, required=True, type=Path)
    ap.add_argument("--mapping", type=Path,
                    default=project / "researcher/private/case_mapping.json")
    ap.add_argument("--cdpi-root", required=True, type=Path)
    ap.add_argument("--reference", choices=("final", "step1", "both"),
                    default="both")
    ap.add_argument("--out", type=Path,
                    default=project / "researcher/analysis_output")
    ap.add_argument("--confirm-labelling-complete", action="store_true",
                    help="required: both human reviews are complete and the "
                         "comparison is authorised")
    args = ap.parse_args(argv)

    if not args.confirm_labelling_complete:
        print("Refusing to run: pass --confirm-labelling-complete only after "
              "both reviews are finished and the comparison is authorised.",
              file=sys.stderr)
        return 2
    out = args.out.resolve()
    app_dir = (project / "app").resolve()
    cdpi = args.cdpi_root.resolve()
    for forbidden in (app_dir, cdpi):
        if out == forbidden or forbidden in out.parents:
            raise AnalysisError(f"refusing to write inside {forbidden}")

    mapping = json.loads(args.mapping.read_text(encoding="utf-8"))
    reviews = [load_review(p, mapping["dataset_sha256"]) for p in args.reviews]
    if reviews[0]["reviewer_code"] == reviews[1]["reviewer_code"]:
        raise AnalysisError("both files have the same reviewer code")
    if reviews[0]["rubric_sha256"] != reviews[1]["rubric_sha256"]:
        print("WARNING: reviewers used different rubric texts", file=sys.stderr)

    which = [PRIMARY_REFERENCE, "step1"] if args.reference == "both" else [args.reference]
    references, ref_meta, ref_hashes = {}, {}, {}
    for w in which:
        references[w], ref_meta[w], h = load_reference(cdpi, mapping, w)
        ref_hashes.update(h)

    res = analyse(reviews, references, ref_meta, mapping)
    manifest = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "references": which,
        "inputs": {
            **{str(p): sha256_file(p) for p in args.reviews},
            str(args.mapping): sha256_file(args.mapping),
            **ref_hashes,
        },
        "review_integrity": {r["reviewer_code"]: r["integrity"]["sha256"]
                             for r in reviews},
        "rubric": {r["reviewer_code"]: [r["rubric_version"],
                                        r["rubric_status"],
                                        r["rubric_sha256"]] for r in reviews},
        "dataset_sha256": mapping["dataset_sha256"],
    }
    write_outputs(out, res, reviews, manifest)
    print(f"report written to {out / 'report.md'}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except AnalysisError as e:
        print(f"error: {e}", file=sys.stderr)
        sys.exit(1)
