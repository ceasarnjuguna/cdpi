"""Tests for researcher/analysis/compare_reviews.py.

SYNTHETIC data only: a fake corpus with fake labels and fabricated
reviewer exports. No real reviewer data or real labels are used.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve()
sys.path.insert(0, str(HERE.parents[1] / "analysis"))

import compare_reviews as cr  # noqa: E402

DATASET_SHA = "a" * 64
REF = ["A", "B", "C", "D", "B"]  # synthetic reference for CASE-001..005
PAIRS = ["A01", "B01", "C01", "D01", "B05"]


def response(cid, primary, additional=(), o1="no", explanation="Synthetic.",
             o2="no", redundancy="no"):
    return {
        "case_id": cid,
        "cloud_permits_onprem_denies": o1,
        "onprem_denial_mechanism": [],
        "onprem_permits_cloud_denies": o2,
        "opposing_shadow_present": "no",
        "opposing_shadowed_rules": [], "opposing_shadowing_rules": [],
        "redundancy_present": redundancy,
        "redundant_rules": ["R3"] if redundancy == "yes" else [],
        "redundancy_covering_rules": ["R1"] if redundancy == "yes" else [],
        "acl_rules": ["R1"], "sg_rules": [],
        "affected_traffic": "",
        "primary_category": primary,
        "additional_categories": list(additional),
        "confidence": 3,
        "explanation": explanation,
        "cannot_determine_reason": "",
        "first_viewed_at": "2026-10-19T10:00:00.000Z",
        "last_modified_at": "2026-10-19T10:01:00.000Z",
        "edit_count": 3,
    }


def export(code, responses, export_type="final", dataset=DATASET_SHA):
    body = {
        "format": cr.EXPORT_FORMAT, "export_type": export_type,
        "schema_version": 2, "app_version": "0.1.0",
        "rubric_version": "RUBRIC-v0.1", "rubric_status": "provisional",
        "rubric_sha256": "b" * 64, "dataset_version": "test",
        "dataset_sha256": dataset, "reviewer_code": code,
        "attestation": {}, "started_at": "x", "exported_at": "y",
        "previous_final_exports": [],
        "case_order": [r["case_id"] for r in responses],
        "completeness": {"complete": len(responses), "total": len(responses),
                         "incomplete_case_ids": []},
        "responses": responses, "practice_responses": [],
        "practice_submitted": {}, "notice": "n",
    }
    h = hashlib.sha256(cr.canonical_json(body).encode()).hexdigest()
    return {**body, "integrity": {"algorithm": "sha256/canonical-json",
                                  "sha256": h}}


class AnalysisCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.cdpi = self.tmp / "cdpi"
        for pid, cat in zip(PAIRS, REF):
            d = self.cdpi / "corpus/dev" / f"pair_{pid}"
            d.mkdir(parents=True)
            (d / "label_final.json").write_text(json.dumps(
                {"category": cat, "status": "agreed", "blind": True}))
            # step-1 differs on one case to show both are reported
            (d / "label_step1.json").write_text(json.dumps(
                {"category": "D" if pid == "B05" else cat, "blind": True}))
        self.mapping = {
            "dataset_sha256": DATASET_SHA,
            "cases": [{"case_id": f"CASE-{i + 1:03d}", "pair_id": p}
                      for i, p in enumerate(PAIRS)],
        }
        self.map_path = self.tmp / "mapping.json"
        self.map_path.write_text(json.dumps(self.mapping))
        ids = [c["case_id"] for c in self.mapping["cases"]]
        self.r1 = export("RV-A", [
            response(ids[0], "A"), response(ids[1], "B", ["C"]),
            response(ids[2], "C"), response(ids[3], "D"),
            response(ids[4], "B")])
        self.r2 = export("RV-B", [
            response(ids[0], "A", o2="yes", redundancy="yes"), response(ids[1], "B"),
            response(ids[2], "CANNOT_DETERMINE", ["C"]),
            response(ids[3], "B", ["D"], o1="yes"), response(ids[4], "B")])
        self.p1 = self.tmp / "r1.json"
        self.p2 = self.tmp / "r2.json"
        self.p1.write_text(json.dumps(self.r1, indent=2, ensure_ascii=False))
        self.p2.write_text(json.dumps(self.r2, indent=2, ensure_ascii=False))
        self.out = self.tmp / "out"

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def run_main(self, *extra):
        argv = ["--reviews", str(self.p1), str(self.p2),
                "--mapping", str(self.map_path),
                "--cdpi-root", str(self.cdpi), "--out", str(self.out), *extra]
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = cr.main(argv)
        return code, err.getvalue()


class TestGate(AnalysisCase):
    def test_refuses_without_confirmation(self):
        code, err = self.run_main()
        self.assertEqual(code, 2)
        self.assertIn("Refusing to run", err)
        self.assertFalse(self.out.exists())

    def test_runs_with_confirmation(self):
        code, _ = self.run_main("--confirm-labelling-complete")
        self.assertEqual(code, 0)
        for f in ("report.md", "per_case.csv", "manifest.json", "summary.json",
                  "confusion_reviewer_vs_reviewer.csv"):
            self.assertTrue((self.out / f).exists(), f)

    def test_refuses_output_inside_app(self):
        project = HERE.parents[2]
        with self.assertRaises(cr.AnalysisError):
            cr.main(["--reviews", str(self.p1), str(self.p2),
                     "--mapping", str(self.map_path), "--cdpi-root",
                     str(self.cdpi), "--out", str(project / "app/x"),
                     "--confirm-labelling-complete"])


class TestInputVerification(AnalysisCase):
    def test_tampered_file_rejected(self):
        bad = json.loads(self.p1.read_text())
        bad["responses"][0]["primary_category"] = "D"
        self.p1.write_text(json.dumps(bad))
        with self.assertRaises(cr.AnalysisError):
            cr.load_review(self.p1, DATASET_SHA)

    def test_draft_and_wrong_dataset_rejected(self):
        self.p1.write_text(json.dumps(export("RV-A", self.r1["responses"],
                                             export_type="draft")))
        with self.assertRaises(cr.AnalysisError):
            cr.load_review(self.p1, DATASET_SHA)
        self.p1.write_text(json.dumps(export("RV-A", self.r1["responses"],
                                             dataset="c" * 64)))
        with self.assertRaises(cr.AnalysisError):
            cr.load_review(self.p1, DATASET_SHA)

    def test_unicode_integrity_matches_frontend_canonical_form(self):
        rs = [dict(r) for r in self.r1["responses"]]
        rs[0]["explanation"] = '  ünïcødé — "quoted"\nline  '
        self.p1.write_text(json.dumps(export("RV-A", rs), indent=2,
                                      ensure_ascii=False))
        self.assertEqual(cr.load_review(self.p1, DATASET_SHA)["responses"][0]
                         ["explanation"], rs[0]["explanation"])

    def test_heldout_labels_refused(self):
        for pid in ("C11", "D12", "../heldout/pair_A02"):
            with self.assertRaises(cr.AnalysisError):
                cr.reference_path(self.cdpi, pid, "final")


class TestStatistics(unittest.TestCase):
    def test_kappa_known_values(self):
        self.assertAlmostEqual(cr.cohen_kappa(list("AABB"), list("AABB")), 1.0)
        # po = 0.5, pe = 0.5 -> 0
        self.assertAlmostEqual(cr.cohen_kappa(list("ABAB"), list("AABB")), 0.0)
        # Classic 2x2 example: a=20,b=5,c=10,d=15 -> kappa = 0.4
        a = ["y"] * 25 + ["n"] * 25
        b = ["y"] * 20 + ["n"] * 5 + ["y"] * 10 + ["n"] * 15
        self.assertAlmostEqual(cr.cohen_kappa(a, b), 0.4)

    def test_kappa_undefined_cases(self):
        self.assertIsNone(cr.cohen_kappa([], []))
        self.assertIsNone(cr.cohen_kappa(list("AAA"), list("AAA")))

    def test_confusion_matrix(self):
        m = cr.confusion(list("ABA"), list("AAB"), ("A", "B"), ("A", "B"))
        self.assertEqual(m, [[1, 1], [1, 0]])


class TestPrimaryReference(AnalysisCase):
    def test_final_is_primary_and_listed_first(self):
        self.assertEqual(cr.PRIMARY_REFERENCE, "final")
        code, _ = self.run_main("--confirm-labelling-complete")
        self.assertEqual(code, 0)
        report = (self.out / "report.md").read_text()
        self.assertIn("RV-A_vs_reference_final (PRIMARY)", report)
        self.assertLess(report.index("reference_final"), report.index("reference_step1"))
        manifest = json.loads((self.out / "manifest.json").read_text())
        self.assertEqual(manifest["references"], ["final", "step1"])


class TestAnalysisContent(AnalysisCase):
    def setUp(self):
        super().setUp()
        refs, meta = {}, {}
        for w in ("final", "step1"):
            refs[w], meta[w], _ = cr.load_reference(self.cdpi, self.mapping, w)
        self.res = cr.analyse([self.r1, self.r2], refs, meta, self.mapping)

    def test_reports_both_references_separately(self):
        c = self.res["comparisons"]
        self.assertEqual(c["RV-A_vs_reference_final"]["agree"], 5)
        self.assertEqual(c["RV-A_vs_reference_step1"]["agree"], 4)
        self.assertAlmostEqual(c["RV-A_vs_reference_final"]
                               ["kappa_all_cd_as_category"], 1.0)

    def test_step1_sensitivity_excludes_not_demonstrably_blind(self):
        # synthetic PAIRS include A01, B01, B05 which are in the not-demonstrable set
        self.assertEqual(self.res["step1_excluded_not_demonstrably_blind"],
                         ["CASE-001", "CASE-002", "CASE-005"])
        s = self.res["comparisons"]["RV-A_vs_reference_step1_demonstrably_blind"]
        self.assertEqual(s["n"], 2)

    def test_cannot_determine_kept_and_counted(self):
        s = self.res["comparisons"]["RV-B_vs_reference_final"]
        self.assertEqual(s["cannot_determine_counts"], [0, 1])
        self.assertEqual(s["n"], 5)
        self.assertEqual(s["n_excluding_cd"], 4)
        m = dict(zip(s["matrix_rows"], s["matrix"]))
        self.assertEqual(m["C"][s["matrix_cols"].index("CANNOT_DETERMINE")], 1)

    def test_reviewer_disagreements_listed(self):
        self.assertEqual(self.res["disagreements"]["reviewer_vs_reviewer"],
                         ["CASE-003", "CASE-004"])
        self.assertEqual(self.res["disagreements"]["RV-B_vs_reference_final"],
                         ["CASE-003", "CASE-004"])

    def test_additional_findings_reported_separately(self):
        af = self.res["additional_findings"]
        # Confirmed additional categories only (RUBRIC-v1.0 §6, decision M3).
        self.assertEqual(af["additional_category_counts"], [{"C": 1}, {"D": 1}])
        c = af["presence_agreement_by_category"]["C"]
        # R1 finds C in CASE-002 (additional) and CASE-003 (primary);
        # R2 only SUSPECTS C in CASE-003 (additional under CD): not counted.
        self.assertEqual(c["reviewer_counts"], [2, 0])
        self.assertEqual(af["reference_final_found_anywhere"], [5, 4])

    def test_suspected_categories_under_cannot_determine_kept_separately(self):
        af = self.res["additional_findings"]
        self.assertEqual(af["suspected_under_cannot_determine"],
                         {"RV-A": {}, "RV-B": {"CASE-003": ["C"]}})
        self.assertEqual(af["suspected_category_counts"], [{}, {"C": 1}])
        self.assertEqual(af["cases_with_additional"], [1, 1])
        row = self.res["per_case"][2]
        self.assertEqual(row["RV-B_additional"], "C")          # preserved verbatim
        self.assertEqual(row["RV-B_additional_status"], "suspected")
        self.assertEqual(self.res["per_case"][1]["RV-A_additional_status"], "confirmed")
        code, _ = self.run_main("--confirm-labelling-complete")
        self.assertEqual(code, 0)
        report = (self.out / "report.md").read_text()
        self.assertIn("SUSPECTED", report)
        self.assertIn("Observation–category consistency", report)
        with (self.out / "per_case.csv").open(encoding="utf-8") as f:
            self.assertIn("RV-B_additional_status", f.readline())

    def test_finding_and_suspected_sets(self):
        cd = response("CASE-009", "CANNOT_DETERMINE", ["B", "C"])
        self.assertEqual(cr.finding_set(cd), [])
        self.assertEqual(cr.suspected_set(cd), ["B", "C"])
        mixed = response("CASE-009", "B", ["C"])
        self.assertEqual(cr.finding_set(mixed), ["B", "C"])
        self.assertEqual(cr.suspected_set(mixed), [])
        self.assertEqual(cr.finding_set(response("CASE-009", "A", o2="yes")), [])

    def test_observation_category_consistency_is_descriptive(self):
        ok_bc = response("CASE-009", "B", ["C"], o1="yes")
        ok_bc["onprem_denial_mechanism"] = ["explicit_deny"]
        ok_bc["opposing_shadow_present"] = "yes"
        self.assertEqual(cr.consistency_issues(ok_bc), [])
        a_o2 = response("CASE-009", "A", o2="yes", redundancy="yes")
        self.assertEqual(cr.consistency_issues(a_o2), [])  # A with O2/O4 = Yes is consistent
        b_no_obs = response("CASE-009", "B")
        self.assertEqual(cr.consistency_issues(b_no_obs), ["B_without_O1_explicit"])
        a_with_o3 = response("CASE-009", "A")
        a_with_o3["opposing_shadow_present"] = "yes"
        self.assertEqual(cr.consistency_issues(a_with_o3), ["O3_without_C"])
        unsure = response("CASE-009", "D", o1="unsure")
        self.assertEqual(cr.consistency_issues(unsure), ["D_without_O1_implicit_unsure"])
        cd = response("CASE-009", "CANNOT_DETERMINE", ["B"])
        self.assertEqual(cr.consistency_issues(cd), [])  # suspected: not checked
        cons = self.res["observation_category_consistency"]
        self.assertEqual(cons["RV-A"]["n"], 5)
        # Fixture answers record categories without supporting observations.
        self.assertIn("CASE-002", cons["RV-A"]["issues"])
        # Nothing is corrected: primaries are unchanged.
        self.assertEqual(self.res["per_case"][1]["RV-A_primary"], "B")

    def test_methodological_review_observations_listed_separately(self):
        mr = self.res["methodological_review"]
        self.assertEqual(mr["O2_reverse_direction"], {"RV-A": [], "RV-B": ["CASE-001"]})
        self.assertEqual(mr["O4_same_action_redundancy"]["RV-B"], ["CASE-001"])
        self.assertEqual(mr["primary_A_with_review_observation"]["RV-B"], ["CASE-001"])
        # still agrees on primary A: review observations never change categories
        self.assertNotIn("CASE-001", self.res["disagreements"]["reviewer_vs_reviewer"])

    def test_answers_are_verbatim_in_per_case(self):
        row = self.res["per_case"][1]
        self.assertEqual(row["RV-A_additional"], "C")
        self.assertEqual(row["pair_id"], "B01")
        self.assertEqual(row["RV-A_explanation"], "Synthetic.")


if __name__ == "__main__":
    unittest.main()
