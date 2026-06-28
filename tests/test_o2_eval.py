"""O2 part 2 tests: the evaluation harness (src/cdpi/eval).

Fixtures are hand-crafted configuration pairs that pass through the real
O1.2 parsers and the real O2 engine, with ground-truth `label_final.json`
files we author so the expected confusion matrix - and therefore the
expected precision / recall / F1 - is known by construction. The suite
covers:

  * the Clopper-Pearson interval against published values;
  * the match rule for every outcome (TP/FP/FN/TN), including a
    MULTI-FINDING pair whose incidental second category is recorded as a
    secondary finding rather than a false positive;
  * a TIMEOUT-as-undecided pair, which must score as a miss (FN), never as
    a confirmed conflict;
  * end-to-end scoring of a small corpus with a known F1 = 0.75;
  * the seal discipline: the harness scores only the development partition
    and refuses any path inside the sealed held-out partition.
"""

import json
from pathlib import Path

import pytest
import z3

from cdpi.eval import harness
from cdpi.eval.stats import clopper_pearson, reg_incomplete_beta
from cdpi.engine import smt_pass, verify_pair


# =============================================================== fixtures ==
def _cisco_cfg(acl_lines):
    body = "\n".join(f" {line}" for line in acl_lines)
    return ("hostname edge-fixture\n!\n"
            "ip access-list extended HYBRID-FIX\n"
            f"{body}\n!\n"
            "interface GigabitEthernet0/1\n"
            " ip access-group HYBRID-FIX in\n!\n")


def _sg_export(ingress):
    """`ingress`: list of (protocol, from_port, to_port, cidr, description)."""
    perms = [{"IpProtocol": proto, "FromPort": lo, "ToPort": hi,
              "UserIdGroupPairs": [], "Ipv6Ranges": [], "PrefixListIds": [],
              "IpRanges": [{"Description": desc, "CidrIp": cidr}]}
             for proto, lo, hi, cidr, desc in ingress]
    return {"SecurityGroups": [{
        "GroupId": "sg-fixture01", "GroupName": "cdpi-fixture",
        "Description": "eval test fixture",
        "IpPermissions": perms,
        "IpPermissionsEgress": [{
            "IpProtocol": "-1", "UserIdGroupPairs": [], "Ipv6Ranges": [],
            "PrefixListIds": [],
            "IpRanges": [{"Description": "default egress allow-all",
                          "CidrIp": "0.0.0.0/0"}]}],
    }]}


# Reusable shapes (mirroring the engine test fixtures, no corpus content).
CLEAN_ACL = ["permit tcp 10.0.0.0 0.0.0.255 172.16.1.0 0.0.0.255 eq 443",
             "permit udp 10.0.0.0 0.0.0.255 172.16.1.0 0.0.0.255 eq 53"]
CLEAN_SG = [("tcp", 443, 443, "10.0.0.0/24", "https"),
            ("udp", 53, 53, "10.0.0.0/24", "dns")]

B_ACL = ["deny tcp any 172.16.1.0 0.0.0.255 eq 3306",
         "permit tcp 10.0.0.0 0.0.0.255 172.16.1.0 0.0.0.255 eq 443"]
B_SG = [("tcp", 3306, 3306, "0.0.0.0/0", "CONFLICT mysql"),
        ("tcp", 443, 443, "10.0.0.0/24", "https")]

# A top-of-list deny that both conflicts with the cloud permit (B) and
# shadows the later on-prem permit (C): a genuine multi-finding pair.
MIXED_ACL = ["deny tcp any 172.16.1.0 0.0.0.255 eq 443",
             "permit tcp 10.0.0.0 0.0.0.255 172.16.1.0 0.0.0.255 eq 443"]
MIXED_SG = [("tcp", 443, 443, "10.0.0.0/24", "https")]

SHADOW_ACL = ["permit tcp 10.0.0.0 0.0.255.255 172.16.1.0 0.0.0.255 eq 443",
              "permit tcp 10.0.5.0 0.0.0.255 172.16.1.0 0.0.0.255 eq 443"]
SHADOW_SG = [("tcp", 443, 443, "10.0.0.0/16", "https")]

DRIFT_ACL = ["permit tcp 10.0.0.0 0.0.0.255 172.16.1.0 0.0.0.255 eq 443"]
DRIFT_SG = [("tcp", 443, 443, "10.0.0.0/24", "https"),
            ("tcp", 8080, 8080, "10.9.0.0/24", "alt-http")]


def _label(pid, category, conflict):
    return {"pair_id": pid, "category": category,
            "conflict_present": conflict, "status": "agreed", "blind": True}


def _make_pair(base_dir, pid, acl_lines, ingress, label=None):
    """Write a pair_<pid> folder (cisco.cfg + aws_export.json), and a
    label_final.json when `label` is given."""
    pair = base_dir / f"pair_{pid}"
    pair.mkdir(parents=True)
    (pair / "cisco.cfg").write_text(_cisco_cfg(acl_lines), encoding="utf-8")
    (pair / "aws_export.json").write_text(json.dumps(_sg_export(ingress)),
                                          encoding="utf-8")
    if label is not None:
        (pair / "label_final.json").write_text(json.dumps(label),
                                               encoding="utf-8")
    return pair


# ==================================================== Clopper-Pearson ======
def test_incomplete_beta_matches_closed_form():
    # I_x(1, 10) = 1 - (1 - x)^10; check at x = 0.3
    assert reg_incomplete_beta(0.3, 1, 10) == pytest.approx(
        1 - 0.7 ** 10, abs=1e-9)


def test_clopper_pearson_known_values():
    lo, hi = clopper_pearson(8, 10, 0.05)
    assert lo == pytest.approx(0.4439, abs=5e-4)
    assert hi == pytest.approx(0.9748, abs=5e-4)


def test_clopper_pearson_degenerate_endpoints():
    assert clopper_pearson(0, 10, 0.05)[0] == 0.0
    assert clopper_pearson(0, 10, 0.05)[1] == pytest.approx(0.3085, abs=5e-4)
    assert clopper_pearson(10, 10, 0.05)[1] == 1.0
    assert clopper_pearson(10, 10, 0.05)[0] == pytest.approx(0.6915, abs=5e-4)
    assert clopper_pearson(0, 0) == (0.0, 1.0)        # uninformative


def test_clopper_pearson_brackets_the_point_estimate():
    lo, hi = clopper_pearson(3, 4, 0.05)
    assert 0.0 <= lo <= 0.75 <= hi <= 1.0


# ==================================================== match rule (RQ1) =====
def _verdict(tmp_path, acl, sg):
    return verify_pair(_make_pair(tmp_path, "T01", acl, sg))


def test_true_positive_dominant_category_matches(tmp_path):
    score = harness.score_pair(_label("B01", "B", True),
                               _verdict(tmp_path, B_ACL, B_SG))
    assert score.outcome == "TP"
    assert score.dominant_matched is True
    assert score.secondary == ()


def test_true_negative_clean_pair(tmp_path):
    score = harness.score_pair(_label("A01", "A", False),
                               _verdict(tmp_path, CLEAN_ACL, CLEAN_SG))
    assert score.outcome == "TN"
    assert score.engine_conflict is False


def test_false_positive_engine_flags_conflict_free_pair(tmp_path):
    # The pair is labelled conflict-free (A) but uses a B config, so the
    # engine reports a conflict: a false positive.
    score = harness.score_pair(_label("A09", "A", False),
                               _verdict(tmp_path, B_ACL, B_SG))
    assert score.outcome == "FP"


def test_false_negative_missed_conflict(tmp_path):
    score = harness.score_pair(_label("B09", "B", True),
                               _verdict(tmp_path, CLEAN_ACL, CLEAN_SG))
    assert score.outcome == "FN"


def test_multi_finding_secondary_is_not_a_false_positive(tmp_path):
    """A B pair on which the engine ALSO flags an incidental shadow C:
    matches on the labelled dominant (B) as a TP, records C as a secondary
    finding, and does NOT inflate the false-positive count."""
    verdict = _verdict(tmp_path, MIXED_ACL, MIXED_SG)
    assert [f.category for f in verdict.conflicts] == ["B", "C"]   # guard
    score = harness.score_pair(_label("B12", "B", True), verdict)
    assert score.outcome == "TP"
    assert score.dominant_matched is True
    assert score.secondary == ("C",)
    assert "C" in score.engine_categories


def test_timeout_is_scored_as_a_miss_not_a_conflict(tmp_path, monkeypatch):
    """When the solver exhausts its budget the candidate is UNDECIDED, so a
    labelled conflict the engine cannot confirm scores as a false negative,
    and the undecided count is recorded for the failure taxonomy."""
    monkeypatch.setattr(smt_pass, "_check", lambda solver: z3.unknown)
    verdict = _verdict(tmp_path, B_ACL, B_SG)
    assert verdict.conflict_present is False and verdict.undecided
    score = harness.score_pair(_label("B07", "B", True), verdict)
    assert score.outcome == "FN"
    assert score.undecided == len(verdict.undecided)
    assert "undecided" in score.note


def test_drift_pair_scores_true_positive(tmp_path):
    score = harness.score_pair(_label("D01", "D", True),
                               _verdict(tmp_path, DRIFT_ACL, DRIFT_SG))
    assert score.outcome == "TP"


# ==================================================== metrics + F1 =========
def _scores_with_counts(tp, fp, fn, tn):
    rows = []
    for i in range(tp):
        rows.append(harness.PairScore(f"TP{i}", "B", True, "agreed", True,
                                      True, ("B",), True, "TP", (), 0, ""))
    for i in range(fp):
        rows.append(harness.PairScore(f"FP{i}", "A", False, "agreed", True,
                                      True, ("B",), False, "FP", (), 0, ""))
    for i in range(fn):
        rows.append(harness.PairScore(f"FN{i}", "B", True, "agreed", True,
                                      False, (), False, "FN", (), 0, ""))
    for i in range(tn):
        rows.append(harness.PairScore(f"TN{i}", "A", False, "agreed", True,
                                      False, (), False, "TN", (), 0, ""))
    return rows


def test_metrics_known_f1():
    m = harness.metrics_from_scores(_scores_with_counts(3, 1, 1, 1))
    assert (m.tp, m.fp, m.fn, m.tn) == (3, 1, 1, 1)
    assert m.precision == pytest.approx(0.75)
    assert m.recall == pytest.approx(0.75)
    assert m.f1 == pytest.approx(0.75)
    # exact intervals bracket the point estimates
    assert m.precision_ci[0] <= 0.75 <= m.precision_ci[1]
    assert m.recall_ci[0] <= 0.75 <= m.recall_ci[1]
    assert m.f1_ci[0] <= 0.75 <= m.f1_ci[1]


def test_metrics_perfect_scores():
    m = harness.metrics_from_scores(_scores_with_counts(5, 0, 0, 3))
    assert m.precision == 1.0 and m.recall == 1.0 and m.f1 == 1.0
    assert m.f1 >= harness.RQ1_F1_TARGET


# ==================================================== end-to-end corpus ====
def _known_f1_corpus(root):
    dev = root / "dev"
    _make_pair(dev, "A01", CLEAN_ACL, CLEAN_SG, _label("A01", "A", False))   # TN
    _make_pair(dev, "B01", B_ACL, B_SG, _label("B01", "B", True))            # TP
    _make_pair(dev, "C01", SHADOW_ACL, SHADOW_SG, _label("C01", "C", True))  # TP
    _make_pair(dev, "M01", MIXED_ACL, MIXED_SG, _label("M01", "B", True))    # TP (sec C)
    _make_pair(dev, "F01", CLEAN_ACL, CLEAN_SG, _label("F01", "B", True))    # FN
    _make_pair(dev, "P01", B_ACL, B_SG, _label("P01", "A", False))           # FP
    _make_pair(dev, "U01", CLEAN_ACL, CLEAN_SG, label=None)                  # unlabelled
    return root


def test_evaluate_corpus_known_f1_and_csv_outputs(tmp_path):
    corpus = _known_f1_corpus(tmp_path / "corpus")
    out = tmp_path / "results"
    report = harness.evaluate_corpus(corpus, out_dir=out, runs=2,
                                     output_fn=lambda *a, **k: None)

    assert report.dev_pairs_total == 7
    assert report.scored == 6
    assert report.unlabelled == ("U01",)
    m = report.metrics
    assert (m.tp, m.fp, m.fn, m.tn) == (3, 1, 1, 1)
    assert m.f1 == pytest.approx(0.75)

    # all three CSVs exist and have one data row per scored pair
    pairs_csv = (out / "rq1_pairs.csv").read_text(encoding="utf-8").splitlines()
    latency_csv = (out / "rq2_latency.csv").read_text(
        encoding="utf-8").splitlines()
    summary_csv = (out / "rq1_summary.csv").read_text(encoding="utf-8")
    assert len(pairs_csv) == 1 + 6        # header + 6 scored pairs
    assert len(latency_csv) == 1 + 6
    assert "f1," in summary_csv and "clopper-pearson" in summary_csv

    # the multi-finding pair recorded its secondary, not a false positive
    m01 = next(s for s in report.scores if s.pair_id == "M01")
    assert m01.outcome == "TP" and m01.secondary == ("C",)


def test_latency_reports_size_and_budget(tmp_path):
    pair = _make_pair(tmp_path / "dev", "B01", B_ACL, B_SG)
    latency, verdict = harness.measure_latency(pair, runs=3)
    assert latency.runs == 3
    assert latency.rule_count > 0
    assert latency.budget_seconds == pytest.approx(
        harness.BUDGET_SECONDS_PER_100 * latency.rule_count / 100.0)
    assert latency.median_seconds >= 0.0
    assert latency.within_budget is True       # tiny fixture, well under 5 s


def test_count_rules_counts_both_domains(tmp_path):
    pair = _make_pair(tmp_path / "dev", "B01", B_ACL, B_SG)
    # both on-prem and cloud rules, including materialised denies, are counted
    assert harness.count_rules(pair) >= len(B_ACL) + len(B_SG)


# ==================================================== seal discipline ======
def test_harness_scores_dev_only_and_never_reads_heldout(tmp_path):
    """A held-out pair sits beside the dev pairs with a DELIBERATELY broken
    cisco.cfg: if the harness ever read it, parsing would explode. It must
    be neither enumerated nor read."""
    corpus = tmp_path / "corpus"
    _make_pair(corpus / "dev", "A01", CLEAN_ACL, CLEAN_SG,
               _label("A01", "A", False))
    sealed = corpus / "heldout" / "pair_A02"
    sealed.mkdir(parents=True)
    (sealed / "cisco.cfg").write_text("!!! not a config", encoding="utf-8")
    (sealed / "aws_export.json").write_text("{ broken", encoding="utf-8")
    (sealed / "label_final.json").write_text(
        json.dumps(_label("A02", "A", False)), encoding="utf-8")

    report = harness.evaluate_corpus(corpus, out_dir=None, runs=1)
    assert {s.pair_id for s in report.scores} == {"A01"}
    assert report.dev_pairs_total == 1


def test_harness_refuses_explicit_heldout_path(tmp_path):
    sealed = tmp_path / "corpus" / "heldout" / "pair_A02"
    sealed.mkdir(parents=True)
    (sealed / "cisco.cfg").write_text(_cisco_cfg(CLEAN_ACL), encoding="utf-8")
    (sealed / "aws_export.json").write_text(json.dumps(_sg_export(CLEAN_SG)),
                                            encoding="utf-8")
    for call in (harness.load_label, harness.count_rules,
                 harness.measure_latency):
        with pytest.raises(PermissionError):
            call(sealed)


def test_eval_package_sources_do_not_name_the_sealed_partition():
    """Textual seal (complements the repo-wide test in test_o1_partition):
    the eval package reaches the sealed-partition NAME only via the import
    from corpus.partition, never by spelling it, so the literal must not
    appear in its own sources."""
    eval_dir = Path(__file__).resolve().parents[1] / "src" / "cdpi" / "eval"
    for py in eval_dir.glob("*.py"):
        assert "heldout" not in py.read_text(encoding="utf-8").lower(), py.name
