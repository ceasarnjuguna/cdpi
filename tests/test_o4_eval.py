"""O4 tests: the RQ4 time-reduction evaluation harness (cdpi.eval.rq4).

Fixtures are hand-crafted configuration pairs that pass through the real
O1.2 parsers, the real O2 engine and the real O3 synthesis passes, so the
end-to-end pipeline timing exercises exactly the code the tool ships. The
suite covers:

  * the documented seeded sample (counts B=4/C=3/D=3, determinism, seed
    sensitivity, category A excluded, too-small corpus raises);
  * the five-run-median pipeline timing per category, including artefact
    emission, on pairs whose ground-truth annotation files are deliberately
    BROKEN so any read of them would explode (blindness);
  * the tool-times CSV (per-pair rows plus a summary row) and the
    manual_times.csv template, which is never overwritten once present;
  * the report in both modes: filled manual times against the RQ4 >= 50%
    target with known reductions, and literature baselines with a known
    reduction range (plus template creation when benchmarks.csv is absent);
  * check-manual-fixes resolution criteria per category, including the Z3
    permit-growth security check for Category C and the four judgement
    outcomes (resolved, unresolved, parse failure, nothing to judge);
  * seal discipline: sealed paths are refused, and the module source spells
    neither the sealed partition nor any ground-truth artefact name.
"""

import json
from pathlib import Path

import pytest

from cdpi.eval import rq4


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
        "Description": "o4 test fixture",
        "IpPermissions": perms,
        "IpPermissionsEgress": [{
            "IpProtocol": "-1", "UserIdGroupPairs": [], "Ipv6Ranges": [],
            "PrefixListIds": [],
            "IpRanges": [{"Description": "default egress allow-all",
                          "CidrIp": "0.0.0.0/0"}]}],
    }]}


CLEAN_ACL = ["permit tcp 10.0.0.0 0.0.0.255 172.16.1.0 0.0.0.255 eq 443",
             "permit udp 10.0.0.0 0.0.0.255 172.16.1.0 0.0.0.255 eq 53"]
CLEAN_SG = [("tcp", 443, 443, "10.0.0.0/24", "https"),
            ("udp", 53, 53, "10.0.0.0/24", "dns")]

B_ACL = ["deny tcp any 172.16.1.0 0.0.0.255 eq 3306",
         "permit tcp 10.0.0.0 0.0.0.255 172.16.1.0 0.0.0.255 eq 443"]
B_SG = [("tcp", 3306, 3306, "0.0.0.0/0", "CONFLICT mysql"),
        ("tcp", 443, 443, "10.0.0.0/24", "https")]

SHADOW_ACL = ["permit tcp 10.0.0.0 0.0.255.255 172.16.1.0 0.0.0.255 eq 443",
              "permit tcp 10.0.5.0 0.0.0.255 172.16.1.0 0.0.0.255 eq 443"]
SHADOW_SG = [("tcp", 443, 443, "10.0.0.0/16", "https")]

DRIFT_ACL = ["permit tcp 10.0.0.0 0.0.0.255 172.16.1.0 0.0.0.255 eq 443"]
DRIFT_SG = [("tcp", 443, 443, "10.0.0.0/24", "https"),
            ("tcp", 8080, 8080, "10.9.0.0/24", "alt-http")]

SHAPES = {"A": (CLEAN_ACL, CLEAN_SG), "B": (B_ACL, B_SG),
          "C": (SHADOW_ACL, SHADOW_SG), "D": (DRIFT_ACL, DRIFT_SG)}


def _make_pair(base_dir, pid, acl_lines, ingress):
    """Write a pair_<pid> folder. The ground-truth annotation artefacts a
    real pair directory carries are BOOBY-TRAPPED (invalid JSON): if the
    harness ever opened one, the test run would explode."""
    pair = base_dir / f"pair_{pid}"
    pair.mkdir(parents=True)
    (pair / "cisco.cfg").write_text(_cisco_cfg(acl_lines), encoding="utf-8")
    (pair / "aws_export.json").write_text(json.dumps(_sg_export(ingress)),
                                          encoding="utf-8")
    (pair / "intended.json").write_text("{ NOT JSON", encoding="utf-8")
    (pair / "label_final.json").write_text("{ NOT JSON", encoding="utf-8")
    return pair


def _sample_corpus(root):
    """A dev corpus just big enough to sample: 4 B, 3 C, 3 D (plus an A
    pair that must never be sampled)."""
    dev = root / "dev"
    _make_pair(dev, "A01", *SHAPES["A"])
    for i in range(1, 5):
        _make_pair(dev, f"B{i:02d}", *SHAPES["B"])
    for i in range(1, 4):
        _make_pair(dev, f"C{i:02d}", *SHAPES["C"])
    for i in range(1, 4):
        _make_pair(dev, f"D{i:02d}", *SHAPES["D"])
    return root


def _empty_dev_pairs(root, ids):
    """Bare pair directories: sampling reads names only, never contents."""
    dev = root / "dev"
    for pid in ids:
        (dev / f"pair_{pid}").mkdir(parents=True)
    return root


# ================================================================ sampling ==
BIG_IDS = ([f"B{i:02d}" for i in range(1, 7)]
           + [f"C{i:02d}" for i in range(1, 6)]
           + [f"D{i:02d}" for i in range(1, 6)]
           + ["A01", "A02"])


def test_sample_counts_and_categories(tmp_path):
    corpus = _empty_dev_pairs(tmp_path / "corpus", BIG_IDS)
    sample = rq4.sample_pairs(corpus)
    ids = [p.name[len("pair_"):] for p in sample]
    assert len(ids) == 10
    counts = {c: sum(1 for i in ids if i.startswith(c)) for c in "ABCD"}
    assert counts == {"A": 0, "B": 4, "C": 3, "D": 3}
    assert len(set(ids)) == 10


def test_sample_is_deterministic_and_seed_sensitive(tmp_path):
    corpus = _empty_dev_pairs(tmp_path / "corpus", BIG_IDS)
    first = [p.name for p in rq4.sample_pairs(corpus)]
    second = [p.name for p in rq4.sample_pairs(corpus)]
    assert first == second
    other = [p.name for p in rq4.sample_pairs(corpus, seed=1)]
    assert first != other


def test_sample_requires_enough_pairs(tmp_path):
    corpus = _empty_dev_pairs(tmp_path / "corpus",
                              ["B01", "B02", "B03", "C01", "C02", "C03",
                               "D01", "D02", "D03"])          # only 3 B
    with pytest.raises(ValueError, match="category-B"):
        rq4.sample_pairs(corpus)


def test_sample_command_prints_seed_rule_and_ids(tmp_path):
    corpus = _empty_dev_pairs(tmp_path / "corpus", BIG_IDS)
    lines = []
    result = rq4.command_sample(corpus, output_fn=lines.append)
    text = "\n".join(lines)
    assert str(rq4.SAMPLE_SEED) in text
    assert "sample rule" in text
    for pid in result["sample"]:
        assert pid in text


# ==================================================== pipeline timing =======
@pytest.mark.parametrize("category,artefact", [
    ("B", "finding0_sg.json"),
    ("C", "finding0_acl.cfg"),
    ("D", "finding0_sg.json"),
])
def test_measure_pair_times_and_emits(tmp_path, category, artefact):
    pair = _make_pair(tmp_path / "dev", f"{category}01", *SHAPES[category])
    emit_dir = tmp_path / "emitted"
    timing = rq4.measure_pair(pair, emit_dir, runs=2)
    assert timing.category == category
    assert timing.runs == 2
    assert timing.findings >= 1
    assert timing.resolved == timing.findings
    assert timing.emitted == timing.resolved
    assert timing.median_seconds > 0.0
    assert timing.min_seconds <= timing.median_seconds <= timing.max_seconds
    for stage in ("parse", "verify", "synthesise", "reverify", "emit"):
        assert getattr(timing, f"{stage}_median_seconds") >= 0.0
    assert (emit_dir / pair.name / artefact).exists()


def test_measure_pair_rejects_bad_runs_and_category(tmp_path):
    pair = _make_pair(tmp_path / "dev", "B01", *SHAPES["B"])
    with pytest.raises(ValueError, match="runs"):
        rq4.measure_pair(pair, tmp_path / "e", runs=0)
    a_pair = _make_pair(tmp_path / "dev", "A01", *SHAPES["A"])
    with pytest.raises(ValueError, match="category"):
        rq4.measure_pair(a_pair, tmp_path / "e", runs=1)


def test_time_command_writes_csv_and_template(tmp_path):
    corpus = _sample_corpus(tmp_path / "corpus")
    out = tmp_path / "results"
    lines = []
    result = rq4.command_time(corpus, out, runs=1, output_fn=lines.append)

    assert len(result["timings"]) == 10
    rows = list((out / "rq4_tool_times.csv").read_text(
        encoding="utf-8").splitlines())
    assert len(rows) == 1 + 10 + 1               # header + pairs + summary
    assert rows[0].startswith("row,pair_id,category,sample_seed,runs")
    assert rows[-1].startswith("summary,ALL,")

    template = (out / "manual_times.csv").read_text(encoding="utf-8")
    tlines = template.splitlines()
    assert tlines[0] == "pair_id,category,manual_minutes,fix_matches_tool"
    assert len(tlines) == 1 + 10
    for line in tlines[1:]:                      # blank, researcher's to fill
        assert line.endswith(",,")

    text = "\n".join(lines)
    assert str(rq4.SAMPLE_SEED) in text          # sample printed with seed
    for pid in result["sample"]:
        assert pid in text


def test_manual_template_is_never_overwritten(tmp_path):
    corpus = _sample_corpus(tmp_path / "corpus")
    out = tmp_path / "results"
    out.mkdir()
    filled = ("pair_id,category,manual_minutes,fix_matches_tool\n"
              "B01,B,12.5,y\n")
    (out / "manual_times.csv").write_text(filled, encoding="utf-8")
    result = rq4.command_time(corpus, out, runs=1,
                              output_fn=lambda *a, **k: None)
    assert result["template_written"] is False
    assert (out / "manual_times.csv").read_text(encoding="utf-8") == filled


# ==================================================== report: manual mode ===
def _timing(pid, cat, med):
    return rq4.PairTiming(
        pair_id=pid, category=cat, sample_seed=rq4.SAMPLE_SEED, runs=5,
        findings=1, resolved=1, emitted=1, median_seconds=med,
        min_seconds=med, max_seconds=med, parse_median_seconds=0.0,
        verify_median_seconds=0.0, synthesise_median_seconds=0.0,
        reverify_median_seconds=0.0, emit_median_seconds=0.0)


def test_report_manual_mode_known_reductions(tmp_path):
    out = tmp_path / "results"
    rq4.write_tool_times_csv(out / "rq4_tool_times.csv",
                             [_timing("B01", "B", 30.0),
                              _timing("C01", "C", 30.0)],
                             runs=5, seed=rq4.SAMPLE_SEED)
    (out / "manual_times.csv").write_text(
        "pair_id,category,manual_minutes,fix_matches_tool\n"
        "B01,B,1.0,y\n"          # 60 s manual vs 30 s tool -> 0.50
        "C01,C,2.0,n\n"          # 120 s manual vs 30 s tool -> 0.75
        "D01,D,,\n",             # unfilled: awaiting the manual experiment
        encoding="utf-8")

    summary = rq4.command_report(out, output_fn=lambda *a, **k: None)
    assert summary["mode"] == "manual"
    assert summary["pairs"] == 2
    assert summary["median_reduction"] == pytest.approx(0.625)
    assert summary["meets_target"] is True

    report = (out / "rq4_report.csv").read_text(encoding="utf-8")
    lines = report.splitlines()
    assert len(lines) == 1 + 2 + 1               # header + 2 pairs + summary
    assert "manual,pair,B01" in report and "0.500000" in report
    assert "manual,pair,C01" in report and "0.750000" in report
    assert "manual,summary,ALL" in report and "0.625000" in report


def test_report_manual_mode_junk_minutes_raise(tmp_path):
    out = tmp_path / "results"
    rq4.write_tool_times_csv(out / "rq4_tool_times.csv",
                             [_timing("B01", "B", 30.0)],
                             runs=5, seed=rq4.SAMPLE_SEED)
    (out / "manual_times.csv").write_text(
        "pair_id,category,manual_minutes,fix_matches_tool\n"
        "B01,B,fast,y\n", encoding="utf-8")
    with pytest.raises(ValueError, match="manual_minutes"):
        rq4.command_report(out, output_fn=lambda *a, **k: None)


# ================================================ report: benchmark mode ====
def test_report_benchmark_mode_known_range(tmp_path):
    out = tmp_path / "results"
    rq4.write_tool_times_csv(out / "rq4_tool_times.csv",
                             [_timing("B01", "B", 30.0)],
                             runs=5, seed=rq4.SAMPLE_SEED)
    (out / "benchmarks.csv").write_text(
        "source,task_description,reported_time_low,reported_time_high\n"
        "PLACEHOLDER-SOURCE,firewall rule change,5,15\n", encoding="utf-8")

    summary = rq4.command_report(out, output_fn=lambda *a, **k: None)
    assert summary["mode"] == "benchmark"
    assert summary["tool_median_seconds"] == pytest.approx(30.0)
    (source, _task, low, high, red_low, red_high), = summary["benchmarks"]
    assert (source, low, high) == ("PLACEHOLDER-SOURCE", 5.0, 15.0)
    assert red_low == pytest.approx((300 - 30) / 300)      # 0.90
    assert red_high == pytest.approx((900 - 30) / 900)     # ~0.9667

    report = (out / "rq4_report.csv").read_text(encoding="utf-8")
    assert "benchmark,benchmark,PLACEHOLDER-SOURCE" in report
    assert "0.900000" in report


def test_report_creates_empty_benchmarks_template(tmp_path):
    out = tmp_path / "results"
    rq4.write_tool_times_csv(out / "rq4_tool_times.csv",
                             [_timing("B01", "B", 30.0)],
                             runs=5, seed=rq4.SAMPLE_SEED)
    summary = rq4.command_report(out, output_fn=lambda *a, **k: None)
    assert summary["mode"] == "benchmark-template"
    template = (out / "benchmarks.csv").read_text(encoding="utf-8")
    # header only: baseline values are the researcher's to source
    assert template.splitlines() == [
        "source,task_description,reported_time_low,reported_time_high"]


def test_report_requires_tool_times(tmp_path):
    with pytest.raises(ValueError, match="time"):
        rq4.command_report(tmp_path / "results",
                           output_fn=lambda *a, **k: None)


# ================================================== check-manual-fixes ======
def _fix(fixes_root, pid, cisco_text=None, aws_obj=None, aws_text=None):
    fix = fixes_root / f"pair_{pid}"
    fix.mkdir(parents=True)
    if cisco_text is not None:
        (fix / "cisco.cfg").write_text(cisco_text, encoding="utf-8")
    if aws_obj is not None:
        aws_text = json.dumps(aws_obj)
    if aws_text is not None:
        (fix / "aws_export.json").write_text(aws_text, encoding="utf-8")
    return fix


def test_check_b_fix_revoking_offender_resolves(tmp_path):
    pair = _make_pair(tmp_path / "dev", "B01", *SHAPES["B"])
    fix = _fix(tmp_path / "fixes", "B01",
               aws_obj=_sg_export([("tcp", 443, 443, "10.0.0.0/24", "https")]))
    check = rq4.check_manual_fix(pair, fix)
    assert check.target_before >= 1
    assert check.resolved is True
    assert check.target_remaining == 0 and check.new_findings == ()


def test_check_unchanged_export_stays_unresolved(tmp_path):
    pair = _make_pair(tmp_path / "dev", "B02", *SHAPES["B"])
    fix = _fix(tmp_path / "fixes", "B02", aws_obj=_sg_export(B_SG))
    check = rq4.check_manual_fix(pair, fix)
    assert check.resolved is False
    assert check.target_remaining >= 1


def test_check_c_fix_removing_redundant_rule_resolves(tmp_path):
    pair = _make_pair(tmp_path / "dev", "C01", *SHAPES["C"])
    fix = _fix(tmp_path / "fixes", "C01",
               cisco_text=_cisco_cfg([SHADOW_ACL[0]]))
    check = rq4.check_manual_fix(pair, fix)
    assert check.security_ok is True
    assert check.resolved is True


def test_check_c_fix_that_grows_permits_is_rejected(tmp_path):
    """Deleting the shadow by replacing the ACL with a blanket permit clears
    the shadow but GROWS the permit set: the Z3 security check must reject
    it even though the verifier alone sees no conflict."""
    pair = _make_pair(tmp_path / "dev", "C02", *SHAPES["C"])
    fix = _fix(tmp_path / "fixes", "C02",
               cisco_text=_cisco_cfg(["permit tcp any any"]))
    check = rq4.check_manual_fix(pair, fix)
    assert check.target_remaining == 0            # no shadow left, and yet:
    assert check.security_ok is False
    assert check.resolved is False
    assert "GROWS" in check.note


def test_check_fix_that_does_not_parse_is_unresolved(tmp_path):
    pair = _make_pair(tmp_path / "dev", "B03", *SHAPES["B"])
    fix = _fix(tmp_path / "fixes", "B03", aws_text="{ nope")
    check = rq4.check_manual_fix(pair, fix)
    assert check.resolved is False
    assert "parse" in check.note


def test_check_without_fix_artefacts_is_not_judged(tmp_path):
    pair = _make_pair(tmp_path / "dev", "B04", *SHAPES["B"])
    fix = tmp_path / "fixes" / "pair_B04"
    fix.mkdir(parents=True)
    check = rq4.check_manual_fix(pair, fix)
    assert check.resolved is None
    assert "no fix artefacts" in check.note


def test_check_clean_pair_has_nothing_to_resolve(tmp_path):
    pair = _make_pair(tmp_path / "dev", "B05", *SHAPES["A"])
    fix = _fix(tmp_path / "fixes", "B05", aws_obj=_sg_export(CLEAN_SG))
    check = rq4.check_manual_fix(pair, fix)
    assert check.resolved is None
    assert "nothing to resolve" in check.note


def test_check_command_scans_folder_and_writes_csv(tmp_path):
    corpus = tmp_path / "corpus"
    _make_pair(corpus / "dev", "B01", *SHAPES["B"])
    fixes = tmp_path / "fixes"
    _fix(fixes, "B01",
         aws_obj=_sg_export([("tcp", 443, 443, "10.0.0.0/24", "https")]))
    _fix(fixes, "B99", cisco_text="whatever")     # no such dev pair
    out = tmp_path / "results"
    summary = rq4.command_check_manual_fixes(
        corpus, fixes, out, output_fn=lambda *a, **k: None)
    assert summary["checked"] == 2
    assert summary["resolved"] == 1
    csv_text = (out / "rq4_manual_fix_checks.csv").read_text(encoding="utf-8")
    assert "B01" in csv_text and "True" in csv_text
    assert "no such development pair" in csv_text


def test_check_command_reports_missing_fixes_dir(tmp_path):
    summary = rq4.command_check_manual_fixes(
        tmp_path / "corpus", tmp_path / "fixes", tmp_path / "results",
        output_fn=lambda *a, **k: None)
    assert summary["checked"] == 0
    assert not (tmp_path / "results" / "rq4_manual_fix_checks.csv").exists()


# ==================================================== reference card ========
def test_reference_card_content(tmp_path):
    dest = tmp_path / "docs" / "manual_repair_reference.md"
    rq4.command_reference_card(dest, output_fn=lambda *a, **k: None)
    card = dest.read_text(encoding="utf-8")
    for heading in ("## Category B", "## Category C", "## Category D",
                    "## Ground rules"):
        assert heading in card
    assert "revoke-security-group-ingress" in card
    assert "authorize-security-group-ingress" in card
    assert "ip access-list extended" in card
    assert "manual_fixes" in card
    assert "Tighten only" in card


# ==================================================== seal + blindness ======
def test_sealed_paths_are_refused(tmp_path):
    sealed = tmp_path / "corpus" / "heldout"
    pair = _make_pair(sealed, "B01", *SHAPES["B"])
    with pytest.raises(PermissionError):
        rq4.measure_pair(pair, tmp_path / "e", runs=1)
    with pytest.raises(PermissionError):
        rq4.check_manual_fix(pair, tmp_path / "fixes")


def test_rq4_source_is_blind_and_sealed():
    """The module may not spell the sealed partition's name (it avoids it
    via the shared harness guard) nor any ground-truth artefact name: the
    sample is drawn from directory names and timing reads only the two
    engine inputs."""
    src = (Path(__file__).resolve().parents[1] / "src" / "cdpi" / "eval"
           / "rq4.py").read_text(encoding="utf-8").lower()
    assert "heldout" not in src
    assert "intended" not in src
    assert "label" not in src


def test_o4_runner_script_references_no_sealed_partition():
    script = (Path(__file__).resolve().parents[1] / "scripts"
              / "evaluate_o4.py")
    assert script.exists(), "scripts/evaluate_o4.py (O4) is missing"
    assert "heldout" not in script.read_text(encoding="utf-8").lower()
