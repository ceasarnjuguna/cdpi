"""O4 tests: the manual-baseline experiment tool (scripts/manual_experiment.py).

Modelled on the labelling-tool test discipline (test_o1_label): all I/O is
injected (scripted stdin, captured stdout, fake wall clock and monotonic
clock), and the blindness tripwire plants a sentinel in the ground-truth
artefacts that must never surface. The suite covers: sample loading and
strict presentation order, internal timing capture, pause logging with
excluded time, resume across sessions, completed-pair immutability, the
structured-edit application (remove / narrow / reorder with the
tighten-only guard), and the --check mode against a known fixture.
"""

import importlib.util
import json
from pathlib import Path

import pytest

from cdpi.engine.graph_pass import is_materialised_deny
from cdpi.eval import rq4

_SCRIPT = (Path(__file__).resolve().parents[1] / "scripts"
           / "manual_experiment.py")
SENTINEL = "GROUND_TRUTH_TRIPWIRE_9d41"


def _load():
    spec = importlib.util.spec_from_file_location("manual_experiment",
                                                  _SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


me = _load()


# ================================================================ fakes ====
class FakeIO:
    """Scripted stdin + captured stdout for driving the tool headlessly."""

    def __init__(self, answers=()):
        self._answers = list(answers)
        self.log = []

    def input(self, prompt=""):
        self.log.append(("prompt", str(prompt)))
        if not self._answers:
            raise AssertionError("ran out of scripted answers")
        ans = self._answers.pop(0)
        self.log.append(("answer", str(ans)))
        return ans

    def output(self, *a):
        self.log.append(("out", " ".join(str(x) for x in a)))

    def text(self):
        return "\n".join(t for _, t in self.log)

    def remaining(self):
        return len(self._answers)


class FakeClock:
    """Monotonic clock advancing a fixed step per call, so elapsed and
    paused seconds are exact."""

    def __init__(self, step=10.0):
        self.t = 0.0
        self.step = step

    def __call__(self):
        self.t += self.step
        return self.t


class FakeNow:
    def __init__(self):
        self.n = 0

    def __call__(self):
        self.n += 1
        return f"T{self.n}"


# ============================================================= fixtures ====
def _cisco_cfg(acl_lines):
    body = "\n".join(f" {line}" for line in acl_lines)
    return ("hostname edge-fixture\n!\n"
            "ip access-list extended HYBRID-FIX\n"
            f"{body}\n!\n"
            "interface GigabitEthernet0/1\n"
            " ip access-group HYBRID-FIX in\n!\n")


def _sg_export(ingress):
    perms = [{"IpProtocol": proto, "FromPort": lo, "ToPort": hi,
              "UserIdGroupPairs": [], "Ipv6Ranges": [], "PrefixListIds": [],
              "IpRanges": [{"Description": desc, "CidrIp": cidr}]}
             for proto, lo, hi, cidr, desc in ingress]
    return {"SecurityGroups": [{
        "GroupId": "sg-fixture01", "GroupName": "cdpi-fixture",
        "Description": "o4 manual test fixture",
        "IpPermissions": perms,
        "IpPermissionsEgress": [{
            "IpProtocol": "-1", "UserIdGroupPairs": [], "Ipv6Ranges": [],
            "PrefixListIds": [],
            "IpRanges": [{"Description": "default egress allow-all",
                          "CidrIp": "0.0.0.0/0"}]}],
    }]}


B_ACL = ["deny tcp any 172.16.1.0 0.0.0.255 eq 3306",
         "permit tcp 10.0.0.0 0.0.0.255 172.16.1.0 0.0.0.255 eq 443"]
B_SG = [("tcp", 3306, 3306, "0.0.0.0/0", "CONFLICT mysql"),
        ("tcp", 443, 443, "10.0.0.0/24", "https")]
B_SG_FIXED = [("tcp", 443, 443, "10.0.0.0/24", "https")]

SHADOW_ACL = ["permit tcp 10.0.0.0 0.0.255.255 172.16.1.0 0.0.0.255 eq 443",
              "permit tcp 10.0.5.0 0.0.0.255 172.16.1.0 0.0.0.255 eq 443"]
SHADOW_SG = [("tcp", 443, 443, "10.0.0.0/16", "https")]

DRIFT_ACL = ["permit tcp 10.0.0.0 0.0.0.255 172.16.1.0 0.0.0.255 eq 443"]
DRIFT_SG = [("tcp", 443, 443, "10.0.0.0/24", "https"),
            ("tcp", 8080, 8080, "10.9.0.0/24", "alt-http")]

SHAPES = {"B": (B_ACL, B_SG), "C": (SHADOW_ACL, SHADOW_SG),
          "D": (DRIFT_ACL, DRIFT_SG)}


def _make_pair(base_dir, pid, acl, sg, traps=False):
    pair = base_dir / f"pair_{pid}"
    pair.mkdir(parents=True)
    (pair / "cisco.cfg").write_text(_cisco_cfg(acl), encoding="utf-8")
    (pair / "aws_export.json").write_text(json.dumps(_sg_export(sg)),
                                          encoding="utf-8")
    if traps:
        # ground truth carrying a sentinel that must never surface
        (pair / "intended.json").write_text(
            json.dumps({"rationale": SENTINEL}), encoding="utf-8")
        (pair / "label_final.json").write_text(
            json.dumps({"note": SENTINEL}), encoding="utf-8")
    return pair


def _corpus(root, traps=False):
    dev = root / "dev"
    for i in range(1, 5):
        _make_pair(dev, f"B{i:02d}", *SHAPES["B"], traps=traps)
    for i in range(1, 4):
        _make_pair(dev, f"C{i:02d}", *SHAPES["C"], traps=traps)
    for i in range(1, 4):
        _make_pair(dev, f"D{i:02d}", *SHAPES["D"], traps=traps)
    return root


def _record(pid, fix=None, claimed=None, net_seconds=120.0):
    return {"pair_id": pid, "display_index": 0,
            "category_claimed": claimed or pid[0],
            "involved_rules": "r", "fix": fix or {"mode": "none"},
            "started_utc": "t0", "finished_utc": "t1",
            "gross_seconds": net_seconds, "paused_seconds": 0.0,
            "net_seconds": net_seconds,
            "elapsed_minutes": round(net_seconds / 60.0, 3),
            "pauses": [], "step": "o4-manual-baseline"}


def _write_record(exp_root, pid, record, artefact_name=None,
                  artefact_text=None):
    d = exp_root / pid
    d.mkdir(parents=True, exist_ok=True)
    if artefact_name is not None:
        (d / artefact_name).write_text(artefact_text, encoding="utf-8")
    (d / "manual_fix.json").write_text(json.dumps(record), encoding="utf-8")


NO_FIX_ANSWERS = ["b", "the sg rule vs the acl deny", "n", "y"]


def _leave_one_pending(corpus, exp_root):
    """Pre-complete every sampled pair except the first; returns its id."""
    ids = [p.name[len("pair_"):] for p in me.load_sample(corpus)]
    for pid in ids[1:]:
        _write_record(exp_root, pid, _record(pid))
    return ids[0]


# ============================================== sample + presentation ======
def test_sample_matches_o4_harness(tmp_path):
    corpus = _corpus(tmp_path / "corpus")
    assert [p.name for p in me.load_sample(corpus)] == [
        p.name for p in rq4.sample_pairs(corpus)]


def test_presentation_order_is_a_seeded_category_hiding_shuffle(tmp_path):
    corpus = _corpus(tmp_path / "corpus")
    sample = me.load_sample(corpus)
    order = me.presentation_order(sample)
    # a permutation of the sample, deterministic from the seed
    assert sorted(p.name for p in order) == sorted(p.name for p in sample)
    assert [p.name for p in order] == [
        p.name for p in me.presentation_order(sample)]
    assert [p.name for p in order] != [
        p.name for p in me.presentation_order(sample, seed=1)]
    # the category-blocked sample order (B,B,B,B,C,C,C,D,D,D) is broken up
    assert [p.name for p in order] != [p.name for p in sample]
    categories = [p.name[len("pair_")] for p in order]
    assert categories != sorted(categories)


def test_experiment_presents_in_presentation_order(tmp_path):
    corpus = _corpus(tmp_path / "corpus")
    exp = tmp_path / "exp"
    order_ids = [p.name[len("pair_"):]
                 for p in me.presentation_order(me.load_sample(corpus))]

    # complete the first two shown pairs, then quit at the third's prompt
    io = FakeIO(NO_FIX_ANSWERS * 2 + ["q"])
    done = me.run_experiment(corpus, exp, input_fn=io.input,
                             output_fn=io.output, now_fn=FakeNow(),
                             clock_fn=FakeClock())
    assert done == 2
    assert (exp / order_ids[0] / "manual_fix.json").exists()
    assert (exp / order_ids[1] / "manual_fix.json").exists()
    assert not (exp / order_ids[2] / "manual_fix.json").exists()
    text = io.text()
    assert "PAIR 1 of 10" in text and "PAIR 2 of 10" in text
    assert "PAIR 3 of 10" in text          # displayed, then quit
    assert "seeded shuffle" in text        # the operator is told why


# ========================================================== timing =========
def test_timing_starts_at_display_and_stops_at_submit(tmp_path):
    corpus = _corpus(tmp_path / "corpus")
    exp = tmp_path / "exp"
    pid = _leave_one_pending(corpus, exp)
    io = FakeIO(NO_FIX_ANSWERS)
    me.run_experiment(corpus, exp, input_fn=io.input, output_fn=io.output,
                      now_fn=FakeNow(), clock_fn=FakeClock(step=10.0))
    record = json.loads(
        (exp / pid / "manual_fix.json").read_text(encoding="utf-8"))
    # clock calls: start (10) and stop (20) -> ten seconds on the clock
    assert record["gross_seconds"] == pytest.approx(10.0)
    assert record["paused_seconds"] == 0.0
    assert record["net_seconds"] == pytest.approx(10.0)
    assert record["elapsed_minutes"] == pytest.approx(0.167, abs=1e-3)
    assert record["started_utc"] == "T1" and record["finished_utc"] == "T2"
    assert record["category_claimed"] == "B"
    assert record["fix"] == {"mode": "none"}
    assert record["pair_id"] == pid


def test_pause_is_logged_with_reason_and_excluded(tmp_path):
    corpus = _corpus(tmp_path / "corpus")
    exp = tmp_path / "exp"
    pid = _leave_one_pending(corpus, exp)
    # pause at the category prompt, then answer normally
    io = FakeIO(["p", "phone call", ""] + NO_FIX_ANSWERS)
    me.run_experiment(corpus, exp, input_fn=io.input, output_fn=io.output,
                      now_fn=FakeNow(), clock_fn=FakeClock(step=10.0))
    record = json.loads(
        (exp / pid / "manual_fix.json").read_text(encoding="utf-8"))
    # clock calls: start 10, pause 20, resume 30, stop 40
    assert record["gross_seconds"] == pytest.approx(30.0)
    assert record["paused_seconds"] == pytest.approx(10.0)
    assert record["net_seconds"] == pytest.approx(20.0)
    assert record["pauses"] == [{"reason": "phone call",
                                 "started_utc": "T2", "seconds": 10.0}]
    assert "excluded from the clock" in io.text()


# ==================================================== blindness tripwire ===
def test_never_reads_ground_truth_tripwire(tmp_path):
    corpus = _corpus(tmp_path / "corpus", traps=True)
    exp = tmp_path / "exp"
    pid = _leave_one_pending(corpus, exp)
    io = FakeIO(["j"] + NO_FIX_ANSWERS)      # include the raw-JSON view
    me.run_experiment(corpus, exp, input_fn=io.input, output_fn=io.output,
                      now_fn=FakeNow(), clock_fn=FakeClock())
    assert SENTINEL not in io.text()
    written = (exp / pid / "manual_fix.json").read_text(encoding="utf-8")
    assert SENTINEL not in written


def test_experiment_works_without_ground_truth_files(tmp_path):
    """Strongest proof of independence: the pending pair carries only the
    two engine inputs."""
    corpus = _corpus(tmp_path / "corpus", traps=False)
    exp = tmp_path / "exp"
    pid = _leave_one_pending(corpus, exp)
    pair = corpus / "dev" / f"pair_{pid}"
    assert not (pair / "intended.json").exists()
    io = FakeIO(NO_FIX_ANSWERS)
    done = me.run_experiment(corpus, exp, input_fn=io.input,
                             output_fn=io.output, now_fn=FakeNow(),
                             clock_fn=FakeClock())
    assert done == 1


def test_script_never_names_ground_truth_artefacts():
    src = _SCRIPT.read_text(encoding="utf-8").lower()
    assert "intended" not in src
    assert "label_step1" not in src and "label_final" not in src
    assert "heldout" not in src


def test_known_unblinded_pair_is_stamped_non_blind(tmp_path, monkeypatch):
    """B08 was shown beside its real id during the harness smoke test, so
    it is registered non-blind; every other record is stamped blind."""
    assert me.UNBLINDED_PAIRS == frozenset({"B08"})
    corpus = _corpus(tmp_path / "corpus")
    exp = tmp_path / "exp"
    pid = _leave_one_pending(corpus, exp)          # B01: a blind pair
    io = FakeIO(NO_FIX_ANSWERS)
    me.run_experiment(corpus, exp, input_fn=io.input, output_fn=io.output,
                      now_fn=FakeNow(), clock_fn=FakeClock())
    record = json.loads(
        (exp / pid / "manual_fix.json").read_text(encoding="utf-8"))
    assert record["blind"] is True

    # the same pair registered as unblinded gets stamped blind=false
    monkeypatch.setattr(me, "UNBLINDED_PAIRS", frozenset({pid}))
    exp2 = tmp_path / "exp2"
    _leave_one_pending(corpus, exp2)
    io2 = FakeIO(NO_FIX_ANSWERS)
    me.run_experiment(corpus, exp2, input_fn=io2.input,
                      output_fn=io2.output, now_fn=FakeNow(),
                      clock_fn=FakeClock())
    record2 = json.loads(
        (exp2 / pid / "manual_fix.json").read_text(encoding="utf-8"))
    assert record2["blind"] is False


# ===================================================== resume + immutable ==
def test_resume_skips_completed_and_quit_saves_progress(tmp_path):
    corpus = _corpus(tmp_path / "corpus")
    exp = tmp_path / "exp"
    order_ids = [p.name[len("pair_"):]
                 for p in me.presentation_order(me.load_sample(corpus))]
    marker = _record(order_ids[0])
    marker["involved_rules"] = "EARLIER SESSION"
    _write_record(exp, order_ids[0], marker)

    # session 2: completes the second-shown pair (first is skipped), quits
    io = FakeIO(NO_FIX_ANSWERS + ["q"])
    done = me.run_experiment(corpus, exp, input_fn=io.input,
                             output_fn=io.output, now_fn=FakeNow(),
                             clock_fn=FakeClock())
    assert done == 1
    kept = json.loads(
        (exp / order_ids[0] / "manual_fix.json").read_text(encoding="utf-8"))
    assert kept["involved_rules"] == "EARLIER SESSION"   # untouched
    assert (exp / order_ids[1] / "manual_fix.json").exists()
    assert "9 pair(s) to fix, 1 already completed" in io.text()


def test_completed_pair_is_immutable(tmp_path):
    exp = tmp_path / "exp"
    _write_record(exp, "B01", _record("B01"))
    with pytest.raises(FileExistsError, match="never"):
        me.save_record(exp, "B01", _record("B01"))


def test_all_complete_session_prompts_for_nothing(tmp_path):
    corpus = _corpus(tmp_path / "corpus")
    exp = tmp_path / "exp"
    for p in me.load_sample(corpus):
        pid = p.name[len("pair_"):]
        _write_record(exp, pid, _record(pid))
    io = FakeIO()                       # any prompt would raise
    done = me.run_experiment(corpus, exp, input_fn=io.input,
                             output_fn=io.output, now_fn=FakeNow(),
                             clock_fn=FakeClock())
    assert done == 0
    assert "all pairs are complete" in io.text()


# ==================================================== structured edits =====
def _pair_policies(tmp_path, category):
    pair = _make_pair(tmp_path / "dev", f"{category}01", *SHAPES[category])
    return me._load_policies(pair)


def test_rule_index_numbers_editable_rules_only(tmp_path):
    onprem, cloud = _pair_policies(tmp_path, "B")
    index = me.build_rule_index(onprem, cloud)
    # 2 ACL lines; 2 ingress + 1 explicit egress SG rules; no materialised
    assert set(index) == {"O1", "O2", "C1", "C2", "C3"}
    assert not any(is_materialised_deny(rule)
                   for _side, _pi, rule in index.values())


def test_apply_remove_and_touched_sides(tmp_path):
    onprem, cloud = _pair_policies(tmp_path, "B")
    before = len(cloud[0].rules)
    onprem_p, cloud_p, touched = me.apply_structured_edits(
        onprem, cloud, [{"action": "remove", "rule": "C1"}])
    assert touched == ("cloud",)
    assert len(cloud_p[0].rules) == before - 1
    assert len(cloud[0].rules) == before          # originals untouched


def test_apply_narrow_enforces_tighten_only(tmp_path):
    onprem, cloud = _pair_policies(tmp_path, "B")
    onprem_p, cloud_p, _ = me.apply_structured_edits(
        onprem, cloud,
        [{"action": "narrow", "rule": "C1", "src": "192.168.0.0/24"}])
    narrowed = [r for r in cloud_p[0].rules
                if str(next(iter(r.src))) == "192.168.0.0/24"]
    assert narrowed                                # applied
    with pytest.raises(me.EditError, match="narrow"):
        me.apply_structured_edits(
            onprem, cloud,
            [{"action": "narrow", "rule": "O2", "src": "0.0.0.0/0"}])


def test_apply_reorder_onprem_only_and_renumbers(tmp_path):
    onprem, cloud = _pair_policies(tmp_path, "C")
    onprem_p, _cloud_p, touched = me.apply_structured_edits(
        onprem, cloud,
        [{"action": "reorder", "rule": "O2", "before": "top"}])
    assert touched == ("onprem",)
    rules = onprem_p[0].rules
    assert [r.order for r in rules] == list(range(len(rules)))
    assert is_materialised_deny(rules[-1])         # implicit deny stays last
    # the old second rule now leads (10.0.5.0/24 source)
    assert str(next(iter(rules[0].src))) == "10.0.5.0/24"
    with pytest.raises(me.EditError, match="on-prem"):
        me.apply_structured_edits(
            onprem, cloud,
            [{"action": "reorder", "rule": "C1", "before": "top"}])


def test_apply_rejects_unknown_and_double_edits(tmp_path):
    onprem, cloud = _pair_policies(tmp_path, "B")
    with pytest.raises(me.EditError, match="unknown rule id"):
        me.apply_structured_edits(onprem, cloud,
                                  [{"action": "remove", "rule": "C9"}])
    with pytest.raises(me.EditError, match="already removed"):
        me.apply_structured_edits(
            onprem, cloud, [{"action": "remove", "rule": "C1"},
                            {"action": "remove", "rule": "C1"}])


# ========================================================== --check ========
def _check_fixture(tmp_path):
    """A complete experiment: 7 good fixes, 1 wrong-category claim, 1 fix
    that cannot be applied, 1 no-fix. Tool times: 30 s per pair; manual
    records: 120 s net per pair."""
    corpus = _corpus(tmp_path / "corpus")
    exp = tmp_path / "exp"
    results = tmp_path / "results"
    ids = [p.name[len("pair_"):] for p in me.load_sample(corpus)]
    assert ids == ["B01", "B02", "B03", "B04",
                   "C01", "C02", "C03", "D01", "D02", "D03"]

    fixed_b = json.dumps(_sg_export(B_SG_FIXED))
    for pid, claimed in (("B01", "B"), ("B02", "C"), ("B04", "B")):
        _write_record(exp, pid,
                      _record(pid, {"mode": "text",
                                    "artefact": "aws_export.json"}, claimed),
                      "aws_export.json", fixed_b)
    # B03: text fix that changes nothing -> unresolved
    _write_record(exp, "B03",
                  _record("B03", {"mode": "text",
                                  "artefact": "aws_export.json"}, "B"),
                  "aws_export.json", json.dumps(_sg_export(B_SG)))
    # C01/C02: legal shadow removal; C03: an inapplicable widening edit
    shadow_fix = {"mode": "structured",
                  "edits": [{"action": "remove", "rule": "O2"}]}
    _write_record(exp, "C01", _record("C01", shadow_fix, "C"))
    _write_record(exp, "C02", _record("C02", shadow_fix, "C"))
    _write_record(exp, "C03",
                  _record("C03", {"mode": "structured",
                                  "edits": [{"action": "narrow",
                                             "rule": "O1",
                                             "src": "0.0.0.0/0"}]}, "C"))
    # D01/D03: remove the drifting cloud rule; D02: no fix submitted
    drift_fix = {"mode": "structured",
                 "edits": [{"action": "remove", "rule": "C2"}]}
    _write_record(exp, "D01", _record("D01", drift_fix, "D"))
    _write_record(exp, "D03", _record("D03", drift_fix, "D"))
    _write_record(exp, "D02", _record("D02", {"mode": "none"}, "D"))

    def timing(pid):
        return rq4.PairTiming(
            pair_id=pid, category=pid[0], sample_seed=rq4.SAMPLE_SEED,
            runs=5, findings=1, resolved=1, emitted=1, median_seconds=30.0,
            min_seconds=30.0, max_seconds=30.0, parse_median_seconds=0.0,
            verify_median_seconds=0.0, synthesise_median_seconds=0.0,
            reverify_median_seconds=0.0, emit_median_seconds=0.0)

    rq4.write_tool_times_csv(results / "rq4_tool_times.csv",
                             [timing(pid) for pid in ids],
                             runs=5, seed=rq4.SAMPLE_SEED)
    return corpus, exp, results, ids


def test_check_refuses_until_all_pairs_complete(tmp_path):
    corpus, exp, results, ids = _check_fixture(tmp_path)
    (exp / "D03" / "manual_fix.json").unlink()
    io = FakeIO()
    summary = me.run_check(corpus, exp, results, output_fn=io.output)
    assert summary == {"complete": False, "missing": ["D03"]}
    assert not (results / "manual_times.csv").exists()
    assert "D03" in io.text()


def test_check_requires_the_tool_timings(tmp_path):
    corpus, exp, results, ids = _check_fixture(tmp_path)
    (results / "rq4_tool_times.csv").unlink()
    with pytest.raises(ValueError, match="time"):
        me.run_check(corpus, exp, results, output_fn=lambda *a: None)


def test_check_mode_judges_and_writes_manual_times(tmp_path):
    corpus, exp, results, ids = _check_fixture(tmp_path)
    io = FakeIO()
    summary = me.run_check(corpus, exp, results, output_fn=io.output)
    assert summary["complete"] is True
    # resolved: B01 B02 B04 C01 C02 D01 D03; unresolved: B03 C03 D02
    assert summary["resolved"] == 7
    # category matched everywhere except B02 (claimed C, engine says B)
    assert summary["category_matches"] == 9
    by_id = {r["pair_id"]: r for r in summary["rows"]}
    assert by_id["B02"]["resolved"] and not by_id["B02"]["category_match"]
    assert not by_id["B03"]["resolved"]
    assert "not applicable" in by_id["C03"]["note"]
    assert "no fix was submitted" in by_id["D02"]["note"]
    # 120 s manual vs 30 s tool -> 75% reduction, per pair
    assert by_id["B01"]["time_reduction"] == "0.750000"

    manual = (results / "manual_times.csv").read_text(
        encoding="utf-8").splitlines()
    assert manual[0] == "pair_id,category,manual_minutes,fix_matches_tool"
    assert len(manual) == 1 + 10
    rows = [line.split(",") for line in manual[1:]]
    assert all(r[2] == "2.000" for r in rows)      # nothing hand-transcribed
    matches = {r[0]: r[3] for r in rows}
    # y = resolved AND category matched
    assert matches["B01"] == "y" and matches["D01"] == "y"
    assert matches["B02"] == "n"                    # resolved, wrong category
    assert matches["B03"] == "n" and matches["D02"] == "n"
    assert sum(1 for v in matches.values() if v == "y") == 6

    assert (exp / "check_report.csv").exists()
    assert "median time reduction vs tool" in io.text()

    # the written manual_times.csv feeds the O4 report unchanged
    report = rq4.command_report(results, output_fn=lambda *a: None)
    assert report["mode"] == "manual"
    assert report["pairs"] == 10
    assert report["median_reduction"] == pytest.approx(0.75)
