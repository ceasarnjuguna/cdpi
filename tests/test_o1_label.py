"""O1.5 tests: the two-step labelling tool (scripts/label_corpus.py).

Covers the integrity properties that matter: blind mode never reads or
displays intended.json, the blind pass can be quit and resumed, and
reconciliation produces the right agreed / disagreement / deferred
outcomes and summary. All I/O is injected, so nothing reads real stdin.
"""

import importlib.util
import json
from pathlib import Path

import pytest

_SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "label_corpus.py"
_NOW = "2026-06-10T00:00:00+00:00"
SENTINEL = "GROUND_TRUTH_TRIPWIRE_2f9c"


def _load():
    spec = importlib.util.spec_from_file_location("label_corpus", _SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


lc = _load()


class FakeIO:
    """Scripted stdin + captured stdout for driving the tool headlessly."""

    def __init__(self, answers=()):
        self._answers = list(answers)
        self.log = []      # list of (kind, text)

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


def _make_pair(corpus_root, partition, pid, *, intended=None,
               step1=None, final=None, cisco="hostname x\n",
               aws=None):
    d = corpus_root / partition / f"pair_{pid}"
    d.mkdir(parents=True, exist_ok=True)
    (d / "cisco.cfg").write_text(cisco, encoding="utf-8")
    (d / "aws_export.json").write_text(
        json.dumps(aws or {"SecurityGroups": []}), encoding="utf-8")
    if intended is not None:
        (d / "intended.json").write_text(json.dumps(intended), encoding="utf-8")
    if step1 is not None:
        (d / "label_step1.json").write_text(json.dumps(step1), encoding="utf-8")
    if final is not None:
        (d / "label_final.json").write_text(json.dumps(final), encoding="utf-8")
    return d


def _intended(category, conflict, ctype="x"):
    return {"pair_id": "?", "category": category,
            "conflict_present": conflict, "conflict_type": ctype,
            "rationale": SENTINEL}        # tripwire lives in the rationale


# --------------------------------------------------- enumeration / seal --
def test_find_dev_pairs_excludes_heldout(tmp_path):
    root = tmp_path / "corpus"
    _make_pair(root, "dev", "A01", intended=_intended("A", False))
    _make_pair(root, "dev", "B01", intended=_intended("B", True))
    _make_pair(root, "heldout", "C11", intended=_intended("C", True))
    pairs = lc.find_dev_pairs(root)
    assert [p.name for p in pairs] == ["pair_A01", "pair_B01"]
    assert all(p.parent.name == "dev" for p in pairs)


def test_step1_order_is_deterministic(tmp_path):
    root = tmp_path / "corpus"
    for pid in ("A01", "A02", "B01", "C01"):
        _make_pair(root, "dev", pid, intended=_intended("A", False))
    a = [p.name for p in lc.step1_order(root, 6892)]
    b = [p.name for p in lc.step1_order(root, 6892)]
    assert a == b
    assert sorted(a) == ["pair_A01", "pair_A02", "pair_B01", "pair_C01"]


# ------------------------------------------------------ blind integrity --
def test_blind_mode_never_reads_or_writes_ground_truth(tmp_path):
    root = tmp_path / "corpus"
    _make_pair(root, "dev", "A01", intended=_intended("B", True))
    io = FakeIO(["y", "B", "SG allows tcp/5432 ACL denies", "boundary leak"])
    lc.run_step1(root, seed=1, input_fn=io.input, output_fn=io.output,
                 now_fn=lambda: _NOW)
    # the ground-truth rationale tripwire must never have been displayed
    assert SENTINEL not in io.text()
    written = (root / "dev" / "pair_A01" / "label_step1.json").read_text("utf-8")
    assert SENTINEL not in written
    label = json.loads(written)
    assert label["category"] == "B" and label["conflict_present"] is True
    assert label["step"] == "step1-blind" and label["labelled_at"] == _NOW
    # crucially, no ground-truth fields leaked into the blind label
    assert "conflict_type" not in label and "ground_truth" not in label


def test_blind_mode_works_without_intended_json(tmp_path):
    """Strongest proof it never depends on the ground truth: label a pair
    that has no intended.json at all."""
    root = tmp_path / "corpus"
    d = _make_pair(root, "dev", "A01", intended=None)
    assert not (d / "intended.json").exists()
    io = FakeIO(["n", "A", "none", "consistent"])
    n = lc.run_step1(root, seed=1, input_fn=io.input, output_fn=io.output,
                     now_fn=lambda: _NOW)
    assert n == 1
    assert (d / "label_step1.json").exists()


# ----------------------------------------------------------- resume ------
def test_resume_skips_already_labelled(tmp_path):
    root = tmp_path / "corpus"
    done = {"pair_id": "A01", "conflict_present": False, "category": "A",
            "involved_rules": "x", "rationale": "y",
            "labelled_at": "earlier", "step": "step1-blind"}
    _make_pair(root, "dev", "A01", intended=_intended("A", False), step1=done)
    _make_pair(root, "dev", "B01", intended=_intended("B", True))
    _make_pair(root, "dev", "C01", intended=_intended("C", True))
    # two pending pairs -> 8 answers; uniform so order does not matter
    io = FakeIO(["y", "B", "rules", "why"] * 2)
    n = lc.run_step1(root, seed=3, input_fn=io.input, output_fn=io.output,
                     now_fn=lambda: _NOW)
    assert n == 2
    # the pre-existing label is untouched
    kept = json.loads(
        (root / "dev" / "pair_A01" / "label_step1.json").read_text("utf-8"))
    assert kept["labelled_at"] == "earlier"
    assert io.remaining() == 0


def test_quit_writes_nothing_further(tmp_path):
    root = tmp_path / "corpus"
    _make_pair(root, "dev", "A01", intended=_intended("A", False))
    _make_pair(root, "dev", "B01", intended=_intended("B", True))
    io = FakeIO(["q"])
    n = lc.run_step1(root, seed=1, input_fn=io.input, output_fn=io.output,
                     now_fn=lambda: _NOW)
    assert n == 0
    assert not (root / "dev" / "pair_A01" / "label_step1.json").exists()
    assert not (root / "dev" / "pair_B01" / "label_step1.json").exists()


def test_skip_does_not_write(tmp_path):
    root = tmp_path / "corpus"
    _make_pair(root, "dev", "A01", intended=_intended("A", False))
    io = FakeIO(["s"])
    n = lc.run_step1(root, seed=1, input_fn=io.input, output_fn=io.output,
                     now_fn=lambda: _NOW)
    assert n == 0
    assert not (root / "dev" / "pair_A01" / "label_step1.json").exists()


# ------------------------------------------------------ reconciliation ---
def _step1(pid, category, conflict):
    return {"pair_id": pid, "conflict_present": conflict, "category": category,
            "involved_rules": "r", "rationale": "why",
            "labelled_at": "t", "step": "step1-blind"}


def test_reconcile_agreement(tmp_path):
    root = tmp_path / "corpus"
    _make_pair(root, "dev", "B01", intended=_intended("B", True),
               step1=_step1("B01", "B", True))
    io = FakeIO()        # an agreement needs no prompt
    summary = lc.run_reconcile(root, input_fn=io.input, output_fn=io.output,
                               now_fn=lambda: _NOW)
    final = json.loads(
        (root / "dev" / "pair_B01" / "label_final.json").read_text("utf-8"))
    assert final["status"] == "agreed"
    assert final["category"] == "B" and final["resolution_note"] is None
    assert summary["agreements"] == 1 and summary["agreement_rate"] == 1.0


def test_reconcile_disagreement_resolved(tmp_path):
    root = tmp_path / "corpus"
    _make_pair(root, "dev", "C01", intended=_intended("C", True),
               step1=_step1("C01", "A", False))     # blind missed it
    io = FakeIO(["on review the broad permit shadows the deny - truth right"])
    summary = lc.run_reconcile(root, input_fn=io.input, output_fn=io.output,
                               now_fn=lambda: _NOW)
    final = json.loads(
        (root / "dev" / "pair_C01" / "label_final.json").read_text("utf-8"))
    assert final["status"] == "resolved"
    assert final["resolution_note"].startswith("on review")
    assert final["category"] == "C"                 # settles to ground truth
    assert summary["disagreements"] == 1
    assert summary["resolved_disagreements"] == 1
    assert summary["disagreements_by_category"] == {"C": 1}


def test_reconcile_disagreement_deferred_is_not_done(tmp_path):
    root = tmp_path / "corpus"
    d = _make_pair(root, "dev", "D01", intended=_intended("D", True),
                   step1=_step1("D01", "B", True))
    io = FakeIO([""])      # blank note -> deferred
    summary = lc.run_reconcile(root, input_fn=io.input, output_fn=io.output,
                               now_fn=lambda: _NOW)
    final = json.loads((d / "label_final.json").read_text("utf-8"))
    assert final["status"] == "disagreement"
    assert final["resolution_note"] is None
    assert lc._is_done(final) is False
    assert summary["unresolved_disagreements"] == 1
    # re-running re-prompts the deferred pair; now resolve it
    io2 = FakeIO(["resolved now"])
    summary2 = lc.run_reconcile(root, input_fn=io2.input, output_fn=io2.output,
                                now_fn=lambda: _NOW)
    final2 = json.loads((d / "label_final.json").read_text("utf-8"))
    assert final2["status"] == "resolved"
    assert summary2["unresolved_disagreements"] == 0


def test_reconcile_resume_skips_settled_pairs(tmp_path):
    root = tmp_path / "corpus"
    settled = {"pair_id": "B01", "status": "agreed", "category": "B",
               "conflict_present": True, "resolution_note": None,
               "ground_truth": {"category": "B"}}
    _make_pair(root, "dev", "B01", intended=_intended("B", True),
               step1=_step1("B01", "B", True), final=settled)
    io = FakeIO()      # must NOT prompt for an already-settled pair
    summary = lc.run_reconcile(root, input_fn=io.input, output_fn=io.output,
                               now_fn=lambda: _NOW)
    assert summary["agreements"] == 1
    assert io.remaining() == 0 and not any(k == "prompt" for k, _ in io.log)


def test_reconcile_mixed_summary(tmp_path):
    root = tmp_path / "corpus"
    _make_pair(root, "dev", "A01", intended=_intended("A", False),
               step1=_step1("A01", "A", False))      # agree
    _make_pair(root, "dev", "B01", intended=_intended("B", True),
               step1=_step1("B01", "B", True))        # agree
    _make_pair(root, "dev", "C01", intended=_intended("C", True),
               step1=_step1("C01", "A", False))       # disagree (truth C)
    _make_pair(root, "dev", "D01", intended=_intended("D", True),
               step1=_step1("D01", "B", True))        # disagree (truth D)
    # sorted order A01,B01,C01,D01 -> only C01 then D01 prompt
    io = FakeIO(["note for C", ""])
    s = lc.run_reconcile(root, input_fn=io.input, output_fn=io.output,
                         now_fn=lambda: _NOW)
    assert s["reconciled"] == 4
    assert s["agreements"] == 2 and s["disagreements"] == 2
    assert s["resolved_disagreements"] == 1
    assert s["unresolved_disagreements"] == 1
    assert s["agreement_rate"] == 0.5
    assert s["disagreements_by_category"] == {"C": 1, "D": 1}
    assert "agreement rate         : 50.0%" in io.text()
