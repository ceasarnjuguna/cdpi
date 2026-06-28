"""O1.6 tests: the 90/10 development / held-out partition.

Asserts the fixed split (A23 B23 C22 D22 dev; A2 B2 C3 D3 held out),
that the selection is deterministic from the run seed, and the
read-only discipline of CLAUDE.md constraint 7: no engine module may
reference the held-out partition (sealed until M5).
"""

import json
from pathlib import Path

import pytest

from cdpi.corpus.generator import CATEGORIES, write_corpus, DEFAULT_SEED
from cdpi.corpus import partition as part


# ------------------------------------------------------------- fixtures --
@pytest.fixture(scope="module")
def partitioned(tmp_path_factory):
    root = tmp_path_factory.mktemp("corpus_part")
    write_corpus(root, seed=DEFAULT_SEED)
    part.partition_corpus(root, seed=DEFAULT_SEED)
    return root


def _counts(directory: Path):
    counts = {c: 0 for c in CATEGORIES}
    for d in directory.iterdir():
        if d.is_dir() and d.name.startswith("pair_"):
            counts[d.name[len("pair_"):][0]] += 1
    return counts


# --------------------------------------------------------------- counts --
def test_dev_counts_after_partition(partitioned):
    assert _counts(partitioned / "dev") == {"A": 23, "B": 23,
                                            "C": 22, "D": 22}


def test_heldout_counts_after_partition(partitioned):
    assert _counts(partitioned / "heldout") == {"A": 2, "B": 2,
                                                "C": 3, "D": 3}


def test_dev_and_heldout_are_disjoint_and_complete(partitioned):
    dev = {d.name for d in (partitioned / "dev").iterdir() if d.is_dir()}
    held = {d.name for d in (partitioned / "heldout").iterdir() if d.is_dir()}
    assert dev.isdisjoint(held)
    assert len(dev) == 90 and len(held) == 10
    assert len(dev | held) == 100


# ---------------------------------------------------------- determinism --
def test_selection_is_deterministic():
    a = part.select_heldout(DEFAULT_SEED)
    b = part.select_heldout(DEFAULT_SEED)
    assert a == b
    assert {c: len(v) for c, v in a.items()} == part.HELDOUT_COUNTS


def test_selection_changes_with_seed():
    a = part.select_heldout(DEFAULT_SEED)
    b = part.select_heldout(DEFAULT_SEED + 1)
    assert a != b


def test_partition_is_idempotent(tmp_path):
    write_corpus(tmp_path, seed=DEFAULT_SEED)
    part.partition_corpus(tmp_path, seed=DEFAULT_SEED)
    first = json.loads((tmp_path / "partition.json").read_text("utf-8"))
    # running again must not move anything or change the record
    part.partition_corpus(tmp_path, seed=DEFAULT_SEED)
    second = json.loads((tmp_path / "partition.json").read_text("utf-8"))
    assert second["moved_this_run"] == []
    assert first["heldout"] == second["heldout"]
    assert _counts(tmp_path / "dev") == {"A": 23, "B": 23, "C": 22, "D": 22}


# ------------------------------------------------------ partition.json ---
def test_partition_record_schema(partitioned):
    rec = json.loads((partitioned / "partition.json").read_text("utf-8"))
    assert rec["seed"] == DEFAULT_SEED
    assert rec["rule"] and "deterministic" in rec["rule"].lower()
    assert rec["heldout_counts"] == {"A": 2, "B": 2, "C": 3, "D": 3}
    assert rec["dev_counts"] == {"A": 23, "B": 23, "C": 22, "D": 22}
    assert rec["sealed_until_milestone"] == "M5"
    for c in CATEGORIES:
        assert len(rec["heldout"][c]) == part.HELDOUT_COUNTS[c]
        assert len(rec["dev"][c]) == part.DEV_COUNTS[c]
        # recorded IDs match the deterministic selection
        assert sorted(rec["heldout"][c]) == part.select_heldout()[c]
        # dev and heldout IDs are disjoint within the category
        assert set(rec["heldout"][c]).isdisjoint(rec["dev"][c])


# ------------------------------------- read-only / seal discipline -------
def test_no_engine_module_references_heldout():
    """Only the corpus.partition module may name the held-out set. Engine
    modules, the evaluation harness (src/cdpi/eval) and any future ones must
    never reference it: sealed until M5 (CLAUDE.md constraint 7)."""
    src_root = Path(__file__).resolve().parents[1] / "src" / "cdpi"
    offenders = []
    for py in src_root.rglob("*.py"):
        rel = py.relative_to(src_root)
        if rel.parts[0] == "corpus":
            continue                              # corpus tooling is exempt
        if "heldout" in py.read_text(encoding="utf-8").lower():
            offenders.append(str(rel))
    assert not offenders, f"heldout referenced outside corpus package: {offenders}"


def test_evaluation_runner_script_references_no_heldout():
    """The O2 part 2 evaluation runner (scripts/evaluate.py) is sealed too:
    it scores the development partition only and must never name the
    held-out set. The realise/label scripts legitimately touch heldout, so
    the seal is asserted against the evaluation runner specifically."""
    script = Path(__file__).resolve().parents[1] / "scripts" / "evaluate.py"
    assert script.exists(), "scripts/evaluate.py (O2 part 2) is missing"
    assert "heldout" not in script.read_text(encoding="utf-8").lower()
