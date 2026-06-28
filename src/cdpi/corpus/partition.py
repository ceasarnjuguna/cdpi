"""Corpus partition (work-plan activity O1.6).

Splits the 100-pair development corpus into a 90-pair development set and
a 10-pair SEALED held-out set, exactly as fixed by the proposal
(CLAUDE.md constraint 7; Chapter 3 evaluation protocol):

    held out : A=2  B=2  C=3  D=3   (10 pairs)
    dev       : A=23 B=23 C=22 D=22 (90 pairs)

The held-out set exists to give the research questions an honest,
unseen-during-development measurement at the code-freeze milestone (M5).
To preserve that guarantee, selection is deterministic from the same run
seed used to build the corpus, so the split is reproducible for Chapter 4
and is fixed before any engine sees the data. Per category the 25 sorted
pair IDs are shuffled with a seeded Fisher-Yates (`random.shuffle`) and
the LAST N are held out.

Read-only discipline: after this activity, `corpus/heldout/` is sealed
until M5. No engine module may import, open, or evaluate it. This module
is the ONLY code that ever creates or names the held-out directory; a
test (`tests/test_o1_partition.py`) enforces that engine modules never
reference it.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Dict, List

from cdpi.corpus.generator import (CATEGORIES, PAIRS_PER_CATEGORY,
                                   DEFAULT_SEED)
import random

# Canonical partition directory names. This module is the ONLY code that
# names the sealed held-out set (CLAUDE.md constraint 7); any other package
# that must AVOID it (e.g. the evaluation harness, which is forbidden to
# read the sealed partition) imports SEALED_PARTITION from here instead of
# spelling the name itself, so the repo-wide textual seal test stays a
# meaningful guarantee rather than something a stray literal can defeat.
DEV_PARTITION = "dev"
SEALED_PARTITION = "heldout"

# Fixed by the proposal; do not "improve" (CLAUDE.md constraint 7).
HELDOUT_COUNTS: Dict[str, int] = {"A": 2, "B": 2, "C": 3, "D": 3}
DEV_COUNTS: Dict[str, int] = {
    c: PAIRS_PER_CATEGORY - HELDOUT_COUNTS[c] for c in CATEGORIES}

SELECTION_RULE = (
    "Per category, take the 25 sorted pair IDs, shuffle them with "
    "random.Random(seed*100000 + 90000 + category_index) (Fisher-Yates "
    "via random.shuffle), and hold out the LAST N pairs of the shuffle: "
    "A=2, B=2, C=3, D=3. Fully deterministic from the run seed."
)


def _partition_seed(seed: int, category: str) -> int:
    """Salt-free, distinct from the per-pair seeds in generator.py."""
    return seed * 100_000 + 90_000 + CATEGORIES.index(category)


def select_heldout(seed: int = DEFAULT_SEED) -> Dict[str, List[str]]:
    """Return the held-out pair IDs per category (sorted), deterministic
    from `seed`. Does not touch the filesystem."""
    chosen: Dict[str, List[str]] = {}
    for cat in CATEGORIES:
        ids = [f"{cat}{i:02d}" for i in range(1, PAIRS_PER_CATEGORY + 1)]
        rng = random.Random(_partition_seed(seed, cat))
        rng.shuffle(ids)
        n = HELDOUT_COUNTS[cat]
        chosen[cat] = sorted(ids[-n:])
    return chosen


def partition_corpus(out_root, seed: int = DEFAULT_SEED) -> Path:
    """Move the selected held-out pairs from `out_root/dev` to
    `out_root/heldout` and record the split in `out_root/partition.json`.

    Idempotent: a pair already in heldout is left untouched. Raises if a
    selected pair is missing from both partitions (corpus not generated).
    """
    out_root = Path(out_root)
    dev_dir = out_root / DEV_PARTITION
    heldout_dir = out_root / SEALED_PARTITION
    heldout_dir.mkdir(parents=True, exist_ok=True)

    chosen = select_heldout(seed)
    moved: List[str] = []
    for cat in CATEGORIES:
        for pid in chosen[cat]:
            src = dev_dir / f"pair_{pid}"
            dst = heldout_dir / f"pair_{pid}"
            if dst.exists():
                continue                         # already partitioned
            if not src.exists():
                raise FileNotFoundError(
                    f"pair_{pid} not found in {dev_dir}; generate the "
                    f"corpus before partitioning")
            shutil.move(str(src), str(dst))
            moved.append(pid)

    dev_remaining: Dict[str, List[str]] = {c: [] for c in CATEGORIES}
    for d in sorted(dev_dir.iterdir()):
        if d.is_dir() and d.name.startswith("pair_"):
            dev_remaining[d.name[len("pair_"):][0]].append(
                d.name[len("pair_"):])

    record = {
        "seed": seed,
        "rule": SELECTION_RULE,
        "heldout_counts": HELDOUT_COUNTS,
        "dev_counts": DEV_COUNTS,
        "heldout": chosen,
        "dev": {c: sorted(dev_remaining[c]) for c in CATEGORIES},
        "moved_this_run": sorted(moved),
        "sealed_until_milestone": "M5",
    }
    (out_root / "partition.json").write_text(
        json.dumps(record, indent=2) + "\n", encoding="utf-8")
    return heldout_dir


def main() -> None:
    repo_root = Path(__file__).resolve().parents[3]
    out_root = repo_root / "corpus"
    heldout = partition_corpus(out_root, seed=DEFAULT_SEED)
    record = json.loads((out_root / "partition.json").read_text("utf-8"))
    held = ", ".join(f"{c}={len(record['heldout'][c])}" for c in CATEGORIES)
    print(f"Held out 10 pairs to {heldout} ({held}); dev now "
          + ", ".join(f"{c}={len(record['dev'][c])}" for c in CATEGORIES))


if __name__ == "__main__":
    main()
