"""demo.py - supervisor progress demonstration.

Runs the two-pass verification engine over a few representative corpus
pairs and prints a clean, readable verdict for each. Intended for a
live walkthrough: it shows the engine working end to end without
exposing raw source.

Run from the project root:
    $env:PYTHONPATH="src"; python demo.py
"""

import sys
import time
from pathlib import Path

# make src importable when run from the repo root
sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from cdpi.engine import verify_pair  # noqa: E402

# One pair per category tells the whole story. Adjust IDs if any of these
# happen to sit in the held-out set on your machine (pick any dev pair of
# the same letter instead).
SAMPLE_PAIRS = [
    ("pair_A01", "A - conflict-free (the two sides agree)"),
    ("pair_B12", "B - permit/deny boundary conflict"),
    ("pair_C01", "C - shadow rule (unreachable ACL line)"),
    ("pair_D06", "D - policy drift (CIDR narrowing)"),
]

CORPUS_DEV = Path("corpus/dev")
RULE = "=" * 78


def show(pair_name: str, label: str) -> None:
    pair_dir = CORPUS_DEV / pair_name
    print(RULE)
    print(f"{pair_name}    {label}")
    print("-" * 78)

    if not pair_dir.exists():
        print(f"  (skipped: {pair_dir} not found - is it in the held-out set?)")
        return

    t0 = time.perf_counter()
    verdict = verify_pair(str(pair_dir))
    elapsed = (time.perf_counter() - t0) * 1000

    print(f"  conflict present : {verdict.conflict_present}")
    print(f"  graph candidates : {verdict.graph_candidates}")
    print(f"  total time       : {elapsed:.1f} ms "
          f"(budget per 100-rule pair: 5000 ms)")

    if verdict.conflicts:
        for i, c in enumerate(verdict.conflicts, 1):
            print(f"\n  conflict {i}: category {c.category}")
            for ref in c.rules:
                print(f"      rule: {ref}")
            if getattr(c, "witness", None):
                print(f"      witness packet: {c.witness}")
    else:
        print("\n  no conflict confirmed - both domains are consistent.")
    print()


def main() -> None:
    print(RULE)
    print("CDPI two-pass verification engine - live demonstration")
    print("graph candidate pass (NetworkX) -> SMT confirmation pass (Z3 4.16.0)")
    print(RULE)
    print()
    for name, label in SAMPLE_PAIRS:
        show(name, label)
    print(RULE)
    print("Each conflict above was confirmed by Z3 with a witness packet,")
    print("then re-checked against a direct simulation of the ACL (self-check).")
    print(RULE)


if __name__ == "__main__":
    main()
