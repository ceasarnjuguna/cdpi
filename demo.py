"""demo.py - supervisor progress demonstration.

Runs the two-pass verification engine over a few representative corpus
pairs and prints a clean, readable verdict for each. Intended for a
live walkthrough: it shows the engine working end to end without
exposing raw source.

Run from the project root:
    python demo.py
"""

import sys
import time
from pathlib import Path

# make src importable when run from the repo root
sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from cdpi.engine import verify_pair  # noqa: E402

# These four fixed inputs are in the recorded development partition.
SAMPLE_PAIRS = [
    ("pair_A01", "A - no finding within the checked scope"),
    ("pair_B12", "B - permit/deny boundary conflict"),
    ("pair_C01", "C - shadow rule (unreachable ACL line)"),
    ("pair_D06", "D - policy drift (CIDR narrowing)"),
]

CORPUS_DEV = Path(__file__).resolve().parent / "corpus" / "dev"
RULE = "=" * 78


def show(pair_name: str, label: str) -> None:
    pair_dir = CORPUS_DEV / pair_name
    print(RULE)
    print(f"{pair_name}    {label}")
    print("-" * 78)

    if not pair_dir.exists():
        print(f"  (skipped: development input {pair_name} not found)")
        return

    t0 = time.perf_counter()
    verdict = verify_pair(str(pair_dir))
    elapsed = (time.perf_counter() - t0) * 1000

    print(f"  conflict present : {verdict.conflict_present}")
    print(f"  verification     : {verdict.verification_status}")
    print(f"  comparison scope : {verdict.comparison_scope}")
    print(f"  uncompared permits: {verdict.uncompared_cloud_permits}")
    print(f"  undecided queries: {len(verdict.undecided)}")
    print(f"  graph candidates : {verdict.graph_candidates}")
    print(f"  diagnostic time  : {elapsed:.1f} ms")

    if verdict.conflicts:
        for i, c in enumerate(verdict.conflicts, 1):
            print(f"\n  conflict {i}: category {c.category}")
            for ref in c.rules:
                print(f"      rule: {ref}")
            if getattr(c, "witness", None):
                print(f"      witness packet: {c.witness}")
    else:
        print("\n  no finding confirmed within the checked comparison scope.")
    if verdict.undecided:
        print("  Verification is inconclusive; absence is not established.")
    print()


def main() -> None:
    print(RULE)
    print("CDPI two-pass verification engine - live demonstration")
    print("graph candidate pass (NetworkX) -> SMT confirmation pass (Z3)")
    print(RULE)
    print()
    for name, label in SAMPLE_PAIRS:
        show(name, label)
    print(RULE)
    print("B/D findings carry witness packets; C findings prove rule shadowing.")
    print("Results describe the modelled comparison scope, not global consistency.")
    print(RULE)


if __name__ == "__main__":
    main()
