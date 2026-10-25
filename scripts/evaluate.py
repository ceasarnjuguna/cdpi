"""Single-command evaluation runner (work-plan activity O2 part 2).

Thin CLI wrapper around `cdpi.eval.harness`: it puts `src/` on the import
path so the harness can be run with a bare

    python scripts/evaluate.py

from a clean checkout (no PYTHONPATH needed), then scores the verification
engine against the reconciled ground truth over the development corpus and
writes the RQ1 and RQ2 CSVs under `results/`. All scoring logic lives in
`cdpi.eval`; this file deliberately holds none, so the repo-wide seal test
that forbids any reference to the sealed held-out partition covers it too.
The timing CSV and its scaled budget are historical, superseded for final
RQ2 by the versioned external graph-screening ablation benchmark. Supply
--out-dir pointing to fresh external evidence to preserve original CSVs.
"""

from __future__ import annotations

import sys
from pathlib import Path

_SRC = Path(__file__).resolve().parents[1] / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from cdpi.eval.harness import main  # noqa: E402  (after sys.path setup)

if __name__ == "__main__":
    sys.exit(main())
