"""Single-command RQ4 evaluation runner (work-plan activity O4).

Thin CLI wrapper around `cdpi.eval.rq4`: it puts `src/` on the import path
so the harness can be run with a bare

    python scripts/evaluate_o4.py time                 # tool-side timings
    python scripts/evaluate_o4.py report               # RQ4 reduction report
    python scripts/evaluate_o4.py check-manual-fixes   # judge hand fixes
    python scripts/evaluate_o4.py reference-card       # manual repair card

from a clean checkout (no PYTHONPATH needed). All logic lives in
`cdpi.eval.rq4`; this file deliberately holds none, so the repo-wide seal
test that forbids any reference to the sealed held-out partition covers it
too. The manual baseline experiment itself is the researcher's to run:
nothing here measures, estimates, or fills in manual times.
"""

from __future__ import annotations

import sys
from pathlib import Path

_SRC = Path(__file__).resolve().parents[1] / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from cdpi.eval.rq4 import main  # noqa: E402  (after sys.path setup)

if __name__ == "__main__":
    sys.exit(main())
