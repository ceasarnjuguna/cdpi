# CDPI: Cross-Domain Policy Integration Tool

CDPI is a research prototype that verifies and repairs network security
policy across the hybrid-cloud boundary. It translates Cisco IOS access
control lists and AWS Security Groups into a common canonical model,
detects cross-domain conflicts with a two-pass graph-plus-SMT engine, and
synthesises minimal, security-preserving corrections that are emitted back
as native configuration.

## Thesis

This repository is the software artefact for the MSc thesis
*Automated Network Policy Verification and Synthesis for Hybrid-Cloud
Environments: A Cross-Domain Integration Tool*.

- Author: Ceasar Njuguna Ngunu (674429)
- Programme: MSc Information Security, USIU-Africa
- Supervisor: Dr. Edward Ombui

## Architecture

![CDPI architecture](docs/architecture.png)

Two domain parsers translate `cisco.cfg` (IOS extended ACLs) and
`aws_export.json` (genuine `describe-security-groups` exports) into the
seven-field Canonical Policy Model (CPM). Supported filtering syntax is
translated exactly; unsupported predicates, unresolved remote references,
orphaned entries and empty/remark-only ACLs are rejected. Non-empty ACLs
and SGs receive materialised default-deny rules. The two-pass engine proposes conflict
candidates on a NetworkX policy graph, then confirms each candidate with
a Z3 query under the correct per-domain semantics: first-match-wins for
ordered on-prem ACLs, most-permissive union for cloud Security Groups.
Confirmed findings feed a MaxSMT synthesis stage (Z3 Optimize) that
tightens only the over-permissive cloud side (or reorders within an ACL
for shadow findings), re-verifies with the same engine as the resolution
oracle, and emits the repaired policy as native Cisco CLI and an AWS
revoke/authorise delta. Round-trip fidelity is enforced inside every
emitter by re-parsing the artefact and requiring semantic identity with
the repaired model.

The symbolic universe is IPv4 TCP, UDP and generic ICMP; ANY ranges over
those modelled protocols. Unknown local SG membership retains the named
on-prem estate assumption. Only cloud permits with a same-direction ACL
are compared. Verdicts expose `uncompared_cloud_permits` and partial scope;
the development corpus's default egress permits are outside that scope.
UNKNOWN is inconclusive, never proof of conflict absence or repair success.
See [supported policy scope](docs/supported_policy_scope.md) for exact
syntax, rejection rules, API interpretation and emission limitations.

## Setup

Requires Python 3.13.

```
python -m venv .venv
.venv\Scripts\Activate.ps1        # PowerShell
source .venv/bin/activate         # POSIX
pip install -r requirements.txt
```

## Running everything

Full working-tree CDPI suite (360 tests, including optional-module tests):

```
$env:PYTHONPATH="src"; python -m pytest tests/ -q     # PowerShell
PYTHONPATH=src python -m pytest tests/ -q             # POSIX
```

Historical small-corpus evaluation (scores the engine against reconciled labels over
the 90 development pairs and writes `results/rq1_pairs.csv`,
`results/rq1_summary.csv`, `results/rq2_latency.csv` by default). Preserve
committed outputs by supplying a fresh external directory:

```
python scripts/evaluate.py --out-dir /private/tmp/cdpi-new-evaluation
```

Its materialised-rule counts and scaled timing budget are historical,
superseded for final RQ2. The final external benchmark compares two-pass
verification with an unscreened SMT-only graph-screening ablation using
the same production encoding and one fresh shared `EncodingContext` per
verification. Primary timing includes reading, parsing and verification;
verification-only timing is separate. Written rules are counted per domain.
The objective is strictly below five seconds through 100 rules per domain,
with conclusive, error-free results. The prepared 25/50/75/100-rule protocol
requires separate authorisation before performance execution.

Synthesis runners (one per conflict category; each writes its
`results/synth_<cat>_spike.csv` and emits repaired artefacts under
`results/emitted/<pair_id>/`):

```
python scripts/synth_spike_b.py --out-csv /private/tmp/cdpi-new-synthesis/synth_b.csv
python scripts/synth_spike_c.py --out-csv /private/tmp/cdpi-new-synthesis/synth_c.csv
python scripts/synth_spike_d.py --out-csv /private/tmp/cdpi-new-synthesis/synth_d.csv
```

B/D output separates eligible findings, synthesis attempts, unsupported
repairs and inconclusive original evaluations. Unsupported outcomes remain
unsuccessful attempts. Legacy all-traffic/ICMP port narrowing can be
unrepresentable and is reported explicitly. The optional precise-repair
module is a separate supplementary path, excluded from the original RQ3.

RQ4 time-reduction harness:

```
python scripts/evaluate_o4.py time                 # tool-side timings
python scripts/evaluate_o4.py report               # RQ4 reduction report
python scripts/evaluate_o4.py check-manual-fixes   # judge hand-written fixes
python scripts/evaluate_o4.py reference-card       # manual repair card
```

Corpus regeneration (deterministic from seed 6892; the committed corpus
already contains the genuine cloud exports, so this is only needed to
rebuild from scratch):

```
$env:PYTHONPATH="src"; python -m cdpi.corpus.generator   # 100 pairs
$env:PYTHONPATH="src"; python -m cdpi.corpus.partition   # 90/10 split
python scripts/realise_corpus.py --dry-run               # cloud halves
```

Realisation without `--dry-run` requires AWS credentials for the
`cdpi-sandbox` VPC (eu-north-1); it creates each Security Group, saves the
export, and tears the group down again.

Supervisor demo (verification engine over representative pairs):

```
$env:PYTHONPATH="src"; python demo.py
```

## Results at a glance

All results below are over the 90-pair development corpus; the 10-pair
held-out set remains sealed until code freeze.

| Question | Target | Result | Evidence |
|---|---|---|---|
| RQ1 conflict detection | F1 >= 0.90 | F1 = 1.000 (95% CI 0.973 to 1.000); precision and recall 1.000 over 90 pairs | `results/rq1_summary.csv`, `results/rq1_pairs.csv` |
| Historical small-corpus timing | legacy scaled budget | 90 pairs of 14–25 materialised rules; cannot establish final RQ2's 100-written-rules/domain objective | `results/rq2_latency.csv` |
| RQ3 target resolution | >= 80% resolved under the historical category-specific convention | 77/77 selected attempts resolved and emitted (B 33, C 22, D 22); ten secondary C findings excluded; 35/77 attempts leave no findings in the checked scope | `results/synth_b_spike.csv`, `results/synth_c_spike.csv`, `results/synth_d_spike.csv` |
| RQ4 time reduction | >= 50% vs manual baseline | 99.9% median per-pair reduction (median manual 113.2 s vs tool 0.17 s); every sampled pair above target | `results/rq4_report.csv`, `results/rq4_tool_times.csv`, `results/manual_times.csv`, `manual_experiment/check_report.csv` |

These are preserved historical measurements, not new timings for the
current working tree. RQ1 uses dominant-category pair scoring, not
finding-level precision. The historical F1 interval is a proportion-based
approximation; precision/recall have exact Clopper–Pearson intervals.
RQ3 repairs start independently from original inputs; all 22 C reorders
reveal B disagreement while passing the no-permit-growth certificate.
Target success does not establish complete pair or device consistency.
RQ4 uses ten pairs and one operator, with 6/10 resolved manual fixes and
7/10 matching diagnoses; time reduction is reported irrespective of manual
correctness. New validation records belong in fresh external evidence.

## Repository map

- `src/cdpi/` - the tool itself: canonical model (`cpm.py`), domain
  parsers (`parsers/`), two-pass verification engine (`engine/`),
  synthesis passes and reverse emitters (`synth/`), corpus generator and
  partition (`corpus/`), evaluation harnesses and statistics (`eval/`).
- `corpus/` - the 100-pair configuration corpus: `dev/` (90 labelled
  pairs), `heldout/` (10 pairs, sealed until code freeze),
  `partition.json` (the recorded split).
- `scripts/` - single-command runners: evaluation, the three synthesis
  spikes, corpus realisation against the AWS sandbox, the two-step
  labelling tool, and the manual-baseline experiment tool.
- `tests/` - the working-tree pytest suite (360 tests), including the repository
  seal and blindness tests.
- `spike/` - de-risking experiments and the synthesis formulation note.
- `results/` - committed evaluation outputs (CSV) for RQ1 to RQ4.
- `manual_experiment/` - per-pair records of the RQ4 manual-baseline
  experiment and its check report.
- `docs/` - the architecture diagram and the generated manual repair
  reference card.
- `demo.py` - live walkthrough of the verification engine.
- `requirements.txt` - dependencies; z3-solver 4.16.0 is pinned, while
  the remaining packages have unpinned requirements. Evaluation evidence
  records the installed versions.

## Research integrity

- **Sealed held-out set.** The 10-pair held-out partition has never been
  read, evaluated, or tuned against. A repository test enforces the seal:
  no module outside corpus management may reference the held-out
  directory, and every evaluation entry point refuses to process it.
- **Blind ground truth.** Labels come from a two-step process: a blind
  pass over the development pairs in seeded random order, then reconciliation against the intent
  record. Blind agreement was 93.3%, and every disagreement carries a
  written resolution note.
  The independent audit identified early records predating the masking
  correction, so blanket blindness is not claimed for every original pass.
- **Genuine cloud data, no secrets.** Every AWS half is a genuine
  `describe-security-groups` export from the sandbox VPC. The only
  changes to the exports are dropping the HTTP response envelope and
  masking the AWS account ID to `000000000000`; no policy-bearing field
  is altered, and no credentials are stored in the repository.
- **Determinism.** Corpus generation, the 90/10 partition, labelling
  order, and the RQ4 sample are all seeded (seed 6892). Latency figures
  are five-run medians via `time.perf_counter`, with graph and SMT passes
  reported separately.
- **RQ4 blindness.** The manual-baseline experiment presented pairs
  masked and shuffled; the single pair previously seen unmasked during a
  harness smoke test is stamped non-blind in the records and reported
  separately.
