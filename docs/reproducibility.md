# Reproducibility guide

This repository preserves accepted results; it does not run a new research
campaign. There are three levels of reproduction, and only the first two
are routine:

1. **Check the records** (no evaluation): hashes, the frozen core and every
   recomputable figure.
2. **Run the software** on synthetic fixtures and the development pairs,
   writing nothing into the repository.
3. **Re-run an experiment**: a new, separately authorised study that writes
   to fresh external locations and is reported as new evidence.

The ten held-out pairs were evaluated once, on 5 November 2026, under
protocol CDPI-HELDOUT-FINAL-1 version 1.1. That pass is complete and cannot
be repeated, tuned against or used as development data.

## 1. Check the recorded evidence

From the repository root, with Python 3.13 and no third-party packages:

```sh
python -B tools/verify_recorded_evidence.py
python -B benchmarks/rq2/reproduce.py verify
python -B benchmarks/rq2/reproduce.py summarise --out /tmp/cdpi-rq2-summary-new
```

- `verify_recorded_evidence.py` checks the 568 files in
  [`evidence/RECORDED-EVIDENCE-SHA256SUMS`](../evidence/RECORDED-EVIDENCE-SHA256SUMS),
  confirms the curated reproduction files appear in their package manifest,
  confirms the recorded files and the 55-file RQ2 source snapshot are
  identical at `b310a25` (this needs Git history), and recomputes the
  accepted RQ1–RQ4 development figures and intervals. It exits non-zero on
  any difference. `--out` writes a receipt to a new directory outside the
  repository.
- `reproduce.py verify` checks the RQ2 package inventory and regenerates the
  bytes of all 96 workloads. `summarise` rebuilds every RQ2 summary and
  comparison from the 2,112 raw records and requires exact equality; its
  output directory must not exist yet.

None of these commands imports the verifier, runs a solver or reads the
held-out partition. Held-out figures cannot be recomputed here because their
labels and run records are restricted ([DATA_AVAILABILITY.md](../DATA_AVAILABILITY.md)).

## 2. Run the software

Install as in the [README](../README.md#install-and-run-the-offline-demo),
then:

```sh
python -B demo.py
PYTHONPATH=src python -B -m pytest tests -q -p no:cacheprovider \
  --ignore=tests/test_o1_corpus.py \
  --ignore=tests/test_o1_partition.py \
  --ignore=tests/test_o1_realise.py
python scripts/evaluate.py --help
python scripts/evaluate_o4.py --help
```

The three excluded test files regenerate a corpus, partition one, or
exercise the AWS realisation workflow with mocks. They operate in temporary
directories, but they are excluded from routine runs so that no check
touches corpus construction or cloud code. On 8 November 2026, in an
isolated copy without the held-out partition and with the environment in
`requirements-frozen.txt`, the remaining 323 tests passed (the full suite
has 360), the 117 RQ2 benchmark tests passed (run as in the
[benchmark guide](../benchmarks/rq2/README.md)), the reviewer utilities
passed 53 tests with one skipped, and the reviewer application's 161 Node
tests passed (Node 26.12, existing dependency install).

The [README](../README.md#commands-that-change-recorded-evidence-or-use-the-cloud)
lists the commands whose defaults overwrite recorded evidence or create
cloud resources.

## 3. Re-running an experiment

A re-run is new evidence, not a reproduction of the recorded result. It
needs separate authorisation, fresh output paths outside the repository,
and full reporting of every outcome.

**RQ1 and RQ3 (development only).** The 5 November 2026 reproduction ran
these entry points on an isolated `git archive` of `b310a25` containing only
`src`, `scripts`, `requirements.txt` and `corpus/dev`, with explicit
external output paths. Its records are summarised in
[`evidence/`](../evidence/README.md). A new run would follow the same
pattern:

```sh
python scripts/evaluate.py --out-dir /tmp/cdpi-rq1-new
python scripts/synth_spike_b.py --out-csv /tmp/cdpi-rq3-new/b.csv
python scripts/synth_spike_c.py --out-csv /tmp/cdpi-rq3-new/c.csv
python scripts/synth_spike_d.py --out-csv /tmp/cdpi-rq3-new/d.csv
```

The runner CSVs report target elimination (`resolved`). Strict success
requires the three conditions defined in
[Accepted results](results-summary.md#terms-used-throughout), computed from
the original and repaired verdicts; the runners' console line "RQ3 target
>= 80%: met" refers to target elimination and is superseded. `evaluate.py`
also writes a timing CSV with an obsolete scaled budget and an F1 interval
that is not reported; neither is an accepted result.

**RQ2.** A new timing run needs an external copy of the frozen core,
recorded dependencies, verified workload hashes and reviewed execution
gates; see the [benchmark guide](../benchmarks/rq2/README.md). Timings from
another host are a new performance study. To extract the evaluated source
without the held-out partition:

```sh
mkdir /tmp/cdpi-core-new
git archive b310a2548d90157210fafd2f79aaefcf51c18910 src scripts tests docs spike README.md requirements.txt | tar -x -C /tmp/cdpi-core-new
```

**RQ4.** The automated timing is not a re-run of the human task. A new
manual study would need its own approved protocol and participants.

## Source identity

The evaluated core is commit `b310a2548d90157210fafd2f79aaefcf51c18910`.
The RQ2 source was frozen before it was committed; that commit recovers all
55 recorded source hashes exactly, with original source fingerprint
`9dce3f333a3158f92ed98a74ec18fbbb8221a70e0af8f9987f51d7f56fb258fb`. The
protected archive `rq2-primary-20261024T182804Z-6332cff0` has 13,112-file
inventory SHA-256 `a5a7b1377ac12800f43195008b3c38103288c801a79b6073290c939e74de5b31`.
[`PROVENANCE.json`](../benchmarks/rq2/PROVENANCE.json) records these. The
publication package has its own `BENCHMARK-SHA256SUMS`, which differs
because paths were normalised and execution disabled; measurements are
unchanged. The optional precise-repair module is absent from `b310a25`.

## External reviewer records

The [reviewer instrument](../research_tools/independent_labelling/README.md)
can be built and tested with synthetic data. The private expert
classification responses and associated assessment records, the case
mapping and any analysis outputs are retained outside the repository. The
agreement figures reported in the dissertation (11/20, κ ≈ 0.40) can be
recomputed only by an authorised person with those records.
