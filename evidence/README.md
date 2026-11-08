# Evidence index

This page lists the research evidence that is safe to release and is in
this repository, by kind. [DATA_AVAILABILITY.md](../DATA_AVAILABILITY.md)
lists what is restricted, why, and the hashes that identify it.

Check everything listed here with:

```sh
python -B tools/verify_recorded_evidence.py
python -B benchmarks/rq2/reproduce.py verify
```

Neither command runs an evaluation or writes into the repository.

## Result tables and records

| Evidence | Path | Kind |
|---|---|---|
| Accepted results with definitions and intervals | [`docs/results-summary.md`](../docs/results-summary.md) | Documentation |
| RQ1 pair outcomes and summary (July 2026) | [`results/rq1_pairs.csv`](../results/rq1_pairs.csv), [`results/rq1_summary.csv`](../results/rq1_summary.csv) | Original |
| RQ3 synthesis runner outputs (July 2026) | [`results/synth_b_spike.csv`](../results/synth_b_spike.csv), [`synth_c_spike.csv`](../results/synth_c_spike.csv), [`synth_d_spike.csv`](../results/synth_d_spike.csv) | Original; the `resolved` column is target elimination, not strict success |
| RQ4 manual and tool timings, judged manual fixes | [`results/manual_times.csv`](../results/manual_times.csv), [`results/rq4_tool_times.csv`](../results/rq4_tool_times.csv), [`results/rq4_report.csv`](../results/rq4_report.csv), [`manual_experiment/check_report.csv`](../manual_experiment/check_report.csv) | Original |
| RQ2 latency tables and raw timing values | [`benchmarks/rq2/results/LATENCY-TABLES.md`](../benchmarks/rq2/results/LATENCY-TABLES.md), [`RAW-TIMINGS.md`](../benchmarks/rq2/results/RAW-TIMINGS.md), [`raw-primary.jsonl.gz`](../benchmarks/rq2/results/raw-primary.jsonl.gz) | Curated |
| Earlier small-corpus timing (superseded for RQ2) | [`results/rq2_latency.csv`](../results/rq2_latency.csv) | Original, historical |

## Development reproduction on the evaluated core

[`dev-reproduction-20261105T090120Z-31b4c38d/`](dev-reproduction-20261105T090120Z-31b4c38d)
holds byte-identical copies of five files from the restricted package of
the same name. That package re-ran RQ1 and RQ3 on commit `b310a25` using
development data only, on 5 November 2026.

| File | Contents |
|---|---|
| `SHA256SUMS` | The package's 754-entry manifest (SHA-256 `dcf4619180fc3a94ed24890e89f36b1625eaffdd517c30b33ef633ca203f51d0`) |
| `MANIFEST-VERIFICATION.json` | The package's own re-read check: 754 files, no mismatches, held-out not accessed |
| `analysis/rq1-comparison.json` | RQ1 reproduction against the July records: identical scores, 87 finding identities |
| `analysis/rq3-attempts.json` | All 77 RQ3 attempts with the three strict conditions, new findings and full-pair status |
| `analysis/rq3-summary.json` | RQ3 totals by category, solver query counts and the 10 secondary C findings not attempted |

To confirm that the three analysis files are the ones in the package
manifest:

```sh
cd evidence/dev-reproduction-20261105T090120Z-31b4c38d
grep -E '  analysis/(rq1-comparison|rq3-attempts|rq3-summary)\.json$' SHA256SUMS | shasum -a 256 -c -
```

The package's narrative report is not copied because it contains working
notes beyond the results.

## Hash manifest

[`RECORDED-EVIDENCE-SHA256SUMS`](RECORDED-EVIDENCE-SHA256SUMS) lists the
SHA-256 of 568 files: the results CSVs, the RQ4 manual records, the 90
development pairs and the curated reproduction files. The held-out
partition is deliberately not listed. RQ2 has its own manifest,
[`benchmarks/rq2/BENCHMARK-SHA256SUMS`](../benchmarks/rq2/BENCHMARK-SHA256SUMS).

## Protocols and procedures

| Item | Path |
|---|---|
| RQ2 benchmark protocol and execution plan | [`benchmarks/rq2/PROTOCOL.md`](../benchmarks/rq2/PROTOCOL.md), [`protocol.json`](../benchmarks/rq2/protocol.json), [`results/execution-plan.json`](../benchmarks/rq2/results/execution-plan.json) |
| RQ4 manual repair reference card (historical instrument) | [`docs/manual_repair_reference.md`](../docs/manual_repair_reference.md) |
| RQ4 manual experiment procedure | [`scripts/manual_experiment.py`](../scripts/manual_experiment.py) |
| Development labelling procedure (blind step, then reconciliation) | [`scripts/label_corpus.py`](../scripts/label_corpus.py), described in [`docs/research_tools.md`](../docs/research_tools.md) |
| Corpus generator and partition | [`src/cdpi/corpus/generator.py`](../src/cdpi/corpus/generator.py), [`partition.py`](../src/cdpi/corpus/partition.py) |
| Held-out protocol CDPI-HELDOUT-FINAL-1 v1.1 | Restricted; identified in [DATA_AVAILABILITY.md](../DATA_AVAILABILITY.md) |

## Instrument templates for the external classification exercise

| Item | Path |
|---|---|
| Classification rubric | [`RUBRIC-v1.0.md`](../research_tools/independent_labelling/app/RUBRIC-v1.0.md) |
| Reviewer guide and essentials | [`REVIEWER_GUIDE.md`](../research_tools/independent_labelling/app/REVIEWER_GUIDE.md), [`ESSENTIALS.md`](../research_tools/independent_labelling/app/ESSENTIALS.md) |
| Instrument wording (app 0.4.0) | [`REVIEWER-WORDING-app-0.4.0.md`](../research_tools/independent_labelling/researcher/docs/instrument/REVIEWER-WORDING-app-0.4.0.md) |
| Consent text (unsigned template) | [`consent.ts`](../research_tools/independent_labelling/app/src/content/consent.ts) |
| The 20 masked development cases shown to reviewers | [`cases.json`](../research_tools/independent_labelling/app/src/data/cases.json) |

No reviewer response, receipt, access code, case mapping or consent record
is in this repository.
