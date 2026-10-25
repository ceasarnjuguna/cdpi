# Reproducibility guide

The release preserves accepted results rather than executing a new research
campaign. Historical files under `results`, `manual_experiment` and the
development corpus were checked against the pre-release inventory. The
sealed partition was not opened or evaluated. Do not run corpus generation,
partitioning, reconciliation or cloud realisation to reproduce an existing
result: those operations can change research inputs or create live resources.

## Functional validation

Use the [setup commands](../README.md#setup-and-use), then run:

```sh
PYTHONPATH=src python -B -m pytest tests -q
python demo.py
python scripts/evaluate.py --help
python scripts/synth_spike_b.py --help
python scripts/synth_spike_c.py --help
python scripts/synth_spike_d.py --help
python scripts/evaluate_o4.py --help
python scripts/label_corpus.py --help
```

These checks do not need AWS credentials. AWS realisation tests use synthetic
fixtures and mocks. The complete current suite includes the separate
experimental precise-repair tests. The accepted core-only revision has 321
tests; the current suite has 360. The release also validates the benchmark
and the separate reviewer instrument as described in their READMEs.

## Development results

The committed RQ1 pair and summary CSVs, B/C/D synthesis CSVs and RQ4 records
are the original evidence. RQ1 scoring is dominant-category pair scoring,
with 87 reported findings across 90 pairs. RQ3 selects 77 findings by
category-specific strata, not every finding produced by original
verification. Ten secondary C findings on B pairs are excluded from that
historical denominator. Original RQ3 never invokes `synth/precise.py`.

For a separately authorised functional reproduction, use fresh external
paths and the recorded development corpus. For example, these existing
entry points redirect evaluation CSVs and synthesis emissions together:

```sh
python scripts/evaluate.py --out-dir /tmp/cdpi-rq1-new
python scripts/synth_spike_b.py --out-csv /tmp/cdpi-rq3-new/b.csv
python scripts/synth_spike_c.py --out-csv /tmp/cdpi-rq3-new/c.csv
python scripts/synth_spike_d.py --out-csv /tmp/cdpi-rq3-new/d.csv
```

Choose paths that do not already exist and preserve every outcome. The
original evaluation also records diagnostic timing with an obsolete scaled
budget; do not use it for the final RQ2 objective. Synthesis rows are
independent attempts from original inputs. A category-specific resolved
flag does not establish an empty repaired finding set. The historical
proposal-threshold interpretation remains a researcher/supervisor decision.
These reproduction commands were inspected, not executed for this release.

RQ4 automated timing is not a rerun of the human task. A new manual study
would need a separately approved protocol and fresh participants or task
allocation. The committed manual records and their limitations remain the
appropriate evidence for the reported ten-case comparison.

## RQ2 source identity and summaries

The primary source was frozen before it had a Git commit. This release's
first commit, `b310a2548d90157210fafd2f79aaefcf51c18910`, recovers all 55
recorded source hashes exactly. Optional precise repair is absent from that
revision. Original source fingerprint SHA-256:

```text
9dce3f333a3158f92ed98a74ec18fbbb8221a70e0af8f9987f51d7f56fb258fb
```

The protected archive `rq2-primary-20261024T182804Z-6332cff0` remains outside
Git in the research evidence store. Its 13,112-file inventory SHA-256 is:

```text
a5a7b1377ac12800f43195008b3c38103288c801a79b6073290c939e74de5b31
```

[`PROVENANCE.json`](../benchmarks/rq2/PROVENANCE.json) records source,
benchmark and archive hashes. The publication package has its own
`BENCHMARK-SHA256SUMS`; its hash is different because paths were normalised,
execution disabled and evidence curated. That does not change measurements.
Use `reproduce.py verify` and `reproduce.py summarise` from the
[benchmark guide](../benchmarks/rq2/README.md) to check native input bytes and
rebuild every summary/comparison from the compressed raw records. No solver
or timing campaign is involved.

A future performance replication must use an externally recovered frozen
core. A selective archive avoids opening the sealed corpus:

```sh
mkdir /tmp/cdpi-core-replication-new
git archive b310a2548d90157210fafd2f79aaefcf51c18910 src scripts tests docs spike README.md requirements.txt | tar -x -C /tmp/cdpi-core-replication-new
```

Verify its files against the source map before importing it. A separately
authorised benchmark copy can be placed at `benchmarks/rq2` beneath that
root so its relative repository locator resolves correctly. Record the new
environment, verify the package, and review execution gates before any new
measurement. Do not present another host's timings as the original primary
measurements. The primary design does not cover the exploratory 150/200-rule
sizes or a full 10–200-rule campaign.

## Protected reviewer evidence

The [reviewer source](../research_tools/independent_labelling/README.md)
supports instrument, build, auth and synthetic export validation. The real
reviewer submissions, receipt history, access records, private case mapping,
withdrawal records and private analysis outputs remain protected outside
Git. Recomputing the 11/20 agreement and kappa requires authorised access
to those inputs. No synthetic fixture is presented as a real response.
The nine disagreements remain unadjudicated. Administrative completion
must be checked after the recorded submission and withdrawal conditions.
