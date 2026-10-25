# Primary RQ2 graph-screening ablation, version 2.1-C1

This package curates the accepted primary scalability evaluation. It contains
96 workloads and all 2,112 execution records, without the duplicate snapshots
and process logs in the protected 13,112-file evidence package. No new
performance campaign was executed during consolidation. Native workload
bytes, timings, solver outcomes, witnesses and finding identities are
preserved.

## Protocol and interpretation

The [protocol account](PROTOCOL.md) and
[`results/execution-plan.json`](results/execution-plan.json) record the
measured design: 25/50/75/100 written rules independently per domain, sparse
and dense structures, clean/boundary/shadow/drift scenarios, seeds 6892,
19019 and 42005, one warm-up and ten timed repetitions per architecture.
Implicit denies are not counted as written rules. Two-pass uses NetworkX
screening; SMT-only enumerates obligations without NetworkX candidates.
Both use the same production Z3 encoding and effective-rule semantics.
B-over-D reporting is applied consistently.

The primary latency includes native reads, parsing and verification.
Verification-only latency is separate. Process startup and post-processing
are outside primary latency but inside the 120-second hard process deadline.
Executions are serial, in independent processes, with the recorded shuffled
workload and alternating architecture order. The overall cap was four hours.

C1 keeps independent concepts: `performance_met` is timing-only;
`verification_conclusive` records conclusive verification;
`architecture_objective_met` combines an architecture's own completion,
correctness and timing requirements; `architecture_agreement` records
equivalence; `objective_met` is the combined qualification. Agreement is
`true` only for complete comparable matches, `false` for demonstrated
mismatch and `null` when unavailable. A missing, timed-out or UNKNOWN
baseline does not fail a successful two-pass architecture's own objective,
nor establish equivalence. Own failure or demonstrated mismatch makes the
combined result false. Incomplete planned latency samples have no primary
median; completed-only statistics are labelled diagnostic.

## Accepted observations

All 960 timed two-pass runs completed successfully below five seconds.
The maximum wall-clock latency was 2.636803 seconds; the SMT-only maximum
was 2.918878 seconds. All 1,056 paired comparisons, including warm-ups,
matched their complete finding identities. There were no UNKNOWN queries,
timeouts, errors, censored runs or invalid witnesses in the accepted run.
Two-pass had a lower workload median in 69 cases and SMT-only in 27.

Sparse cases benefited from screening disjoint obligations. Dense clean
and drift cases exposed graph overhead when screening offered less benefit;
SMT-only also had the lower median in the three 100-rule dense-shadow cases.
Density and scenario therefore matter alongside rule count. The
[case tables](results/LATENCY-TABLES.md), [individual timing values](results/RAW-TIMINGS.md)
and aggregate CSVs preserve these differences without a pooled speed-up
claim. The study used one Apple M5 host and synthetic IPv4/TCP ingress
policies. It does not establish independent-verifier agreement or results
at 150/200 rules.

## Reproduce without timing a campaign

From the repository root, these commands need only Python's standard
library and never invoke the verifier:

```sh
python benchmarks/rq2/reproduce.py verify
python benchmarks/rq2/reproduce.py summarise --out /tmp/cdpi-rq2-summary-new
python benchmarks/rq2/reproduce.py generate --out /tmp/cdpi-rq2-inputs-new
```

Each output directory must be new. `verify` checks the package inventory
and exact generator bytes for all 96 cases. `summarise` reads every
compressed raw execution, calls the accepted C1 summary functions, requires
exact equality with the accepted summaries/comparisons and writes a receipt.
`generate` reproduces the primary native files without running verification.
The original generator also defines functional 10-rule and exploratory
150/200-rule sizes; those cases are not part of this primary package.

Functional tests use the CDPI dependencies and require synthetic temporary
inputs beneath the benchmark root to satisfy its input guard:

```sh
mkdir -p benchmarks/rq2/.test-output
PYTHONPATH=src python -B -m pytest benchmarks/rq2/benchmark-tests -q -p no:cacheprovider --basetemp=benchmarks/rq2/.test-output/new-run
python benchmarks/rq2/campaign.py plan
python benchmarks/rq2/checkpoint.py plan
```

Use a fresh `--basetemp` path. The suite contains the accepted 114 tests
and three package-integrity tests. `bench.py` is retained for compatibility
tests of earlier preparations; its performance CLI is disabled and its
legacy preparation/statistics are not the accepted primary controller.

## Source and evidence identity

[`PROVENANCE.json`](PROVENANCE.json) identifies the protected archive and
original inventories. The 55 files in `source-fingerprint.json` match Git
revision `b310a2548d90157210fafd2f79aaefcf51c18910` byte for byte. That
revision excludes optional precise repair. Current documentation and optional
exports are later changes; a future performance replication must recover
and verify the accepted core rather than silently refingerprint HEAD.

The raw JSON records are stored as deterministic gzip JSONL in
`results/raw-primary.jsonl.gz`. Full traces and numeric fields remain
intact. Absolute machine paths alone are replaced by `${BENCHMARK}`,
`${FROZEN_CORE}` and `${REPOSITORY}`. Original record byte hashes are in
`results/original-record-sha256.json`; they identify the untouched originals,
not the normalised JSONL lines. The complete protected archive remains
outside Git as `rq2-primary-20261024T182804Z-6332cff0` in the research evidence
store.

The publication copy changes only the repository locator in `core.py`,
disables execution gates and curates metadata/inputs. Benchmark algorithms
and C1 summary logic are retained. `protocol.json` and
`checkpoint-protocol.json` deliberately disable execution; historical
authorisation in `results/execution-plan.json` records the completed study,
not permission to start another. Earlier proposal decisions in protocol
metadata are historical, not outstanding execution instructions.

A future timed replication requires a separately authorised external copy,
the accepted core, recorded dependencies, new output locations, verified
workload hashes, reviewed gates, independent deadlines and complete failure
retention. Do not enable or run a campaign from this publication copy as a
setup check. [`requirements-frozen.txt`](requirements-frozen.txt) and
[`environment.json`](environment.json) record the primary environment;
timings on another host are a new performance replication.
