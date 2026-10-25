# CDPI: Cross-Domain Policy Integration

CDPI is the software artefact for **Automated Network Policy Verification
and Synthesis for Hybrid-Cloud Environments: A Cross-Domain Integration
Tool**, an MSc Information Security dissertation by **Ceasar Njuguna**.
It is a research prototype for offline comparison of Cisco extended access
control lists (ACLs) and AWS Security Groups (SGs). It is not a
production-certified security product.

An ACL decides a packet by its first matching rule. An SG permits a packet
when any applicable permission allows it. Translating both into an
unordered list would lose that distinction. CDPI preserves the domain
semantics in a Canonical Policy Model (CPM), identifies supported conflict
classes and proposes constrained repairs with explicit verification outcomes.

[Architecture](#architecture) · [Policy scope](#policy-scope) ·
[Setup and use](#setup-and-use) · [Research findings](#research-findings) ·
[Reproducibility](#reproducibility) · [Repository map](#repository-map)

## Architecture

The [current architecture diagram](docs/architecture.md) follows the
implementation. Parsers produce IPv4 CPM rules with source references,
actions, directions, address ranges, protocols, ports and ordering metadata.
They materialise implicit denies. A NetworkX pass screens policy
relationships for candidate obligations; it does not model physical network
topology or routing reachability. Z3 then checks effective Cisco deny
regions and rule shadowing under first-match semantics.

Confirmed B/D findings carry packet witnesses. Category C establishes an
unreachable ACL rule. Verdicts retain undecided queries and comparison
coverage. The historical reporting convention prefers B over D for the
same cloud rule; secondary C findings remain visible. A missing finding is
not proof of absence when verification is inconclusive.

Synthesis edits a selected finding through a constrained cloud permission
change or an ACL shadow repair. Security checks and production
re-verification assess the candidate before native emission. Emitters
reparse the resulting Cisco ACL or AWS artefact and check CPM round-trip
fidelity. This checks the modelled configuration, not successful deployment
or future SG membership changes. The [optional precise-repair component](docs/experimental_precise_repair.md)
has a separate experimental contract.

## Policy scope

The model covers IPv4 TCP, UDP and generic ICMP. `ANY` ranges over those
modelled protocols, not every IP protocol. Cisco support includes named
extended ACLs, numerically ordered sequence entries, contiguous wildcards,
`any`, `host`, and TCP/UDP destination `eq`, `range`, `lt` and `gt` predicates.
Remarks and terminal logging annotations do not change filtering. Multiple
`eq` ports, source-port predicates, `neq`, connection-state qualifiers,
ICMP type/code restrictions, object groups, standard ACLs and IPv6 ACLs are
rejected rather than silently approximated.

AWS support includes IPv4 CIDRs, supplied IPv4 membership for referenced
SGs, TCP/UDP, generic ICMP and all-traffic permissions. Unresolved remote
SGs, prefix lists, IPv6 and unmodelled protocol or ICMP predicates are
rejected. Unknown own-group membership retains a widened local identity;
the boundary comparison is scoped to the named on-premise address estate.
This is an explicit approximation, not a discovered cloud inventory.

Only cloud permits with a same-direction ACL are compared. Verdicts expose
`uncompared_cloud_permits` and `comparison_scope`; all development pairs
have a default egress permit outside their ingress comparison. Conclusive
absence within the checked scope differs from fully compared absence and
from global consistency. `UNKNOWN` remains inconclusive, including after
repair. Unsupported or unrepresentable repairs return explicit failure.
The [scope specification](docs/supported_policy_scope.md) defines the API,
parser boundaries and emission limitations.

## Setup and use

Python 3.13 is the validated interpreter family. The primary experiment used
Python 3.13.16 and Z3 4.16.0. The ordinary requirements specify the tool's
dependencies; the [recorded environment](benchmarks/rq2/environment.json)
and [frozen requirements](benchmarks/rq2/requirements-frozen.txt) identify
the experimental versions. Installation may need platform-compatible wheels.

```sh
python3.13 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python demo.py
PYTHONPATH=src python -m pytest tests -q
```

On Windows PowerShell, activate with `.venv\Scripts\Activate.ps1` and set
`$env:PYTHONPATH="src"` before the pytest command. The demonstration uses
four fixed development pairs and reports coverage and inconclusive queries.
It writes no research results.

The Python API accepts a directory containing `cisco.cfg` and
`aws_export.json`, the latter in `describe-security-groups` response shape:

```sh
PYTHONPATH=src python -c 'from cdpi.engine import verify_pair; v = verify_pair("corpus/dev/pair_B12"); print(v.verification_status, v.comparison_scope, v.conflicts, v.undecided)'
```

Evaluation entry points include `scripts/evaluate.py`, the three
`scripts/synth_spike_*.py` runners and `scripts/evaluate_o4.py`. Some defaults
write historical result locations. Use their `--help` and the
[reproducibility guide](docs/reproducibility.md) before a new evaluation.
Offline parsing, verification, synthesis and tests need no AWS credentials.
`scripts/realise_corpus.py` is a separate cloud-resource workflow that can
create and remove live SGs; it is not part of setup or offline reproduction.

## Research findings

These are accepted historical outcomes, not measurements rerun for this
release. Pair scoring, individual findings and repair attempts have different
denominators. The ten sealed held-out pairs are excluded from these results.

| Question | Accepted outcome | Evidence and qualification |
|---|---|---|
| RQ1: conflict detection | 90 development pairs, 67 positive and 23 negative; F1 = 1.000; 87 individual findings | [Pair results](results/rq1_pairs.csv), [summary](results/rq1_summary.csv). Dominant-category scoring against reconciled researcher classifications, with limited reference independence. |
| RQ2: scalability | 96 workloads; 2,112 executions; all 960 timed two-pass runs successful and below five seconds; maximum wall time 2.636803 s; 1,056 matching architecture comparisons | [Primary benchmark](benchmarks/rq2/README.md), [raw timing values](benchmarks/rq2/results/RAW-TIMINGS.md). Two-pass had the lower workload median in 69 cases; SMT-only in 27. |
| RQ3: repair | 77/77 selected targets eliminated; 35/77 patched configurations had no findings within the comparison scope | [B](results/synth_b_spike.csv), [C](results/synth_c_spike.csv), [D](results/synth_d_spike.csv). Target elimination is not complete pair consistency. |
| RQ4: task duration | Ten manual cases; median manual duration about 113.2 s and automated execution about 0.17 s; median per-case reduction about 99.9% | [Manual times](results/manual_times.csv), [automated times](results/rq4_tool_times.csv), [report](results/rq4_report.csv). Six manual repairs resolved their target and seven diagnoses matched the reference. |

RQ1 evaluates a reconciled standard informed by corpus intent. Early
labelling records predate the corrected masking procedure, so blanket
independence or blindness is not claimed. Finding-level precision is not
established by the pair-level F1 score. B-over-D preference also affects the
reported finding population.

RQ2 uses 25, 50, 75 and 100 written rules independently per domain, two
densities, four scenarios and three seeds. The comparator removes graph
screening but shares production symbolic encoding and effective-rule
semantics. It is a common-encoding ablation, not an independent verifier.
Inputs are synthetic IPv4/TCP ingress policies, measured serially on one
Apple M5 host. The primary experiment does not establish performance at
150 or 200 rules, across other hardware, or for arbitrary native policies.

RQ3 selected 33 B findings in B-stratum pairs, 22 C findings in C-stratum
pairs and 22 D findings in D-stratum pairs. Ten secondary C findings on B
pairs were outside that historical selection. Each attempt began from its
original pair. All 22 C repairs exposed B disagreement while preserving the
no-permit-growth security certificate. Exposing a disagreement does not by
itself establish a newly introduced security exposure. The proposal's
original 80% target combines syntactic validity, conflict elimination and
absence of newly introduced conflicts; its interpretation remains pending
supervisor discussion. A 77/77 target result does not unconditionally meet
that three-condition threshold.

RQ4 is a single-practitioner comparison with different workflow boundaries:
manual diagnosis and editing versus automated execution. The reduction
includes all sampled durations, irrespective of manual correctness. It is
not a controlled multi-practitioner productivity estimate.

## Independent reviewer assessment

The distinct [reviewer application](research_tools/independent_labelling/README.md)
collected supplementary classifications on 20 anonymised development cases.
Reviewer agreement was 11/20 and Cohen's kappa approximately 0.40. The nine
disagreements were retained, without consensus adjudication into a replacement
reference standard. Neither reviewer is deemed incorrect merely because
adjudication was not performed.

The recorded submission deadline is 25 October 2026 at 23:59 EAT, followed
by a withdrawal cutoff of 28 October 2026 at 23:59 EAT. These findings remain
administratively provisional until the recorded conditions have been
satisfied. The repository contains instrument source and validation code,
not private answers, consent records, access credentials or the case mapping.
The [research-tools guide](docs/research_tools.md) distinguishes this study
from the original researcher labelling procedure.

## Reproducibility

The original corpus has 100 configuration pairs, with 90 in development and
ten sealed in the recorded held-out partition. This release does not open,
evaluate or relabel that partition. Development inputs and historical CSVs
remain unchanged. The earlier `results/rq2_latency.csv` is a historical
small-corpus measurement and does not establish the final RQ2 objective.

The exact 55-file core snapshot used for primary RQ2 is recoverable at
[`b310a2548d90157210fafd2f79aaefcf51c18910`](https://github.com/ceasarnjuguna/cdpi/commit/b310a2548d90157210fafd2f79aaefcf51c18910).
Later packaging, documentation and optional-module changes are separate.
[Provenance](benchmarks/rq2/PROVENANCE.json) records the original source
fingerprint `9dce3f333a3158f92ed98a74ec18fbbb8221a70e0af8f9987f51d7f56fb258fb`
and the protected archive inventory hash. The complete local archive is
preserved separately as `rq2-primary-20261024T182804Z-6332cff0` under the
research evidence store; redundant snapshots and process logs are not copied
wholesale into Git.

Committed assets support development verification and category-specific
repair reproduction, benchmark workload byte validation, and regeneration
of the accepted RQ2 summaries from all raw primary records. Execution gates
remain disabled. Private reviewer agreement can be checked only by an
authorised researcher with the protected submissions and mapping. The
[reproducibility guide](docs/reproducibility.md) defines these boundaries.

## Repository map

```text
src/cdpi/                  CPM, parsers, engine, synthesis, corpus and evaluation
  synth/precise.py         Separate optional experimental repair component
tests/                     CDPI regression tests, including optional-module tests
corpus/                    Recorded development/held-out split and configuration pairs
scripts/                   Evaluation, researcher labelling, manual and cloud workflows
research_tools/
  independent_labelling/   Reviewer app, server, instrument and researcher utilities
benchmarks/rq2/            Versioned ablation, primary workloads, raw and aggregate data
results/                   Original committed RQ1–RQ4 records, retained unchanged
manual_experiment/          Original single-practitioner RQ4 records
spike/                     Historical formulation and exploratory development notes
docs/                      Current architecture, scope, research tools and reproduction
demo.py                    Read-only demonstration on four development pairs
requirements.txt           Python dependency specification
```

Release validation passed 360 CDPI tests, including 39 optional-component
tests; the accepted core-only revision passed 321. Benchmark validation
passed 117 tests, comprising the accepted 114 and three curation checks.
The reviewer application passed 161 tests and its production build;
researcher utilities passed 53 tests with one skipped. These functional
checks do not constitute a new performance replication.
