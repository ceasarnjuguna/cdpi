# CDPI: Cross-Domain Policy Integration

CDPI is the research artefact for the MSc Information Security project
report *Automated Network Policy Verification and Synthesis for Hybrid-Cloud
Environments: A Cross-Domain Integration Tool* (Ceasar Njuguna Ngunu,
United States International University–Africa, 2026).

It compares Cisco extended access control lists (ACLs) with AWS Security
Groups (SGs) offline, reports supported conflict categories with packet
witnesses, and proposes a constrained repair in one domain at a time. It is
a research prototype, not a production security product.

[What was evaluated](#what-was-evaluated) ·
[Results](#results) ·
[Install and run the demo](#install-and-run-the-offline-demo) ·
[Check the recorded evidence](#check-the-recorded-evidence) ·
[Scope and limitations](#scope-and-limitations) ·
[Data availability](DATA_AVAILABILITY.md) ·
[Documentation index](docs/README.md) ·
[Citation](#citation)

## What was evaluated

| Revision | Role |
|---|---|
| [`b310a25`](https://github.com/ceasarnjuguna/cdpi/commit/b310a2548d90157210fafd2f79aaefcf51c18910) (25 October 2026) | **Evaluated core.** Source of the primary RQ2 benchmark (55-file snapshot), the development reproduction of RQ1 and RQ3 on 5 November 2026, and the single held-out pass on 5 November 2026. It has not been moved or retagged. |
| July 2026 records in [`results/`](results) and [`manual_experiment/`](manual_experiment) | Original RQ1, RQ3 and RQ4 records, produced by earlier revisions and unchanged since. The RQ1 and RQ3 records reproduce field for field on `b310a25`. RQ4 timings were not re-measured. |
| `a83e059` and later on `main` | Adds the reviewer instrument, the curated RQ2 package, documentation and an optional precise-repair module. The optional module is not part of any reported result. |

Documentation, evidence-index and verification-tool updates after `a83e059`
do not change `src/`, `scripts/`, `tests/`, recorded results or the corpus.

## How it works

```mermaid
flowchart LR
    ACL["Cisco extended ACL<br/>first match decides"] --> P["Parsers<br/>reject unsupported syntax"]
    SG["AWS SG export<br/>union of permits"] --> P
    P --> CPM["Canonical Policy Model<br/>IPv4, implicit denies"]
    CPM --> G["NetworkX screening"] --> Z["Z3 confirmation<br/>findings and witnesses"]
    Z --> R{"Repair one finding"}
    R -- "B or D" --> S["Tighten the AWS SG<br/>Z3 Optimize"]
    R -- "C" --> L["Reorder or remove an ACL rule<br/>no-permit-growth check"]
    S --> V["Re-verify the pair"]
    L --> V
    V --> E["Emit artefact<br/>internal round-trip check"]
```

Category B is an AWS permit contradicted by an explicit Cisco deny. Category
C is a Cisco ACL rule that can never be the first match. Category D is an AWS
permit refused by the ACL's implicit deny. Category A means no confirmed
finding within the compared scope. The [architecture note](docs/architecture.md)
gives the details.

## Results

Three of four predefined numerical objectives were met within the tested
scope. Strict synthesis success remained below the original 80% objective
in both the development and the held-out evaluations.

| Question | Development | Held-out (single pass) |
|---|---|---|
| RQ1 detection (F1 ≥ 0.90) | 90 pairs: TP 67, TN 23, F1 1.000 | 10 pairs: TP 8, TN 2, F1 1.000 |
| RQ2 scalability (under 5 s) | 96 workloads, 2,112 executions; all 960 measured two-pass runs under 5 s (max 2.636803 s); two-pass had the lower median in 69 workloads, SMT-only in 27 | Not applied |
| RQ3 repair (strict ≥ 80%) | **55/77 (71.4%)** strict; 77/77 targets eliminated; 35/77 full-pair conflict-free | **6/9 (66.7%)** strict; 9/9 targets eliminated; 4/9 full-pair conflict-free |
| RQ4 effort (≥ 50% reduction) | Median 113.2 s manual vs 0.17 s tool; 99.87% total reduction. Manual: 6/10 targets eliminated, **3/10** strict, 2/10 strict with correct diagnosis | Not applied |

"Target eliminated", "strict success" and "full-pair conflict-free" are
different measures; [Accepted results](docs/results-summary.md) defines
them and gives the intervals, sensitivity analyses and the reason every
Category C repair failed the strict criterion.

## Install and run the offline demo

Validated platform: Python 3.13.16 on macOS (arm64, Apple M5) with the
versions in [`benchmarks/rq2/requirements-frozen.txt`](benchmarks/rq2/requirements-frozen.txt).
Other platforms have not been validated by the researcher. The workflow in
`.github/workflows/` targets Linux and Python 3.13.

```sh
git clone https://github.com/ceasarnjuguna/cdpi.git
cd cdpi
python3.13 -m venv .venv
source .venv/bin/activate
python -m pip install -r benchmarks/rq2/requirements-frozen.txt
python -B demo.py
```

The demo reads four development pairs, prints their verdicts and witness
packets, and writes nothing. No step needs AWS credentials or network access
after installation. [`requirements.txt`](requirements.txt) is the minimal,
less tightly pinned dependency list.

Run the test suite without the three tests that regenerate or partition a
corpus or exercise the AWS realisation workflow:

```sh
PYTHONPATH=src python -B -m pytest tests -q -p no:cacheprovider \
  --ignore=tests/test_o1_corpus.py \
  --ignore=tests/test_o1_partition.py \
  --ignore=tests/test_o1_realise.py
```

To verify one pair from Python:

```sh
PYTHONPATH=src python -B -c 'from cdpi.engine import verify_pair; v = verify_pair("corpus/dev/pair_B12"); print(v.verification_status, v.conflicts)'
```

## Check the recorded evidence

These commands read committed records only. They run no solver and no
evaluation, and write nothing to the repository:

```sh
python -B tools/verify_recorded_evidence.py   # hashes, frozen core and RQ1–RQ4 figures
python -B benchmarks/rq2/reproduce.py verify  # RQ2 package and 96 workloads
```

The first command checks 568 recorded files against
[`evidence/RECORDED-EVIDENCE-SHA256SUMS`](evidence/RECORDED-EVIDENCE-SHA256SUMS),
confirms those files and the 55-file RQ2 source snapshot are identical at
`b310a25`, and recomputes the accepted development figures. The
[evidence index](evidence/README.md) and the
[reproducibility guide](docs/reproducibility.md) list what each check covers.

### Commands that change recorded evidence or use the cloud

Do not run these to "reproduce" a result. Their defaults write into the
historical record locations or create cloud resources.

| Command | What it does by default |
|---|---|
| `scripts/evaluate.py`, `scripts/synth_spike_{b,c,d}.py`, `scripts/evaluate_o4.py` | Overwrite CSVs under `results/` unless `--out-dir` or `--out-csv` names a new external path |
| `scripts/manual_experiment.py` | Writes manual records into `manual_experiment/` and `results/` |
| `scripts/label_corpus.py` | Writes label records into `corpus/dev/` |
| `scripts/realise_corpus.py` | Creates and deletes live AWS Security Groups; needs credentials and may incur cost |
| `src/cdpi/corpus/partition.py` (`partition_corpus`) | Moves corpus directories |
| `benchmarks/rq2/campaign.py`, `checkpoint.py` | Execution is disabled; a new timing run would be a new experiment |

The ten held-out pairs under `corpus/heldout/` were evaluated once, on
5 November 2026. They must not be used for development, tuning or a
repeated evaluation.

## Scope and limitations

- **Policy scope.** IPv4 TCP, UDP and generic ICMP; named Cisco extended
  ACLs with `any`, `host`, contiguous wildcards and destination port
  predicates; AWS IPv4 CIDR and resolved SG peers. Unsupported syntax is
  rejected, not approximated. VRFs, IPv6, prefix lists, NACLs, routing and
  session state are not modelled. See the [scope specification](docs/supported_policy_scope.md).
- **Guarantees.** Results are exact within the supported construct subset
  and the named on-premises address estate. No formal soundness proof was
  established. Only cloud permits with a same-direction ACL are compared.
- **Repairs.** One finding at a time, in one domain: B and D change the AWS
  SG only, C changes the ACL only. Nothing was deployed, and vendor-native
  behaviour of repaired policies was not independently verified.
- **Output validation.** Internal only: emitted full-policy artefacts pass
  CDPI's own parse-back round trip, and the AWS revoke/authorise deltas
  have no internal round trip. Neither is a test on Cisco or AWS.
- **Data.** All 100 configuration pairs are synthetic and come from one
  generator. Reference labels are researcher-derived and equal the
  construction intent in all 100 pairs.
- **RQ4.** One practitioner (the researcher), with different workflow
  boundaries for manual and automated work and no deployment time.

## Repository map

```text
src/cdpi/          CPM, parsers, verification engine, synthesis, corpus and evaluation code
tests/             Regression tests (three are excluded from routine runs; see above)
corpus/            Development pairs, the held-out pairs and the recorded partition
results/           Original July 2026 RQ1–RQ4 CSVs (unchanged)
manual_experiment/ Original RQ4 manual records (unchanged)
benchmarks/rq2/    Curated primary RQ2 benchmark with raw records and reproduction script
evidence/          Evidence index, recorded-file hashes and curated reproduction records
research_tools/    External review instrument (source only; no responses)
tools/             Read-only evidence verification and pre-publication checks
scripts/           Evaluation, labelling, manual-experiment and cloud-realisation entry points
docs/              Architecture, scope, results, reproducibility and release notes
spike/             Historical exploratory notes
```

## Citation

Cite the dissertation and, for the software, the evaluated commit. Metadata
is in [`CITATION.cff`](CITATION.cff); GitHub shows it under "Cite this
repository".

> Ngunu, C. N. (2026). *Automated network policy verification and synthesis
> for hybrid-cloud environments: A cross-domain integration tool* [Master's
> project report, United States International University–Africa]. Software:
> https://github.com/ceasarnjuguna/cdpi, commit b310a2548d90157210fafd2f79aaefcf51c18910.

## Licence

No licence has been granted yet, so default copyright applies: the code and
documentation can be read but not reused without permission. Options under
consideration are recorded in the [release plan](docs/release-plan.md#licensing-options).
