# Data and code availability

**Statement.** The CDPI source code, the 90 development configuration
pairs with their labels, the original RQ1, RQ3 and RQ4 records, the curated
primary RQ2 benchmark with all 2,112 raw execution records, and curated
records from the development reproduction are held in this repository. The
held-out labels and run records and the complete evidence archives are held
privately by the researcher. The private expert classification responses and
associated assessment records are retained outside the repository. These
are listed below with the reason they are restricted and, where recorded,
the hashes that identify them. Repository access is controlled by its
owner; at the time of writing the repository is private.

## Evidence for each research question

| Question | Evidence in this repository | Restricted evidence |
|---|---|---|
| RQ1 development | [`results/rq1_pairs.csv`](results/rq1_pairs.csv), [`results/rq1_summary.csv`](results/rq1_summary.csv); labels and intent in [`corpus/dev/`](corpus/dev); reproduction on `b310a25`: [`rq1-comparison.json`](evidence/dev-reproduction-20261105T090120Z-31b4c38d/analysis/rq1-comparison.json) | Full reproduction package (754 files) |
| RQ1 held-out | Aggregate results in [`docs/results-summary.md`](docs/results-summary.md) | Protocol, reference labels, run directory and report |
| RQ2 | [`benchmarks/rq2/`](benchmarks/rq2/README.md): protocol, 96 workloads, `results/raw-primary.jsonl.gz`, summaries and comparison tables | Complete 13,112-file archive (redundant snapshots and process logs) |
| RQ3 development | [`results/synth_{b,c,d}_spike.csv`](results); strict analysis in [`rq3-attempts.json`](evidence/dev-reproduction-20261105T090120Z-31b4c38d/analysis/rq3-attempts.json) and [`rq3-summary.json`](evidence/dev-reproduction-20261105T090120Z-31b4c38d/analysis/rq3-summary.json) | The 132 emitted artefacts and run logs |
| RQ3 held-out | Aggregate results in [`docs/results-summary.md`](docs/results-summary.md) | Per-attempt held-out records |
| RQ4 | [`results/manual_times.csv`](results/manual_times.csv), [`results/rq4_tool_times.csv`](results/rq4_tool_times.csv), [`results/rq4_report.csv`](results/rq4_report.csv), [`manual_experiment/`](manual_experiment) | None |
| Expert classification exercise (supplementary) | Instrument source, rubric, consent template and the 20 masked cases in [`research_tools/independent_labelling/`](research_tools/independent_labelling/README.md) | Private expert classification responses and associated assessment records; the case mapping |

## Kinds of record

| Kind | Meaning | Examples |
|---|---|---|
| Original | Produced by the experiment and unchanged since | `results/*.csv`, `manual_experiment/`, `corpus/dev/`, `benchmarks/rq2/results/raw-primary.jsonl.gz` |
| Reproduced | Produced on 5 November 2026 by re-running the frozen core `b310a25` on development data only; matches the original records in every shared field | `evidence/dev-reproduction-20261105T090120Z-31b4c38d/` (byte-identical copies) |
| Curated | Reorganised for publication without changing measurements; paths normalised and execution disabled | `benchmarks/rq2/` (see its [provenance](benchmarks/rq2/PROVENANCE.json)) |
| Documentation only | Written after the evaluation to describe, index or verify it; contains no new measurement | `README.md`, `docs/`, `evidence/README.md`, `evidence/RECORDED-EVIDENCE-SHA256SUMS`, `tools/` |
| Transcribed aggregate | Totals copied from a restricted record, without per-pair detail; not recomputable here | Held-out figures in `docs/results-summary.md`, from the run report identified below |

## Restricted material and why

| Material | Identifier | Reason |
|---|---|---|
| Held-out protocol CDPI-HELDOUT-FINAL-1 v1.1 | `protocol.json` SHA-256 `3a4cb6838359aec510b61da35cd3ae8780e23ea30357cd085b1facbc96ffe084`; `PROTOCOL.md` SHA-256 `d5b5caa7c661692e4cbb96a5072a7c1f60a88fec9457b80c6f050399b714413b` | Names third parties and records internal procedure; publication is the author's decision |
| Held-out reference labels | `labels-final.json` SHA-256 `a48febaf28fa19ecaf6d00b3be5efef1ef8a10ba630e35ce3829d148b88cd758` | Protected held-out labels |
| Held-out single-pass run `heldout-final-3a4cb6838359-20261105T155428Z` | `results/summary.json` SHA-256 `d66467935c9c2aaa3742945163426ac1ff75c17c520f55e213f9ac74dd4a11cb`; `RESULTS-REPORT.md` SHA-256 `902ba950a85a861448dbca3daa655a117cd7314afce5b7f03354c483b12a63b3` | Contains per-pair held-out labels and configuration lines |
| Development reproduction `dev-reproduction-20261105T090120Z-31b4c38d` | Manifest SHA-256 `dcf4619180fc3a94ed24890e89f36b1625eaffdd517c30b33ef633ca203f51d0` (754 files) | Size and working notes; its manifest and three analysis records are included here |
| RQ2 archive `rq2-primary-20261024T182804Z-6332cff0` | Inventory SHA-256 `a5a7b1377ac12800f43195008b3c38103288c801a79b6073290c939e74de5b31`; source fingerprint `9dce3f333a3158f92ed98a74ec18fbbb8221a70e0af8f9987f51d7f56fb258fb` | Size and redundancy; the curated package holds every raw record |
| Private expert classification responses and associated assessment records | Not identified here | Retained outside the repository; the dissertation reports only aggregate agreement |
| Case mapping for the expert classification exercise | Not identified here | Links the masked case identifiers to development pairs; kept separate from the instrument to preserve the masking |
| Ethics and research-licence documents | Not reproduced | Contain personal information; reported in the dissertation |
| Literature-review platform exports | Not reproduced | Third-party platform material |

## Supplementary expert classification exercise

Two independent technical experts classified 20 masked development
network-policy configurations. Three things are kept separate:

| Item | Where it is |
|---|---|
| Assessment instrument: application source, rubric, guide, consent template and the 20 masked cases | This repository, [`research_tools/independent_labelling/`](research_tools/independent_labelling/README.md) |
| Private expert classification responses and associated assessment records | Retained outside the repository |
| Original research reference standard: the researcher-derived development labels | This repository, [`corpus/dev/`](corpus/dev); the exercise did not replace or adjust it |

The agreement figures (11/20 cases, Cohen's κ approximately 0.40) are as
reported in the dissertation and cannot be recomputed from this repository.

## Access for examination

The restricted records can be made available for authorised examination,
for example by the researcher sharing a copy with an examiner, without
publishing them. Anyone holding a copy can check it against the hashes
above.

## Held-out configurations in this repository

The ten held-out configuration pairs (`corpus/heldout/`, 40 files) and the
partition record (`corpus/partition.json`) have been tracked since commit
`9358c0e` on 10 June 2026, before the verification engine existed (first
engine commit `5e329e6`, 11 June 2026). They are the inputs to the single
held-out pass and remain in the history of every branch. The development
tools refuse them by construction. They are not evidence of the held-out
results, which depend on the restricted labels and run records.

## Fixed identifiers

| Item | Value |
|---|---|
| Evaluated core commit | `b310a2548d90157210fafd2f79aaefcf51c18910` (tree `cd927e9b0244fda92a48bd01d2ec75808087e3b1`) |
| Main branch head before this documentation update | `a83e0593282917fea6b997aa6654fabf4de08924` |
| RQ2 source fingerprint | `9dce3f333a3158f92ed98a74ec18fbbb8221a70e0af8f9987f51d7f56fb258fb` |
| Partition and corpus commit | `9358c0e2c6e7211ff69a88ef1f2ac6eaf9675b5a` (10 June 2026) |

## Dissertation Appendix C locators

| Appendix C item | Where it is | Verifiable from this repository? |
|---|---|---|
| Accepted engine commit `b310a25…` | This repository's history | Yes: `tools/verify_recorded_evidence.py` compares the 55-file RQ2 snapshot and the recorded files with it |
| Development reproduction, 754-file manifest, zero mismatches | Manifest and three analysis records in [`evidence/dev-reproduction-20261105T090120Z-31b4c38d/`](evidence/dev-reproduction-20261105T090120Z-31b4c38d); full package restricted | Partly: the manifest hash and the three records |
| Held-out protocol, SHA-256 `3a4cb683…` | Restricted | No |
| Held-out reference labels, SHA-256 `a48febaf…` (the hash of `labels-final.json`, recorded in its freeze receipt) | Restricted | No |
| Final single-pass run and result summary, SHA-256 `d6646793…` | Restricted | No; aggregates are in [`docs/results-summary.md`](docs/results-summary.md) |
| Final report `RESULTS-REPORT.md`, SHA-256 `902ba950…` | Restricted | No |
