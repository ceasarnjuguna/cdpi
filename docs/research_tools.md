# Research tools and evidence boundaries

## Researcher labelling (reference standard)

[`scripts/label_corpus.py`](../scripts/label_corpus.py) implements the
original researcher procedure for the development pairs. Its first stage
presents pairs in a seeded order with identifiers and descriptions masked;
reconciliation then compares the classification with the recorded
construction intent. It writes label records into `corpus/dev/`. Early
records predate the corrected masking, and one known case was seen unmasked.
The final development labels equal the construction intent in all 90 pairs.
The reconciled standard is useful for internal evaluation but is not fully
independent validation.

The held-out reference labels were produced on 5 November 2026 with a
separate tool under the held-out protocol, which is restricted. The
researcher classified masked configurations, the labels were frozen and
hashed, and they were then reconciled with the construction records. All
ten final labels equal the construction intent. The labels are therefore
researcher-derived, like the development standard.

## External classification exercise

The separate [review application](../research_tools/independent_labelling/README.md)
collected observations and classifications from two external technical
reviewers. It is a React application with authenticated server endpoints,
consent text, versioned instrument content, append-only submissions and
integrity-checked exports. Its 20-case instrument contains masked
development policy material, not participant answers. The private mapping,
access records, receipts and actual responses are excluded from this
repository.

As reported in the dissertation, the reviewers agreed on 11/20 cases, with
Cohen's κ approximately 0.40. The nine disagreements were not adjudicated
and do not show which reviewer is right; they do not replace the reference
labels. This is supplementary technical validation. The recorded submission
deadline (25 October 2026, 23:59 EAT) and withdrawal cutoff (28 October
2026, 23:59 EAT) have passed. Because the responses are not in this
repository, it cannot show their final administrative status or support a
recomputation of the agreement figures.

## Benchmark and manual experiment

[`benchmarks/rq2`](../benchmarks/rq2/README.md) contains the common-encoding
graph-screening ablation and the curated primary evidence. The original
small-corpus timing CSV and its scaled budget are historical records.
Rebuilding summaries from raw records is separate from measuring execution
again.

[`manual_experiment`](../manual_experiment) preserves the original RQ4
single-practitioner records, and the [manual reference card](manual_repair_reference.md)
records the task instructions. At the time, a manual fix was judged
resolved when its target finding disappeared; a C reorder that revealed a
cross-domain conflict was not counted as a failure. Under the strict
no-new-finding criterion used for RQ3, 3/10 manual fixes succeed
([Accepted results](results-summary.md#rq4-manual-and-automated-effort)).
The durations are not controlled multi-practitioner productivity estimates.
No records from the external review are stored in that directory.
