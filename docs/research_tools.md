# Research tools and evidence boundaries

[`scripts/label_corpus.py`](../scripts/label_corpus.py) implements the
original researcher procedure. Its first stage presents development pairs
in a seeded order with identifiers and descriptions masked; reconciliation
then compares the classification with the recorded intent. It writes label
records. Early records predate the corrected masking, and one known case
was previously seen unmasked. The resulting reconciled standard is useful
for internal evaluation but does not supply fully independent validation.
No change to this procedure or its records was needed for consolidation.

The separate [independent-review application](../research_tools/independent_labelling/README.md)
collects technical reviewers' observations and classifications. It is a
React application with authenticated server endpoints, consent text,
versioned instrument content, append-only submissions and integrity-checked
exports. Its anonymous 20-case instrument contains development policy
material, not participant answers. The private mapping, access records,
receipts and actual responses are excluded from this repository.

Reviewer-to-reviewer agreement was 11/20, with Cohen's kappa approximately
0.40. These are supplementary inter-rater reliability observations. The
nine disagreements remain unadjudicated and do not establish which
reviewer is incorrect or replace the original reference classifications.
As at 25 October 2026, the recorded submission deadline and withdrawal
window still govern final administrative status. No finalisation of those
conditions is asserted here.

[`benchmarks/rq2`](../benchmarks/rq2/README.md) contains the common-encoding
graph-screening ablation and curated primary evidence. The original
small-corpus timing CSV and scaled budget remain historical records.
Rebuilding summaries from raw records is separate from measuring execution
again. The release does not run a new performance campaign.

[`manual_experiment`](../manual_experiment) preserves the original RQ4
single-practitioner records. Their workflow boundaries differ from automated
execution. The [manual reference card](manual_repair_reference.md) records
the task instructions; those durations are not controlled multi-operator
productivity estimates. No participant records from the external reviewer
study are added to that directory.
