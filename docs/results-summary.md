# Accepted results and how to read them

These are the accepted recorded outcomes. The RQ2 benchmark and the held-out
pass ran on the evaluated core, commit
[`b310a25`](https://github.com/ceasarnjuguna/cdpi/commit/b310a2548d90157210fafd2f79aaefcf51c18910),
and the July 2026 RQ1 and RQ3 development records reproduce on it field for
field. RQ4 timings are July 2026 records from an earlier revision and were
not re-measured. Nothing was re-run for this documentation. Every
development figure below can be recomputed from committed records with
[`tools/verify_recorded_evidence.py`](../tools/verify_recorded_evidence.py);
held-out figures come from records that are not in this repository (see
[DATA_AVAILABILITY.md](../DATA_AVAILABILITY.md)).

**Overall result.** Three of four predefined numerical objectives were met
within the tested scope. Strict synthesis success remained below the
original 80% objective in both the development and the held-out evaluations.

| Research question and objective | Development (90 pairs) | Held-out (10 pairs, single pass) | Objective met? |
|---|---|---|---|
| RQ1 detection: F1 ≥ 0.90 | F1 = 1.000 | F1 = 1.000 | Yes, against the bounded reference described below |
| RQ2 scalability: under 5 s through 100 written rules per domain | 960/960 measured two-pass runs under 5 s; maximum 2.636803 s | Not applied | Yes, on one host with synthetic IPv4/TCP policies |
| RQ3 synthesis: strict success ≥ 80% | 55/77 = 71.4% | 6/9 = 66.7% | **No** |
| RQ4 effort: ≥ 50% time reduction | 99.87% total elapsed-time reduction | Not applied | Yes, for tool execution time against the researcher's manual edit time |

## Terms used throughout

Pair scoring, individual findings and repair attempts have different
denominators. These terms are kept distinct in every document.

- **Target eliminated.** The finding selected for repair is absent when the
  repaired pair is verified again, and that verification is conclusive.
  The historical `resolved` column in the runner CSVs records this.
- **Strict success** (the proposal's three conditions, all required):
  1. a full-policy artefact was emitted and passed CDPI's internal
     parse-back round trip;
  2. the target was eliminated;
  3. the repaired pair has no finding that was absent from the original
     verdict, on conclusive re-verification. For Category C repairs this
     includes a B or D finding that the repair reveals.
- **Full-pair conflict-free.** The repaired pair has no finding at all
  within the compared (ingress) scope. This is stricter than strict
  success, because findings that already existed elsewhere in the pair
  also count.
- **Dominant-category pair scoring (RQ1).** A pair labelled with a conflict
  is a true positive when its labelled category is among the categories the
  engine reports (`cdpi.eval.harness.score_pair`). A clean pair is a false
  positive if any conflict is reported. Additional categories are recorded,
  not penalised, so precision reflects false alarms on clean pairs only.

## RQ1: conflict detection

| | Development | Held-out |
|---|---|---|
| Pairs (A/B/C/D) | 90 (23/23/22/22) | 10 (2/2/3/3) |
| TP / FP / FN / TN | 67 / 0 / 0 / 23 | 8 / 0 / 0 / 2 |
| Precision and recall (95% Clopper–Pearson) | 67/67 each (94.6–100%) | 8/8 each (63.1–100%) |
| F1 (point estimate) | 1.000 | 1.000 |
| Individual findings | 87 (33 B, 32 C, 22 D), including 10 secondary C findings on B pairs | 9 dominant findings plus 1 secondary C finding |
| Verification | All conclusive; 0 UNKNOWN | All conclusive; 0 UNKNOWN |

The held-out pass ran once, on 5 November 2026, under protocol
CDPI-HELDOUT-FINAL-1 version 1.1, which was registered internally by hash
before execution. It cannot be repeated for tuning. No exact interval is
claimed for F1.

The reference standard is researcher-derived. Final reference labels equal
the generator's construction intent in all 90 development pairs and all 10
held-out pairs. Early development labelling records predate the corrected
masking procedure, so blanket blindness is not claimed. The held-out pairs
came from the same synthetic generator. RQ1 therefore shows agreement with
the corpus design, not accuracy on independently sourced configurations.

## RQ2: scalability

96 workloads (25, 50, 75 and 100 written rules per domain; sparse and dense;
clean, boundary, shadow and drift scenarios; three seeds) produced 2,112
executions: 192 warm-ups and 1,920 measured runs. All 960 measured two-pass
runs completed successfully below five seconds; the maximum was 2.636803 s
(SMT-only maximum 2.918878 s). Two-pass had the lower workload median in 69
workloads and SMT-only in 27, so no general speed advantage is claimed.
All 1,056 paired comparisons, including warm-ups, matched their finding
identities.

The comparator is a common-encoding ablation: it removes graph screening but
shares CDPI's parsers, symbolic encoding and effective-rule semantics. It is
not an independent verifier. Measurements come from one Apple M5 host and
synthetic IPv4/TCP ingress policies. Details: [benchmarks/rq2](../benchmarks/rq2/README.md).

## RQ3: repair synthesis

Each attempt started from the original pair and applied one repair. B and D
repairs edit only the AWS Security Group (a cloud-side tightening chosen by
Z3 Optimize). C repairs edit only the Cisco ACL (a deterministic reorder or
removal with a no-permit-growth certificate). No repair edits both domains,
and no repaired policy was deployed.

| Development | B | C | D | Total |
|---|---|---|---|---|
| Attempts | 33 | 22 | 22 | 77 |
| Target eliminated | 33 | 22 | 22 | 77/77 |
| **Strict success** | 33 | **0** | 22 | **55/77 = 71.4%** (95% CI 60.0–81.2%) |
| Full-pair conflict-free | 13 | 0 | 22 | 35/77 = 45.5% (34.1–57.2%) |

- All 22 C repairs were reorders, and each made the moved deny effective,
  which then contradicted a cloud permit: one new B finding per repair.
- Ten selected B repairs duplicated another repair's effective change in the
  same pair. Counting distinct repairs gives **45/67 = 67.2%** (54.6–78.2%).
- Over all 87 detected findings, including the 10 secondary C findings that
  the historical procedure did not attempt, strict success is 55/87 = 63.2%
  (52.2–73.3%).
- Post-repair verification issued 626 solver queries (44 SAT, 582 UNSAT,
  0 UNKNOWN).

| Held-out | Dominant findings (primary) | All detected findings |
|---|---|---|
| Attempts | 9 | 10 |
| Target eliminated | 9/9 | 10/10 |
| **Strict success** | **6/9 = 66.7%** (29.9–92.5%) | 7/10 = 70.0% (34.8–93.3%) |
| Full-pair conflict-free | 4/9 = 44.4% (13.7–78.8%) | 4/10 |

The three held-out C repairs each introduced a new B finding, as in
development. The one secondary C repair passed. One held-out B repair
duplicated another's effective change; counting distinct dominant repairs
gives 5/8 (24.5–91.5%).

**Why Category C fails.** The generator builds every C pair with a broad
permit for TCP ports 1–1024 at ACL line 0, a later deny that it shadows, and
a Security Group rule that mirrors the broad permit. Reordering the deny
above the permit necessarily creates a permit/deny disagreement with the
mirrored cloud rule. The 0% C strict rate is therefore a consequence of the
corpus construction and the single-edit reorder policy, not an independent
estimate of how often C repairs fail.

## RQ4: manual and automated effort

Ten development cases (4 B, 3 C, 3 D) were performed by one practitioner,
the researcher.

| Measure | Value |
|---|---|
| Median manual time per case | 113.22 s |
| Median CDPI execution time per case | 0.1707 s |
| Total elapsed-time reduction | 99.87% (1,266.2 s manual against 1.66 s tool) |
| Median per-case reduction | 99.88% |
| Manual edits that eliminated their target | 6/10 |
| Manual edits meeting the strict no-new-finding criterion | **3/10** |
| Manual diagnoses matching the reference category | 7/10 |
| Strict manual repair with a correct diagnosis | **2/10** |

The three manual C reorders each revealed a cross-domain conflict, as the
tool's own C repairs did. One manual B fix edited the ACL and was rejected
because the repair rules allow B/D edits on the cloud side only. The two
workflows differ: manual time covers reading, diagnosis and writing an edit;
tool time covers parse, verification, synthesis, re-verification and
emission only. No review, application or deployment time was measured, and
the result is not a multi-practitioner productivity estimate.

## Supplementary external classification exercise

Two external technical reviewers classified 20 masked development cases with
the [review instrument](../research_tools/independent_labelling/README.md).
As reported in the dissertation, they agreed on 11/20 cases (Cohen's κ
approximately 0.40). The nine disagreements were not adjudicated. This is
supplementary technical validation, not a replacement reference standard.
The responses and mapping are not in this repository, so these figures
cannot be recomputed from it.

## What the evaluation does not establish

- **Vendor behaviour.** Repaired policies were not deployed, and their
  behaviour on Cisco IOS or AWS was not independently verified. Emitted
  full-policy artefacts pass an internal round trip; the 55 AWS
  revoke/authorise deltas have no internal round trip (a separate check
  applied them successfully to the original exports).
- **Soundness.** Results are exact within the supported construct subset
  and the scoped address estate ([policy scope](supported_policy_scope.md)).
  No formal soundness proof was established.
- **Out of scope.** VRF-aware analysis, IPv6, NACLs, routing and session
  state are not modelled.
- **Generalisation.** All evaluation data are synthetic and come from one
  generator; the held-out pairs are a limited check on development-time
  refinement, not a population estimate.
- **Optional precise repair.** [`synth/precise.py`](experimental_precise_repair.md)
  was added after the evaluation (commit `a83e059`), is absent from
  `b310a25` and is not part of any result above.
