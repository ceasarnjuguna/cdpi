# Accepted primary protocol

The historical execution plan in `results/execution-plan.json` is the
record of the completed experiment. Publication protocols have execution
disabled. The following settings were not changed by consolidation.

| Setting | Primary study |
|---|---|
| Workloads | 4 sizes × 2 densities × 4 scenarios × 3 seeds = 96 |
| Written rules per domain | 25, 50, 75, 100; materialised implicit denies excluded |
| Seeds | 6892, 19019, 42005 |
| Architectures | `two_pass`, unscreened `smt_only` |
| Repetitions | One warm-up and ten timed executions per architecture/case |
| Total | 192 warm-ups + 1,920 timed executions = 2,112 |
| Order | Seed 51019 workload shuffle; alternating AB/BA; serial |
| Deadline | 120 s per independent process; 14,400 s overall |
| Primary boundary | Native input reads + parsing + complete verification |
| Secondary boundary | Verification only; graph/enumeration/SMT diagnostics separate |
| Objective | Every timed run strictly below 5 s through 100 written rules/domain, with conclusive correct outcomes |
| Comparison | Full reported finding identities, B-over-D preference retained, witnesses checked |
| Failure retention | UNKNOWN, timeout, error, mismatch, missing and incomplete records retained |
| Censoring | No exact verification latency imputed from a process deadline; no planned-sample median from survivors only |

Both architectures construct a fresh shared production `EncodingContext`
per verification. The baseline enumerates relevant obligations before
querying Z3, without using graph candidates or graph screening predicates.
Post-query shadow provenance normalisation preserves the same reporting
contract; it does not remove obligations. Expected scenario annotations
are used after verification to check the outcome, not to drive the engine.

The workload generator creates IPv4/TCP ingress configurations. Sparse
cases separate source subnets and singleton ports; dense cases share a
source subnet and shifted overlapping port intervals with reachable tails.
Scenario construction controls clean, boundary, shadow and drift behaviour.
The AWS export is synthetic and contains no live account credentials.

The accepted hardware was an Apple M5 MacBook Air with 16 GB memory,
Python 3.13.16 and Z3 4.16.0. All execution records are included, not just
successful measured runs. The absence of failures is an observed result,
not a filter. Statistical interpretation is per-workload median/min/max and
the raw values; ten repetitions do not support a high-percentile latency
claim for a general deployment population.
