# Verification and repair architecture

```mermaid
flowchart TD
    Cisco["Cisco extended ACL: first matching rule decides"] --> Parse["Parsers: reject unsupported filtering syntax"]
    AWS["AWS SG export: union of permits"] --> Parse
    Parse --> CPM["IPv4 Canonical Policy Model + materialised implicit denies"]
    CPM --> Graph["NetworkX candidate screening over policy relationships"]
    Graph --> SMT["Z3: effective deny regions and complete shadow queries"]
    SMT --> Verdict["Findings, witnesses, undecided queries and comparison coverage"]
    Verdict --> Repair["Selected finding: constrained cloud edit or ACL shadow repair"]
    Repair --> Certificate["Security-preservation check"]
    Certificate --> Reverify["Production re-verification: target, regressions and UNKNOWN"]
    Reverify --> Emit["Native Cisco / AWS artefact and parser round-trip check"]
    CPM -. "RQ2 ablation: enumerate unscreened obligations" .-> Baseline["Same Z3 encoding and effective-rule semantics"]
```

The arrows describe data and proof obligations. The graph represents policy
relationships, not physical network reachability. Cisco effective regions
exclude packets already decided by earlier rules. AWS permissions combine
without rule order. Category B identifies permit/explicit-deny disagreement,
Category C identifies an unreachable ACL rule, and Category D identifies
disagreement attributed to drift or the implicit deny within the comparison
contract. Category A is a pair classification for conclusive absence of a
finding within that contract.

The engine prefers B over D for the same cloud rule when both are confirmed.
This preserves the historical reporting convention and can suppress a D
identity; it does not remove secondary C findings. Undecided queries remain
visible even when another query confirms a finding. An empty finding list
establishes absence only when the relevant queries are conclusive, with
coverage reported separately.

Original RQ3 starts each repair from the original pair. Shadow repair can
expose an existing B disagreement while shrinking the effective permit set.
Its category-specific success therefore differs from a repaired pair with
no findings. The experimental precise-repair module has a separate contract
and is excluded from the original 77 attempts.

This diagram was checked against `parsers`, `graph_pass`, `smt_pass`,
`synth_pass`, `shadow_pass`, `reverify` and `emitters` for this release.
The older `architecture.png` is retained as a historical asset; this diagram
is the current account.
