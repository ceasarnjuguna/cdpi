# Labelling Rubric RUBRIC-v1.0

> **Status: approved for this study.** The researcher froze this rubric for the study on 2026-10-22. It supersedes RUBRIC-v0.2: the category definitions and the comparison model are unchanged. v1.0 adds one clarification (§4) and defines how suspected categories are recorded (§6).

Version identifier: `RUBRIC-v1.0`. Every exported response file records this identifier and a hash of this text.

## 1. Scope and comparison model

- Each case contains one Cisco IOS extended access list (ACL), applied **inbound** on an on-premises boundary interface, and one AWS Security Group (SG) whose ingress rules filter traffic to cloud workloads in the **protected subnet** shown under Network context. Every ACL entry in these cases targets that protected subnet.
- **Comparison model.** For any single packet addressed to the protected subnet (protocol, source address, destination address, destination port), compare the decision the ACL would make with the decision the SG would make. The configurations do not show the physical network path. Do not try to infer whether a given source would actually cross the boundary router. Compare the two policies' decisions for the same packet.
- **In scope:** inbound traffic to the protected subnet, i.e. ACL entries and SG **ingress** rules. **Out of scope:** SG egress rules, return traffic and stateful behaviour.
- Hostnames, ACL names, group names and descriptions have been replaced with neutral text and carry no meaning.
- A case may contain no finding, one finding, or several. Do not assume any category is more or less common than another.

## 2. Effective-decision semantics

**Cisco ACL (ordered, first match).** Entries are evaluated top to bottom. The first entry whose protocol, source, destination and port all match the packet decides the outcome (`permit` or `deny`), and later entries are not consulted. If no entry matches, the packet is denied by the **implicit deny**. The implicit deny is **not written in the configuration**; the app shows it as a separate line labelled `R-implicit`.

**AWS Security Group (unordered permit list).** An SG contains only permit rules. A packet is allowed if **any** ingress rule matches it, and rule order has no meaning. If no rule matches, the packet is denied implicitly. This is shown as `S-implicit` and is also not a written rule. An SG cannot express an explicit deny.

The **effective** decision is what actually happens to a packet. An ACL entry that is never reached has no effect on any packet.

## 3. Step 1 — record factual observations (required before any category)

The app unlocks the category questions only after O1–O4 are answered.

| Code | Observation | What to record |
| --- | --- | --- |
| O1 | Cloud permits, on-prem denies | Is there at least one in-scope packet that the SG permits but whose effective ACL decision is deny? If yes, record the ACL mechanism: **explicit** (the first matching entry is a written `deny`), **implicit** (no ACL entry matches), or both (for different packets). |
| O2 | On-prem permits, cloud denies (reverse direction) | Is there at least one in-scope packet whose effective ACL decision is permit but which no SG rule permits? |
| O3 | Unreachable entry, **opposite** action | Is any ACL entry unreachable such that earlier entries with the **opposite** action decide its traffic (e.g. a `deny` never reached because earlier `permit` entries match every packet it would match)? Record the unreachable entry and the covering entries. |
| O4 | Unreachable entry, **same** action (redundancy) | Is any ACL entry unreachable such that earlier entries with the **same** action decide all of its traffic? Record the redundant entry and the covering entries. |
| O5 | Relevant rules | The ACL entries (`R1`…, `R-implicit`) and SG rules (`S1`…, `S-implicit`) that support your findings. |
| O6 | Affected traffic (optional) | A short description, e.g. "tcp/5432 from 0.0.0.0/0". |

Notes:

- An entry is **unreachable** only if earlier entries, alone or together, match **every** packet it would match. Partial overlap is not enough.
- If the earlier entries covering an unreachable entry include any with the opposite action that decide some of its packets, record it under **O3**. Record it under **O4** only if all of its packets are decided by same-action entries.
- Rule order has no meaning in an SG, so SG rules are never unreachable.
- Answer **Unsure** when you cannot decide, and explain why.

## 4. Step 2 — categories (operational definitions)

| Code | Name | Definition | Usual observation signature |
| --- | --- | --- | --- |
| A | No B, C or D finding | None of the B, C or D definitions is met. | O1 = No, O3 = No (O2 and O4 may be Yes; see below) |
| B | Explicit permit/deny disagreement | The SG permits a packet whose first matching ACL entry is a written `deny`. | O1 = Yes, explicit mechanism |
| C | Intra-ACL opposing-action shadow | An ACL entry is unreachable, and earlier entries with the opposite action decide its traffic. | O3 = Yes |
| D | Cloud-permitted traffic denied by the ACL implicit deny | The SG permits a packet that **no** ACL entry matches, so the ACL implicit deny applies. Typical forms: the SG permits a service, port range or source range that the ACL does not cover at all, or covers only more narrowly. | O1 = Yes, implicit mechanism |
| CD | Cannot determine | You cannot reach a defensible decision from the material provided (§6). | — |

**Observations recorded separately (not categories in this rubric).** The following are recorded for later methodological review and do **not** by themselves determine B, C or D:

- **O2: reverse-direction disagreement.** The ACL permits traffic that no SG rule permits.
- **O4: same-action redundancy.** An entry is unreachable, but the covering entries have the same action.

If these are your only findings, the primary category is **A**, with O2 and/or O4 recorded as Yes.

Clarifications:

- **An unreachable `deny` is not effective.** If an ACL `deny` is unreachable because an earlier `permit` decides its traffic, and the SG permits the same traffic, the effective decisions agree. Record O3 (category C), not B.
- **An unreachable `permit` behind a written `deny`.** If an ACL `permit` is unreachable because an earlier written `deny` decides its traffic, and the SG permits that traffic, the effective ACL decision for those packets is the written deny. Both B (O1 = Yes, explicit) and C (O3 = Yes) are met. Under §5, B is the primary category and C is additional.

## 5. Recording several findings

- **Primary category.** If more than one of B, C and D applies, use this precedence: **B, then D, then C**. The app checks that your primary category comes first in this order among the categories you selected.
- **Additional categories.** Tick every other category among B, C and D whose definition is also met. They are recorded and analysed separately from the primary category.
- **A is exclusive.** A cannot be combined with additional categories.
- Your observations should support every category you select.

## 6. When to choose Cannot determine

Choose Cannot determine when:

- the configuration uses syntax or constructs you cannot interpret with reasonable confidence;
- the case appears incomplete, corrupted or internally inconsistent;
- the comparison model in §1 does not seem applicable to the case; or
- after careful analysis you remain genuinely unable to decide between categories.

Do **not** choose it merely because you are not fully certain. Choose your best category and give a lower confidence rating instead. When you choose Cannot determine, explain what prevents a decision and what information would resolve it. You may still tick categories you suspect apply. With Cannot determine these are recorded as **suspected** findings and analysed separately from categories whose definition you judged to be met.

## 7. Confidence scale

| Value | Meaning |
| --- | --- |
| 1 | Very low: mostly a guess |
| 2 | Low: plausible, but I may have missed something |
| 3 | Moderate: reasonably sure |
| 4 | High: checked carefully |
| 5 | Very high: certain |
