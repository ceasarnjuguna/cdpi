# Supported policy scope and result interpretation

CDPI verifies the IPv4 CPM model of a hybrid boundary. It does not validate
live device deployment, routing, session state or arbitrary native syntax.
The symbolic protocol universe is TCP, UDP and generic ICMP; ANY ranges
over those modelled protocols, without proving arbitrary IP behaviour.
Unsupported native syntax raises `cdpi.parsers.UnsupportedPolicyError`
(a `ValueError`). Callers must report a parser/unsupported outcome and must
not substitute an empty policy or a conflict-free result.

Cisco extended ACLs support `any`, `host`, contiguous wildcards, TCP/UDP
destination `eq`, `range`, `lt` and `gt`, and generic `ip`/`icmp`. Positive
sequence numbers are ordered numerically; mixed/duplicate sequence numbers
are rejected. One ACL bound in both directions is rejected. Unbound ACLs
retain the existing ingress assumption. Remarks and terminal `log` or
`log-input` are non-filtering annotations, not logging-fidelity guarantees.
Multiple equality ports, source ports, `neq`, state/TCP-flag qualifiers,
ICMP type/code predicates, time ranges, object groups, standard and IPv6
ACLs are explicitly unsupported. VRF-aware ACL application and routing are
not modelled. Unknown trailing tokens are never dropped.
Orphaned/unindented filtering entries and empty or remark-only ACLs are
rejected. Deliberate non-empty deny-only ACLs retain their implicit deny.
An empty applied ACL is not equivalent to such a deny-only ACL; see
[Cisco's IOS XE ACL overview](https://www.cisco.com/c/en/us/td/docs/routers/ios/config/17-x/sec-vpn/b-security-vpn/m_sec-access-list-ov-0.html).

AWS supports IPv4 CIDR peers and SG peers with supplied IPv4 membership,
TCP/UDP names or protocol numbers 6/17 with valid port intervals, generic
ICMP (1, all types/codes), and all traffic (-1). Unknown protocols, IPv6,
unresolved SG peers, prefix lists and restricted ICMP type/code permissions
are rejected. Unknown local group membership retains the original widened
local identity and explicitly named on-premise estate assumption. A group
with empty permission lists is valid; a missing/empty group response is not
verification evidence.
Resolved SG references emit as static CIDRs; a successful round trip does
not preserve future dynamic membership changes.

`PairVerdict.conflict_present` is True for a confirmed finding, False for
conclusive absence, and None if no conflict is confirmed but queries remain
undecided. `verification_status` explicitly distinguishes `conflict`,
`conflict_free` and `inconclusive`. `verified_conflict_free` establishes
conclusive absence within the checked scope; a result can have both
confirmed findings and UNKNOWN.
These guarantees remain within the graph/SMT scope and estate assumptions:
results are exact for the supported construct subset, but no formal
soundness proof of the encoding was established.
Only cloud permits with a same-direction on-prem policy are compared.
`uncompared_cloud_permits` counts the others and `comparison_scope` is
`partial` when that count is nonzero. `verified_conflict_free` retains its
historical meaning of conclusive absence within the checked scope;
`fully_compared_conflict_free` additionally requires no unmatched permits.
Neither property establishes global device consistency. All development
pairs have an unmatched default egress permission. This coverage indicator
does not change their historical RQ1 dominant-category classifications.

Original RQ1 dominant-category detection scoring is retained: an unconfirmed
labelled conflict, including UNKNOWN, is a miss (FN). A negative-labelled
pair with unproved absence is INCONCLUSIVE, never TN. CSV output reports
verification status and inconclusive/unscored counts explicitly; thresholds
and confidence-interval formulas are unchanged.
The B/D synthesis runners retain unsupported repairs in their attempt
denominator and distinguish eligible findings, attempts and inconclusive
original evaluations. RQ4 manual-fix judgement also rejects undecided
post-repair verification. A category-specific success remains a target
result, not proof that every policy direction is consistent. Target
elimination, strict success and full-pair conflict-freedom are defined in
[Accepted results](results-summary.md#terms-used-throughout).

Legacy B/D repair returns `unsupported` with a reason when its chosen edit
would narrow all-traffic or ICMP ports, which the CPM cannot represent.
Valid full removals and source-only generic ICMP edits remain supported.
Always reverify a candidate: individual target resolution is not complete
pair consistency. Historical C success restores/removes its target shadow
and reports separately revealed B/D disagreements. The optional precision
component and its comprehensive contract are separate from the original
77-attempt RQ3 evaluation.

The in-repository scaled timing harness is historical and superseded for
final RQ2. The accepted comparison used an externally frozen benchmark,
now curated under [benchmarks/rq2](../benchmarks/rq2/README.md). Written
rules are counted independently per domain, with equivalent shared encoding
contexts and native-read/parse/verification timing. The approved threshold
is strictly below five seconds through 100 written rules per domain; the
old scaled budget cannot establish that objective. The accepted primary
study covers 25, 50, 75 and 100 rules, not exploratory 150/200-rule cases.
New performance execution requires a separately authorised campaign.
