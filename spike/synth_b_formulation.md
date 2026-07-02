# O3 synthesis spike: repair formulation (for review)

Work-plan activity O3 (de-risking pass). This note states the synthesis
formulation used by the spike, per conflict category, so each can be
reviewed before the reverse (CPM to Cisco / CPM to AWS-JSON) emitters are
built. Development corpus only; the held-out set is untouched.

Status:
* **Category B** (permit/deny boundary) - `synth_pass.synthesise_b_repair`.
  **Reviewed and signed off.**
* **Category D** (drift) - `synth_pass.synthesise_d_repair`.
  **Reviewed and signed off (2026-07-02).**
* **Category C** (shadow) - `shadow_pass.synthesise_c_repair`.
  **Reviewed and signed off (2026-07-02), including the "resolved"
  definition** (reorder to restore the masked control, report revealed
  latent conflicts separately, never delete an operator's security
  control).
* **Reverse emitters** - `emitters.py`. Built after that sign-off; see the
  Reverse emitters section at the end of this note.

B and D share one MaxSMT tightening core over Z3 Optimize; C is an ordering
repair certified by a Z3 validity check. Every repair is checked by
re-running the existing verification engine on the patched model
(`src/cdpi/synth/reverify.py`); there is no parallel checker.

The spike generalises the single hand-built scenario in
`spike/maxsmt_spike.py` to the CPM rules of a pair the verification engine
actually flags.

## What a Category B conflict is

The on-prem Cisco ACL carries an explicit `deny` (first-match-wins,
ordered) that a cloud Security-Group `permit` (unordered, most-permissive
union, allow-only) contradicts: the cloud admits packets the on-prem
boundary intends to block. The verification engine reports it as a finding
`(cloud_permit_ref, onprem_deny_ref)` with a witness packet.

## Repair direction (security-preserving, non-negotiable)

The **on-prem ACL is the authoritative, more-restrictive domain**: its
explicit `deny` is the security intent. A Category B conflict is the cloud
side being too permissive. Therefore the repair **always tightens the
cloud side and never loosens the on-prem side**. Resolving a conflict by
deleting or weakening the on-prem deny would "fix" it by granting the very
access the stricter domain set out to block, which is forbidden.

This is enforced two ways, both hard:

1. **Structurally** - the on-prem rules are never decision variables. The
   optimiser cannot alter them, so the stricter side can never be loosened.
2. **By constraint** - every kept cloud permit may only be **narrowed**,
   never widened (hard constraint H1 below). Its repaired packet space is a
   subset of its original. Removal is the strongest tightening.

## Deny-intent region

The box of the deciding explicit on-prem `deny` rule: its source and
destination CIDR sets, its protocol, and its closed port interval
`[deny_lo, deny_hi]`. "**The target conflict is absent**" is defined as: no
kept cloud permit's packet space intersects this box.

## Mutable rule set (no collateral change)

The only mutable rules are the cloud **PERMIT**s of the conflict's
direction whose space reaches the deny-intent box - the named offender plus
any sibling permit in the same group that also reaches the box. Every other
rule (unrelated cloud permits, and the materialised implicit denies that
the engine depends on) is copied **verbatim** into the repaired policy, so
no allow/deny relationship outside the conflict is disturbed. This is the
hard "preserve unrelated traffic" requirement, satisfied by construction.

## Encoding (Z3 Optimize; variation-variable / minimal-change)

Decision variables per mutable rule *i* (after the Koelbl and Backes
*TarTar* repair style, one variation variable per mutable CPM field):

| variable          | type | meaning                                   |
|-------------------|------|-------------------------------------------|
| `keep_i`          | Bool | rule retained at all (False = removed)    |
| `lo_i`, `hi_i`    | Int  | repaired closed **port range**            |
| `restrict_i`      | Bool | **source identity** narrowed off the deny source |

The other CPM fields are not mutated in this spike: `domain` and
`direction` are structural; `action` cannot flip because SGs are allow-only
(the only "action" move is removal, modelled by `keep_i`); `destination`
and `protocol` narrowing are deferred to the generalisation pass (see
limitations).

**Hard constraints**

- **H1 narrowing-only (security-preserving):**
  `keep_i -> (orig_lo <= lo_i <= hi_i <= orig_hi)`, and `restrict_i` only
  ever drops source blocks. No cloud permit is ever widened.
- **H2 conflict-absent / safety:** `keep_i -> (port-disjoint_i OR
  restrict_i)`, where `port-disjoint_i = (hi_i < deny_lo) OR (lo_i >
  deny_hi)`. A kept rule must be disjoint from the deny box in at least one
  mutable dimension. Over all mutable rules this is exactly "no kept permit
  reaches the deny-intent region", i.e. the target conflict is absent.
- `restrict_i` is pinned false when the source cannot be narrowed away from
  the deny source while staying non-empty (the common B shape, where the
  deny source is `0.0.0.0/0` / "any"): then the only tightenings are port
  narrowing or removal.

**Soft constraints (lexicographic, so the optimiser minimises the
corrective edit set)**

1. `keep_i`                       - prefer retaining every rule (weight 100)
2. `(lo_i, hi_i)` unchanged       - prefer not touching the port range (10)
3. `not restrict_i`               - prefer not touching the source (10)

then a final objective **maximise total retained port width**, so a kept
rule is narrowed as little as legally possible (least incidental loss of
unrelated traffic within that rule).

The lexicographic priority makes **removal the last resort**: a rule is
dropped only when no narrowing can make it safe, and narrowing is preferred
to removal whenever it is feasible.

The solver runs under the fixed **60-second** budget (CLAUDE.md constraint
5); a timed-out optimise returns `unknown` and is reported, never guessed.

## Apply-and-reverify (regression check, reusing the engine)

`reverify` patches the offending cloud policy with the synthesised edits
and feeds it straight back through `cdpi.engine.verify_policies` - the same
graph pass and SMT pass that flagged the conflict. There is **no parallel
checker**. A repair counts as **resolved** only when both hold:

- the **target conflict is gone** - no cross-domain finding decided by the
  same on-prem deny rule survives; and
- **no new conflict is introduced** - the patched verdict's findings are a
  subset of the original's.

Findings are keyed by `(category, on-prem rule ref)`. The on-prem side is
never touched by a cloud repair, so this key is stable even when a narrowed
cloud rule's own provenance string changes; keying on the cloud ref would
misread a still-present conflict as "gone" the moment narrowing renames the
rule.

**Failure taxonomy** (four types, proposal RQ3): `parser` (the pair failed
to parse / load), `semantic` (the formulation admitted no repair, or the
finding's rules could not be located), `regression` (a repair was
synthesised and applied but the re-verification still fails), `timeout`
(the optimise exhausted the 60-second budget).

## Spike result on the development corpus

Run: `python scripts/synth_spike_b.py` (development partition only; output
`results/synth_b_spike.csv`).

- 23 development Category B pairs, **33** Category B findings (10 pairs
  carry more than one B finding).
- **33 / 33 resolved (100%)**, against the RQ3 target of >= 80%. No
  parser, semantic, regression, or timeout failures.
- Solver time per repair: ~1.3-2.1 ms (median ~1.8 ms), far inside the
  60-second budget.
- Every corpus repair was a **removal**: in this corpus the offending cloud
  permit's only service is exactly the denied one and its source is "any",
  so neither port narrowing nor source restriction can make it safe and the
  minimal tightening is to drop the rule. The narrowing and
  source-restriction levers are exercised and validated on constructed
  fixtures in `tests/test_o3_synth.py`, and matter for the generalisation
  pass.

## Known limitations (to address in / before generalisation)

1. **Single-interval port narrowing.** A kept rule's port range is one
   interval, so when a denied port sits strictly *inside* a kept rule's
   range, narrowing must drop one side and incidentally loses some
   unrelated traffic (mitigated, not eliminated, by the maximise-width
   objective). Interval **splitting** into up to two sub-ranges would let
   the repair preserve unrelated traffic exactly; deferred so the splitting
   choice can be reviewed.
2. **Source narrowing is block-granular.** A cloud source block that merely
   overlaps the deny source is dropped whole rather than subtracted, which
   over-tightens. Sound (never widens) but not minimal.
3. **Destination and protocol are not yet repair dimensions.** Not needed
   for the corpus B class, where conflicts are port/source-keyed.
4. **Per-finding repair.** Each B finding is repaired independently; a pair
   with several B findings on one deny is handled, but a cross-group
   interaction study is left to the engine pass.

---

# Category D (drift)

## What a Category D conflict is

A cloud permit reaches a region the on-prem policy does not permit at all,
so the on-prem MATERIALISED IMPLICIT (default) deny decides it rather than
an explicit deny. The engine reports it as `(cloud_permit_ref,
implicit_deny_ref)` with a witness. Two shapes occur in the corpus:

* **drift_service** - the ACL no longer permits the service at all (the rule
  was removed on-prem); the cloud still allows it.
* **drift_cidr** - the ACL permits the service from a narrower source CIDR
  than the cloud does; the witness source lies in the cloud's excess.

## Repair semantics and encoding

D is the same security-preserving idea as B - tighten the over-permissive
cloud side to match the on-prem intent, never loosen the ACL - so it reuses
the **same MaxSMT tightening core** with two category-specific inputs:

* **Source lever (load-bearing for D).** The legal narrowed source for the
  drifting permit is its source **intersected with the union of the sources
  of the on-prem permits that match its service** (same direction, protocol,
  overlapping ports and destination). For drift_cidr this is the ACL's
  narrower CIDR (e.g. the cloud's `/24` becomes the ACL's `/25`). For
  drift_service no on-prem permit matches, the intersection is empty, and
  the only tightening left is removal.
* **Forbidden port interval = the permit's own range.** Port narrowing
  therefore cannot escape it, which encodes the fact that D is resolved by
  restricting the source (drift_cidr) or removing the rule (drift_service),
  not by touching ports.

Hard, soft, and the security-preserving guarantee are exactly as for B
(narrowing-only, on-prem never a variable). **"Resolved"** is the same
cross-domain criterion as B and uses the same `reverify`: the target finding
(keyed by the on-prem implicit-deny ref, which a cloud repair never changes)
is gone and no new conflict is introduced. The estate-scoping the SMT pass
already applies (a widened cloud local side is scoped to the ACL's named
address space) means a source narrowed to the ACL's CIDR fully discharges
the drift within the evaluated space.

## Spike result on the development corpus

`python scripts/synth_spike_d.py` (development partition only; output
`results/synth_d_spike.csv`).

- 22 development Category D pairs, **22** findings, **22 / 22 resolved
  (100%)**, against the RQ3 target of >= 80%. No failures.
- **12 removals** (drift_service) and **10 source narrowings** (drift_cidr,
  `/24` -> `/25`). The source-restriction lever, infeasible for B, is the
  primary D repair.
- Solver time per repair ~1.3-1.8 ms (median ~1.4 ms).

## Category D limitations

The block-granular source narrowing and single-interval port limitations
from Category B carry over. D additionally assumes the matching on-prem
permits' ports cover the cloud permit's ports (true in the corpus, where
services are single-port); a service whose cloud port range exceeds the
ACL's would need the port lever re-enabled alongside the source lever.

---

# Category C (shadow)

## What a Category C defect is, and why repair differs

A shadow is **not** a cross-domain conflict; it is an intra-ACL ordering
defect - a rule made unreachable by earlier rules under first-match-wins.
There is **no cross-domain witness**. So "repair" means fixing the
unreachable rule within the ordered ACL, and "resolved" needs its own
definition (below).

In the corpus every shadowed rule is a **DENY masked by an earlier broad
PERMIT** (e.g. `permit tcp 1-1024` shadows a later `deny tcp eq 143`): an
exception the operator wrote but placed too late.

## Repair move (deterministic), then Z3-certified

* **DENY masked by a PERMIT** -> **REORDER**: move the deny to immediately
  before its earliest covering rule so it fires. Making a deny fire can only
  remove permits, never add them.
* **DENY whose covers are all DENY** (redundant/duplicate) -> **REMOVE**
  (reordering a duplicate would merely shadow the other copy).
* **PERMIT** (masked by a deny, or redundant) -> **REMOVE**: reordering a
  masked permit to fire would permit traffic the original effectively
  denied, which the security rule forbids; removal preserves the original
  effective policy exactly.

A reorder renumbers every rule so the parser invariant `order == list
position` (relied on by both engine passes) is preserved.

## Security-preserving rule (certified, not assumed)

The repair must never permit traffic the original ACL effectively denied.
Z3 certifies this for the chosen move: it checks that **the patched ACL's
effective permit set is a subset of the original's** - i.e. there is no
packet the patched ACL permits that the original denied - reusing the
engine's first-match permit encoding (`smt_pass._effective_permit`). A move
that fails is rejected. This is the witness-free analogue of B/D's
"tightening, never loosening" and is what the C tightening test asserts.

## What "resolved" means for a shadow (REVIEW POINT)

A shadow finding is **resolved** when, after the repair and re-verification
of the patched ACL (`reverify.reverify_shadow`):

1. **the subject is no longer shadowed** (it is reachable, or removed);
2. **no new shadow is introduced**; and
3. **the security invariant holds** (the certified permit-set subset above).

A deliberate decision, flagged for your review: making a masked deny fire
can **expose a latent cross-domain conflict that the shadow was hiding**. In
the corpus the cloud permits the shadowed port via its broad `1-1024` range,
so once the on-prem deny becomes active the cloud is permitting a now-denied
port - a Category B conflict that the dead deny had been masking. The spike
treats this as **resolved** (the shadow defect is correctly and securely
fixed) and **reports the revealed conflict separately** rather than counting
it as a resolution failure, because:

* the revealed conflict was always latent - the cloud always over-permitted;
  the shadow merely hid the on-prem intent to deny;
* the repair is provably security-preserving (permits only shrink); and
* the revealed B is then a Category B repair problem (a separate finding),
  cleanly separating the two defects.

The alternative - **removing** the masked deny so nothing is revealed -
would keep the port permitted and thereby **silently discard an operator's
security control**, which for a security tool is the more dangerous default.
The spike therefore reorders (honours intent) and surfaces the consequence.
**If you would rather "resolved" require no revealed conflict (or prefer
removal here), this is the place to say so.**

## Spike result on the development corpus

`python scripts/synth_spike_c.py` (development partition only; output
`results/synth_c_spike.csv`).

- 22 development Category C pairs, **22** findings, **22 / 22 resolved
  (100%)** by reorder; the security invariant held for all; no new shadows.
- **All 22 reorders revealed a latent Category B** conflict (the cloud
  permits the shadowed port via `1-1024`), reported alongside the
  resolution. This is the expected consequence of honouring the masked deny.
- Solver time per security check ~0.25-0.48 ms (median ~0.3 ms).

## Category C limitations

Move selection is deterministic (not a MaxSMT search over orderings); the
solver certifies security and the oracle confirms resolution. A shadow with
a partially-overlapping cover (only part of the subject's space masked) is
out of the corpus shape and would need the reachability target generalised
beyond "move before earliest cover".

---

# Decision requested

Category B is already signed off. For this increment, please confirm:

1. **Category D** - the source-intersection lever and the "tighten cloud to
   the ACL's CIDR, else remove" semantics.
2. **Category C** - the repair moves (reorder masked deny / remove
   otherwise), the certified permit-set-subset security rule, and
   **especially the "resolved" definition**: that a secure reorder which
   exposes a previously-masked cross-domain conflict counts as resolved with
   the revealed conflict reported separately (vs. requiring no revealed
   conflict / preferring removal).

**Resolution (2026-07-02): both confirmed by the researcher.** The Category
C "resolved" definition is approved as stated (reorder to restore the
masked control, report revealed latent conflicts separately, never delete
an operator's security control), as is Category D. The reverse emitters
below were built on that basis.

---

# Reverse emitters (post-review increment)

`src/cdpi/synth/emitters.py`, the final O3 spike component: translation of
a synthesised corrective rule set from CPM form back into
operator-applicable native syntax.

## What is emitted

* **Cisco (`emit_cisco_acl`)** - a repaired on-prem policy as a **full
  replacement IOS extended ACL** plus its `ip access-group` binding, in
  exactly the grammar the O1 parser accepts: CIDRs back to wildcard masks
  (with the `host` and `any` special forms), ports back to `eq`/`range`,
  rule order preserved verbatim. The materialised implicit deny is never
  emitted (the device provides it) and must be the policy's final rule.
* **AWS (`emit_aws_security_group`)** - a repaired cloud policy as
  **describe-security-groups-shaped JSON** (the corpus export shape), with
  the original group's metadata (name, description, VPC, tags) carried over
  so the artefact is a drop-in replacement. **`emit_aws_delta`** derives
  the **minimal revoke/authorise delta** an operator or script would apply,
  keyed by the four EC2 operations
  (`Revoke`/`AuthorizeSecurityGroup(In|E)gress`): a removal is revoke-only,
  a narrowing revokes the wide grant and authorises its narrowed
  replacement.

## Round-trip fidelity (the acceptance gate, enforced inside the emitters)

Every emitter **re-parses its own artefact through the existing O1.2
parser** and asserts the resulting CPM is semantically identical to the
repaired CPM it was emitted from, under each domain's own semantics (there
is no parallel comparison logic per emitter):

* **on-prem** (first-match-wins, ordered): the re-parsed rule sequence must
  equal the repaired sequence position by position, with the implicit deny
  re-materialised last, consistently;
* **cloud** (unordered most-permissive union): order is provenance only, so
  policies compare as **multisets of single-block rules** - a rule whose
  source carries several CIDR blocks is exploded into one rule per block,
  which is exact under union semantics and identical to how the AWS parser
  reads a multi-`IpRanges` permission back.

A repair that does not survive the round trip raises `EmissionError` and is
recorded by the runners as a **failed emission**, loudly; no artefact is
returned. Unrepresentable repairs also fail loudly rather than degrade: a
multi-block identity in one ACL entry, an explicit deny in an allow-only
security group, a resolved (non-widened) SG local identity.

Documented, sound lossiness: provenance strings are regenerated by the
parsers (excluded from CPM rule equality by design), and a peer widened at
parse time (an unresolvable SG reference or prefix list) is emitted as its
widened CIDR - the artefact realises the CPM's over-approximation, with the
provenance note retained in the rule description.

## Result on the development corpus

All three spike runners now emit an artefact for every **resolved** finding
(`results/emitted/<pair_id>/`), with the path and an `emit_status` recorded
in the CSV row:

* **B: 33/33** emitted (repaired SG JSON; revoke-only deltas - every corpus
  B repair is a removal).
* **D: 22/22** emitted (12 revoke-only removals for drift_service; 10
  revoke-`/24`-authorise-`/25` narrowings for drift_cidr).
* **C: 22/22** emitted (full replacement ACLs with the restored deny
  reordered before its former cover).

**Zero emission failures: the round trip held for all 77 artefacts.**
