# Manual repair reference card (O4 baseline experiment)

> **Historical instrument.** This card is reproduced as it was used in the
> July 2026 RQ4 manual experiment and is not a current procedure. Its
> "resolved" rule below did not count a revealed cross-domain conflict as a
> failure. The accepted RQ4 results also report the strict no-new-finding
> criterion, under which 3/10 manual fixes succeed; see
> [Accepted results](results-summary.md#rq4-manual-and-automated-effort).
> Its AWS CLI templates are syntax examples only; the experiment recorded
> fixes as files, and its tooling makes no AWS calls.

The legal, security-preserving repair moves per conflict category, with
the exact syntax the tool itself emits. The manual-baseline operator may
use ONLY these moves; anything that widens reachable traffic is out of
bounds. The timed baseline experiment is driven by
`python scripts/manual_experiment.py`, which presents each sampled pair,
runs the clock internally (pauses excluded) and records the fix; its
`--check` mode judges every recorded fix once all pairs are complete.
For ad-hoc checks outside the experiment, save a fix under
`results/manual_fixes/pair_<ID>/` as a patched `cisco.cfg` and/or
`aws_export.json`, then judge it with
`python scripts/evaluate_o4.py check-manual-fixes`.

## Ground rules (all categories)

- Tighten only. Never widen a permit; never delete or weaken a deny.
- Categories B and D are cloud-side repairs: the on-prem ACL is
  authoritative and must not be edited.
- Category C is an on-prem ordering repair: the ACL's effective permit
  set must not grow (a Z3 check certifies this during judging).
- A fix counts as resolved when the verifier reports the pair's
  category finding gone with nothing new introduced (for C, a newly
  visible cross-domain conflict is a reportable outcome, not a failure).

## Category B - permit/deny boundary (cloud permit vs explicit on-prem deny)

Moves (pick the smallest that clears the overlap):

1. Revoke the offending security-group permission outright.
2. Narrow its source CIDR out of the denied space (revoke the wide
   grant, authorise the narrower replacement).
3. Narrow its port range to exclude the denied ports (revoke and
   authorise likewise).

AWS CLI templates:

    aws ec2 revoke-security-group-ingress --group-id sg-XXXX \
      --ip-permissions '[{"IpProtocol":"tcp","FromPort":3306,"ToPort":3306,"IpRanges":[{"CidrIp":"0.0.0.0/0"}]}]'
    aws ec2 authorize-security-group-ingress --group-id sg-XXXX \
      --ip-permissions '[{"IpProtocol":"tcp","FromPort":3306,"ToPort":3306,"IpRanges":[{"CidrIp":"10.0.0.0/24"}]}]'

`aws_export.json` edit template (one entry in `IpPermissions` or
`IpPermissionsEgress` of the offending group):

    {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
     "IpRanges": [{"CidrIp": "10.0.0.0/24"}],
     "UserIdGroupPairs": [], "Ipv6Ranges": [], "PrefixListIds": []}

## Category D - policy drift (cloud permit with no on-prem counterpart)

Moves:

1. Narrow the drifting permit's source to the CIDR the on-prem ACL
   actually permits (revoke and authorise, templates as above).
2. Revoke the permit entirely when the ACL has no counterpart at all.

## Category C - shadow rule (ACL rule masked by an earlier rule)

Moves:

1. Reorder: move the masked rule ABOVE the first rule that masks it.
   Safe only when matching cannot grow the permit set (the usual case:
   a masked DENY moved above a broad permit). Making a masked deny fire
   may reveal a latent cross-domain conflict the shadow was hiding;
   report it, it is not a failed repair.
2. Remove: delete the masked rule when it is fully redundant (an
   earlier rule with the SAME action already covers it entirely).
   Never delete a deny to clear a shadow.

Cisco IOS template (full replacement ACL; the new order IS the fix):

    no ip access-list extended HYBRID-EDGE-IN
    ip access-list extended HYBRID-EDGE-IN
     deny tcp any 172.16.1.0 0.0.0.255 eq 3306
     permit tcp 10.0.0.0 0.0.0.255 172.16.1.0 0.0.0.255 eq 443
    !
    interface GigabitEthernet0/1
     ip access-group HYBRID-EDGE-IN in

Syntax notes (what the parser accepts): addresses are `any`,
`host A.B.C.D`, or `A.B.C.D wildcard-mask` (wildcard is the inverted
mask, /24 -> 0.0.0.255); ports are absent (all ports), `eq N`, or
`range LOW HIGH`; the implicit deny at the end of every ACL stays
implicit - do not write it.
