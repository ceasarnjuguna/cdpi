# Reviewer Guide

## Purpose

You are one of two independent reviewers. You will examine **20 pairs of network policies**. Each pair is one Cisco IOS access list from an on-premises boundary router and one AWS Security Group protecting cloud workloads. For each pair you record how the two policies behave and whether they are consistent. Your answers form an independent reference against which other labels will be compared, so they are only useful if they are entirely your own work.

There are no trick questions, and you will not see a score. An honest "Unsure" on an observation is more useful than a confident guess. Keep "Cannot determine" for cases the material genuinely does not allow you to decide; otherwise give your best category with a lower confidence rating.

## Effort

- About 20 minutes for the introduction and the two practice examples.
- About 2 to 3 hours in total. You can split it across several sittings.
- You can stop and resume. Your work saves automatically in this browser. Use **Save a backup** to keep a backup file, or to continue on another device.

## Independence rules

- Work alone. Do not discuss the cases, your answers or the rubric with the other reviewer or with anyone else until the researcher confirms that both reviews are finished.
- Do not use outputs from the CDPI tool or any other policy-analysis tool.
- Do not use AI assistants (chatbots, code assistants or similar) to analyse or classify the cases.
- You may use general reference material, such as Cisco or AWS documentation and a subnet calculator.
- You sign in with the personal access code you were given. It links your work to a pseudonymous reviewer code; your name is never recorded by the application.

## Reading a Cisco extended ACL

```
ip access-list extended HYBRID-BOUNDARY
 permit tcp 10.1.2.0 0.0.0.255 172.16.9.0 0.0.0.255 eq 443
 deny   tcp any 172.16.9.0 0.0.0.255 eq 23
```

Each entry reads: `action protocol source destination [port-match]`.

- **Addresses** are written as `address wildcard`. The wildcard is an inverted mask: `0` bits must match and `1` bits are ignored. `any` means every address, and `host 10.1.2.3` means a single address.
- **Ports**: `eq 443` means exactly port 443, and `range 1 1024` means ports 1 to 1024 inclusive. With no port match, the entry covers every port of that protocol.
- **First match wins.** Entries are checked from top to bottom, and the first entry that matches the packet decides permit or deny. Later entries are ignored for that packet.
- **Implicit deny.** A packet that matches no entry is denied. This rule is **not written in the configuration**. The app shows it as a separate, italic line labelled `R-implicit`, outside the numbered configuration lines.
- The ACL is applied **inbound** on the boundary interface (`ip access-group … in`). In every case, all ACL entries target the protected subnet shown under Network context.

| Wildcard | Prefix | Addresses |
| --- | --- | --- |
| `0.0.0.0` | /32 | 1 |
| `0.0.0.127` | /25 | 128 |
| `0.0.0.255` | /24 | 256 |
| `0.0.1.255` | /23 | 512 |
| `0.0.255.255` | /16 | 65,536 |

## Reading an AWS Security Group

The app shows each ingress rule as a numbered row (`S1`, `S2`, …). You can also view the sanitised `describe-security-groups` JSON with line numbers.

- `IpProtocol` is `tcp` or `udp`, and `-1` means all protocols. `FromPort` to `ToPort` is the port range. `CidrIp` is the permitted source range.
- **Permits only.** An SG cannot contain a deny rule.
- **Unordered.** A packet is allowed if **any** rule matches it, so rule order and rule numbers carry no meaning.
- **Implicit deny.** A packet that matches no rule is denied. This is **not a written rule**; it is shown as `S-implicit`.
- The ingress rules filter traffic **to** the protected subnet. Egress rules (shown separately, marked out of scope) and stateful return traffic are not compared.

## How the two policies are compared

Take any packet addressed to the protected subnet and ask what each policy would decide. The configurations do not show the physical path, so do not try to work out whether a source would really cross the boundary router: compare the two decisions for the same packet. If you believe this comparison is not meaningful for a case, say so and choose **Cannot determine**.

## What to look for

**Explicit permit/deny disagreement.** The SG permits some packet, but the first ACL entry that matches it is a written `deny`. The two policies directly contradict each other.

**Cloud-permitted traffic that falls through to the ACL implicit deny.** The SG permits some packet that no ACL entry matches at all, so the ACL's implicit deny applies. Typical forms: the SG permits a service or port the ACL does not mention, or a wider source range or port range than the corresponding ACL entry.

**The reverse direction (recorded separately).** The ACL permits some packet that no SG rule permits. Record it as observation O2. It is kept for later methodological review and is not, by itself, one of the categories.

**Unreachable ACL entries.** An entry is unreachable if earlier entries, alone or together, already match every packet it would match. It can never take effect. Partial overlap does not make an entry unreachable. Distinguish two kinds:

- **Opposite action (O3).** The earlier entries that decide its traffic have the opposite action. For example, `permit tcp 10.0.0.0 0.0.255.255 … eq 22` followed later by `deny tcp host 10.0.5.5 … eq 22`: the deny is never reached, and the traffic it was written to block is permitted.
- **Same action, redundancy (O4).** The earlier entries have the same action, so removing the later entry would change nothing. This is recorded separately for later review and is not, by itself, one of the categories.

To confirm any finding, construct a **concrete example packet** (protocol, source, destination, port) and work out each policy's decision for it. Your explanation is clearest if it includes such a packet.

## Recording your answers

1. **Observations first (O1–O4).** Record what the policies actually do. The category questions stay locked until these are answered.
2. **Relevant rules (O5).** Select the entries that support your findings, including `R-implicit` or `S-implicit` where an implicit deny is involved.
3. **Primary category.** Choose one: A, B, C, D or Cannot determine. If several apply, the rubric's precedence rule decides which is primary.
4. **Additional categories.** Tick every other applicable category. For example, suppose a later `deny` line can never be reached because an earlier, broader `permit` line already matches all of its traffic (an opposite-action unreachable entry), and, separately, the SG permits a port that no ACL line mentions, so that traffic reaches the ACL implicit deny. These are two independent findings, each shown by its own lines and its own example packet: record D as the primary category (the rubric's order is B, then D, then C) and C as additional.
5. **Confidence** from 1 to 5, and a **brief explanation**. One to three sentences is enough. Mention the rules and an example packet.

## When to choose Cannot determine

Choose **Cannot determine** when the material does not allow a defensible answer: for example, unfamiliar syntax you cannot interpret, a case that looks incomplete or inconsistent, or two readings you genuinely cannot choose between. Explain what blocks the decision. If you simply feel unsure, give your best answer with a low confidence rating instead.

## Saving and submitting

- **Autosave is local.** Until you press **Submit**, your answers are stored only in this browser on this device. Nothing reaches the researcher before you submit.
- Clearing browser data, using a private window, or switching browsers or devices can lose locally saved work. Use **Save a backup** regularly. The file can be loaded again with **Resume from a backup file**.
- When every case is complete, open **Review & submit** and press **Submit**. Your responses are sent over an encrypted connection to private storage controlled by the researcher, and you receive a confirmation with a receipt number.
- You can download a copy of your submitted responses (JSON and CSV) as a personal backup. You don't need to send these files unless the researcher asks you to.
- If you change an answer after submitting, you can reopen editing and submit again. The latest version received before the deadline is the one used.
