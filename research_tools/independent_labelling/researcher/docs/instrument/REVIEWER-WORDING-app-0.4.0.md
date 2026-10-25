# Reviewer-facing instrument wording: app-0.4.0 (app 0.4.0)

Researcher-only archive, generated from the live source modules by app/src/test/wording.test.ts. Do not edit by hand.

## Document hashes (SHA-256 of the bundled text)

- RUBRIC-v1.0.md (RUBRIC-v1.0): `be83e5ba32c1a0f2b924262f32fa4d129d118cc53b19c8e9adb3dbcc06a04b59`
- REVIEWER_GUIDE.md: `f66afe6b7930eae9cf36dad94450b881cf6a8e14dd32e951f9a8e9e9d3251c2d`
- ESSENTIALS.md: `cc6d044d36c2a95908c000d5c2028cde75d635370680e8b91640ef3fd9f44b43`
- Consent text consent-v1: `b381c56ba9d0ad047f784ac85b0d30c3437b175400e1676fb02e6b777c03097c`

## Declarations (exported in `attestation`, schema unchanged)

- `independent`: I will complete this review on my own and will not discuss the cases or my answers with the other reviewer or anyone else until the researcher says both reviews are complete.
- `no_tool_outputs`: I will not use outputs of the CDPI tool or any other automated policy-analysis tool.
- `no_ai`: I will not use AI assistants to analyse or classify the cases.
- `local_only_understood`: I understand that my answers are saved only in this browser until I submit them, and that nothing reaches the researcher until I press Submit.

## Consent (consent-v1; recorded in the server receipt, not in the export)

```
Taking part and how your annotations are handled
This is voluntary, independent technical labelling of 20 anonymised network-policy pairs. It is not an assessment of you or of your professional competence. You can stop at any time before you press Submit, without giving a reason.
You are identified only by the pseudonymous reviewer code shown above. The application does not ask for your name or employer. The researcher knows which code was sent to you.
Your annotations stay in this browser until you press Submit. Your completed annotations and explanations are then sent over an encrypted connection, together with your declarations, timestamps, edit counts and version and integrity information, to private storage operated for the researcher by Vercel Inc. (a United States company) in Cape Town, South Africa.
Vercel may process normal technical request logs, such as IP addresses and request times, to operate the service. These logs are not research data.
Only the researcher retrieves the original submissions. Remote copies are deleted within 14 days of verified retrieval. The verified annotations are kept securely for the dissertation examination and for any period required by applicable university research-record obligations.
The technical annotations may be analysed and reported in aggregate, without naming reviewers. Your explanations will not be quoted word for word unless you separately agree.
You can ask for your annotations to be withdrawn until Wednesday, 28 October 2026, 11:59 p.m. East Africa Time (UTC+03:00) by contacting the researcher privately through the same communication channel used to invite you.
I have read this information. I take part voluntarily, and I agree that my completed annotations will be submitted and handled as described.
```

## Steps

- observe: **Observe**: Record what the two policies actually do. The category step unlocks once these four are answered.
- rules: **Relevant rules**: Mark the lines that support what you found. Use the ＋ beside a line in the policies, or tick them here.
- classify: **Classify**: Choose the category that best describes this pair under the rubric.
- reasoning: **Confidence and reasoning**: Tell us how sure you are and why.

## Questions

### O1

**O1. Does AWS allow any traffic that Cisco blocks?**

- Pick a packet addressed to the protected subnet. If any Security Group rule allows it, but the Cisco ACL’s effective (first-match) decision is to deny it, answer Yes.
- Cisco can block a packet in two different ways: a written deny line is the first line that matches it, or no line matches at all, so the implicit deny at the end applies. You will be asked which.

### O1a

**How does Cisco block that traffic? (tick all that apply)**


### O2

**O2. Does Cisco allow any traffic that no AWS rule allows?**

- This is the reverse direction: the ACL’s first-match decision is permit, but no Security Group ingress rule matches the packet.
- It is recorded separately for later review and does not, by itself, decide a category.

### O3

**O3. Is any Cisco line never reached because earlier lines with the opposite action already decide its traffic?**

- A line is never reached (unreachable) only if earlier lines, alone or together, match every packet it would match. Partial overlap does not count.
- Answer Yes when, for an unreachable line, earlier lines with the opposite action (permit versus deny) decide at least some of its traffic. Example pattern: permit tcp 10.0.0.0 0.0.255.255 … eq 22, followed later by deny tcp host 10.0.5.5 … eq 22.
- Each unreachable line belongs to O3 or O4, not both. A configuration can have O3 for one line and O4 for a different line.

### O4

**O4. Is any Cisco line never reached because earlier lines with the same action decide all of its traffic?**

- This is redundancy: every packet the line would match is already decided by earlier lines with the same action, so removing it would change nothing.
- If any of its traffic is decided by an opposite-action line instead, record that line under O3, not here.
- Redundancy is recorded separately for later review and is not category C.

### O5acl

**O5. Relevant Cisco lines**

- Include R-implicit when the implicit deny is what blocks the traffic.

### O5sg

**O5. Relevant AWS rules**

- Include S-implicit when the Security Group’s implicit deny is what blocks the traffic.

### O6

**O6. Example packet or affected traffic (optional)**

- For example: tcp/5432 from 0.0.0.0/0.

## Answer options

- yes: Yes
- no: No
- unsure: Unsure
- explicit_deny: A written deny line is the first line that matches it
- implicit_deny: No line matches it, so the implicit deny applies
- O3a: Unreachable line(s)
- O3b: Earlier opposite-action line(s) that decide their traffic
- O4a: Redundant line(s)
- O4b: Earlier same-action line(s) that cover them

## Categories

- A: **A: No B, C or D finding**: None of the B, C or D definitions is met. This does not have to mean the policies agree in every direction: O2 or O4 may still be Yes; they are recorded separately.
- B: **B: Explicit permit/deny disagreement**: AWS allows a packet whose first matching Cisco line is a written deny.
- C: **C: Intra-ACL opposing-action shadow**: A Cisco line is never reached, and earlier opposite-action lines decide its traffic (O3).
- D: **D: Cloud-permitted traffic denied by the ACL implicit deny**: AWS allows a packet that no Cisco line matches, so the Cisco implicit deny applies.
- CANNOT_DETERMINE: **Cannot determine**: The material does not allow a defensible decision. Explain what blocks it.

## Classification and reasoning text

- primaryLabel: Primary category
- primaryHelp: If more than one of B, C and D applies, the rubric’s order decides the primary one: B, then D, then C.
- additionalLabel: Additional categories (tick every other one that also applies)
- additionalHelp: Recorded separately from the primary category. Not used with A. With Cannot determine, ticked categories are recorded as suspected.
- lockedNotice: Answer O1–O4 in the Observe step (including any line selections they ask for) to unlock this step.
- cdReasonLabel: Why can this case not be determined?
- cdReasonHelp: Say what prevents a decision and what information would resolve it.
- confidenceLabel: How confident are you?
- confidence: Very low / Low / Moderate / High / Very high
- explanationLabel: Your reasoning
- explanationHelp: One to three sentences: the key lines and an example packet.
