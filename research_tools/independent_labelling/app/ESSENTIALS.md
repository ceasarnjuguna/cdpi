# Essentials

A five-minute primer. The full reviewer guide and the rubric are always available under **Reference** at the top of the page.

## 1. How the two policies are compared

Each case has a Cisco access list (ACL) from an on-premises router and an AWS Security Group (SG) protecting cloud workloads in a **protected subnet**. Take any packet addressed to that subnet and ask what each policy would decide. Differences between those decisions are what you record. The network path is not shown, so don't try to infer it. Compare the two decisions for the same packet.

## 2. Reading the Cisco ACL

- Lines are read **top to bottom**. The **first** line that matches a packet decides `permit` or `deny`. Later lines are ignored for that packet.
- If no line matches, the packet is blocked by the **implicit deny**. It is **not written** in the configuration, and the app shows it as `R-implicit`.
- Addresses are `address wildcard`. The wildcard is an inverted mask: `0.0.0.255` covers a /24. The app can show the exact CIDR equivalent beside each line. `any` is every address, and `host x` is one address.
- `eq 443` means port 443 only, and `range 1 1024` means ports 1 to 1024.

## 3. Reading the AWS Security Group

- It contains **only allow rules**, in **no particular order**. A packet is allowed if **any** rule matches it.
- If no rule matches, the packet is blocked by the SG's implicit deny. This is **not a written rule**; it is shown as `S-implicit`.
- Only **ingress** rules are compared. Egress rules are shown for completeness and are out of scope.

## 4. Lines that are never reached

A Cisco line is **unreachable** when earlier lines, alone or together, already match **every** packet it would match. Partial overlap doesn't count. There are two kinds:

- **Opposite action (O3).** Earlier lines with the opposite action (permit versus deny) decide at least some of its traffic.
- **Same action (O4).** Earlier lines with the same action decide all of its traffic: redundancy.

Each unreachable line belongs to one of these, not both. A configuration can contain both kinds for different lines.

## 5. What you'll record for each case

1. **Observe:** four Yes/No/Unsure questions about what the policies do (O1–O4).
2. **Relevant rules:** mark the lines that support your findings. Use ＋ beside a line, or tick them in the list.
3. **Classify:** choose a primary category under the rubric and tick any additional ones.
4. **Confidence and reasoning:** how sure you are, plus one to three sentences, ideally with an example packet.

**Unsure** is a valid answer to any observation. Choose **Cannot determine** only when the material does not allow a defensible decision; if you are simply not certain, give your best category with a lower confidence. There is no score, and you won't see any feedback on the research cases.
