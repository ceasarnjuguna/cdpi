"""AWS Security Group parser -> CPM translation.

Implements work-plan activity O1.2 (AWS side). Input is the JSON shape
returned by `aws ec2 describe-security-groups` (boto3
`describe_security_groups()` response), which is also the shape exported
from the AWS sandbox VPC used for corpus realism (work-plan O1.4).

AWS SG semantics retained for the engines (Proposal Section 2.8; the
identity-aware, stateful model formalised by ZELKOVA, Backes et al. 2018):
  * allow-only rule model with implicit default deny: materialised as an
    explicit final CPM DENY rule, mirroring the Cisco parser, so both
    domains present uniform totals to the SMT encoding.
  * unordered, most-permissive-union evaluation: `order` records list
    position for provenance only; the engines do not apply first-match
    semantics to cloud policies.
  * statefulness is an enforcement property recorded via domain=CLOUD.

Translation function T_aws: IpPermission entry -> CPMRule(s)
  IpRanges[].CidrIp                 -> exact CIDR identity
  UserIdGroupPairs[] (SG reference) -> resolved via an optional
        membership map {sg-id: [CIDR,...]}; if unresolvable, WIDENED to
        0.0.0.0/0 (sound over-approximation; see cpm.py docstring)
  PrefixListIds[]                   -> widened to 0.0.0.0/0 (same basis)
  IpProtocol "-1"                   -> Protocol.ANY, full port range
  FromPort/ToPort                   -> [from, to]; absent -> [0, 65535]
"""

from __future__ import annotations

import ipaddress
import json
from typing import Dict, List, Mapping, Optional, Sequence

from cdpi.cpm import (Action, CPMPolicy, CPMRule, Direction, Domain,
                      Protocol, PORT_MAX, PORT_MIN)

_PROTO = {"tcp": Protocol.TCP, "udp": Protocol.UDP,
          "icmp": Protocol.ICMP, "-1": Protocol.ANY}

_WIDE = frozenset({ipaddress.ip_network("0.0.0.0/0")})


class AwsSgParser:
    """Parses describe-security-groups JSON and emits one CPMPolicy per
    security group, with ingress and egress rules combined (each rule
    carries its own Direction)."""

    def __init__(self, payload: str | dict,
                 sg_membership: Optional[Mapping[str, Sequence[str]]] = None):
        data = json.loads(payload) if isinstance(payload, str) else payload
        self.groups = data.get("SecurityGroups", [])
        # optional resolution map for SG references (work-plan O1.4:
        # populated from the sandbox VPC's instance ENI bindings)
        self.sg_membership: Dict[str, frozenset] = {}
        for sg_id, cidrs in (sg_membership or {}).items():
            self.sg_membership[sg_id] = frozenset(
                ipaddress.ip_network(c) for c in cidrs)

    def policies(self) -> List[CPMPolicy]:
        out = []
        for g in self.groups:
            rules = []
            order = 0
            for perm in g.get("IpPermissions", []):
                rules += self._translate(perm, Direction.INGRESS, g, order)
                order = len(rules)
            for perm in g.get("IpPermissionsEgress", []):
                rules += self._translate(perm, Direction.EGRESS, g, order)
                order = len(rules)
            # implicit default deny, materialised (module docstring)
            for d in (Direction.INGRESS, Direction.EGRESS):
                rules.append(CPMRule(
                    src=_WIDE, dst=_WIDE, protocol=Protocol.ANY,
                    port_start=PORT_MIN, port_end=PORT_MAX,
                    action=Action.DENY, direction=d, domain=Domain.CLOUD,
                    order=len(rules),
                    source_ref=f"{g['GroupId']}: implicit deny ({d.value})"))
            out.append(CPMPolicy(name=g.get("GroupId", g.get("GroupName")),
                                 domain=Domain.CLOUD, rules=tuple(rules)))
        return out

    # -- internals --------------------------------------------------------
    def _translate(self, perm: dict, direction: Direction, group: dict,
                   start_order: int) -> List[CPMRule]:
        proto = _PROTO.get(str(perm.get("IpProtocol", "-1")))
        if proto is None:
            # sound widening for protocols outside corpus scope
            proto = Protocol.ANY
        if proto in (Protocol.ICMP, Protocol.ANY):
            p_lo, p_hi = PORT_MIN, PORT_MAX
        else:
            p_lo = perm.get("FromPort", PORT_MIN)
            p_hi = perm.get("ToPort", PORT_MAX)
            if p_lo in (None, -1):
                p_lo = PORT_MIN
            if p_hi in (None, -1):
                p_hi = PORT_MAX

        peers: List[tuple] = []  # (frozenset[CIDR], provenance)
        for r in perm.get("IpRanges", []):
            peers.append((frozenset({ipaddress.ip_network(r["CidrIp"])}),
                          r["CidrIp"]))
        for pair in perm.get("UserIdGroupPairs", []):
            sg_id = pair.get("GroupId", "")
            resolved = self.sg_membership.get(sg_id)
            peers.append((resolved if resolved else _WIDE,
                          f"sg-ref {sg_id}"
                          + ("" if resolved else " (widened)")))
        for pl in perm.get("PrefixListIds", []):
            peers.append((_WIDE, f"prefix-list {pl.get('PrefixListId','?')}"
                                 " (widened)"))

        rules = []
        gid = group.get("GroupId", "?")
        for k, (cidrs, prov) in enumerate(peers):
            # SG rules constrain the remote peer; the local side is the
            # group's members. With membership unknown at parse time the
            # local identity is widened (sound; resolved when the
            # sandbox VPC export provides ENI bindings, O1.4).
            local = self.sg_membership.get(gid, _WIDE)
            src, dst = ((cidrs, local) if direction == Direction.INGRESS
                        else (local, cidrs))
            rules.append(CPMRule(
                src=src, dst=dst, protocol=proto,
                port_start=p_lo, port_end=p_hi,
                action=Action.PERMIT,  # SGs are allow-only
                direction=direction, domain=Domain.CLOUD,
                order=start_order + k,
                source_ref=f"{gid}/{direction.value}[{start_order + k}]: {prov}"))
        return rules
