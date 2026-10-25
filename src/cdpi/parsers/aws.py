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
  UserIdGroupPairs[] (SG reference) -> requires a supplied membership map
  PrefixListIds[], IPv6, unknown protocols, ICMP type/code restrictions
        -> explicit UnsupportedPolicyError, never ignored or widened
  IpProtocol "-1"                   -> Protocol.ANY, full port range
  FromPort/ToPort (TCP/UDP)          -> exact required closed interval
Unknown LOCAL SG membership remains the documented widened local identity,
scoped by the verifier to the explicitly named on-premise estate.
"""

from __future__ import annotations

import ipaddress
import json
from typing import Dict, List, Mapping, Optional, Sequence

from cdpi.cpm import (Action, CPMPolicy, CPMRule, Direction, Domain,
                      Protocol, PORT_MAX, PORT_MIN)
from cdpi.parsers import UnsupportedPolicyError

_PROTO = {"tcp": Protocol.TCP, "udp": Protocol.UDP,
          "icmp": Protocol.ICMP, "6": Protocol.TCP, "17": Protocol.UDP,
          "1": Protocol.ICMP, "-1": Protocol.ANY}

_WIDE = frozenset({ipaddress.ip_network("0.0.0.0/0")})


class AwsSgParser:
    """Parses describe-security-groups JSON and emits one CPMPolicy per
    security group, with ingress and egress rules combined (each rule
    carries its own Direction)."""

    def __init__(self, payload: str | dict,
                 sg_membership: Optional[Mapping[str, Sequence[str]]] = None):
        data = json.loads(payload) if isinstance(payload, str) else payload
        if not isinstance(data, dict) or not isinstance(data.get("SecurityGroups"), list) or not data["SecurityGroups"]:
            raise UnsupportedPolicyError("AWS input requires a nonempty SecurityGroups list")
        self.groups = data["SecurityGroups"]
        ids = [g.get("GroupId") if isinstance(g, dict) else None for g in self.groups]
        if any(not isinstance(gid, str) or not gid for gid in ids) or len(set(ids)) != len(ids):
            raise UnsupportedPolicyError("AWS group IDs must be nonempty and unique")
        # optional resolution map for SG references (work-plan O1.4:
        # populated from the sandbox VPC's instance ENI bindings)
        self.sg_membership: Dict[str, frozenset] = {}
        for sg_id, cidrs in (sg_membership or {}).items():
            self.sg_membership[sg_id] = frozenset(
                ipaddress.ip_network(c) for c in cidrs)
            if any(n.version != 4 for n in self.sg_membership[sg_id]):
                raise UnsupportedPolicyError("SG membership must resolve to IPv4 CIDRs")

    def policies(self) -> List[CPMPolicy]:
        out = []
        for g in self.groups:
            rules = []
            order = 0
            for field, direction in (("IpPermissions", Direction.INGRESS), ("IpPermissionsEgress", Direction.EGRESS)):
                permissions = g.get(field, [])
                if not isinstance(permissions, list):
                    raise UnsupportedPolicyError(f"AWS {g['GroupId']}: {field} must be a list")
                for perm in permissions:
                    try:
                        rules += self._translate(perm, direction, g, order)
                    except (ValueError, KeyError, TypeError, AttributeError) as exc:
                        raise UnsupportedPolicyError(f"AWS {g['GroupId']} {direction.value}[{order}]: {exc}") from exc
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
        if not isinstance(perm, dict) or set(perm) - {"IpProtocol", "FromPort", "ToPort", "IpRanges", "Ipv6Ranges", "PrefixListIds", "UserIdGroupPairs"}:
            raise ValueError("unsupported AWS permission fields")
        for field in ("IpRanges", "Ipv6Ranges", "PrefixListIds", "UserIdGroupPairs"):
            if not isinstance(perm.get(field, []), list):
                raise ValueError(f"{field} must be a list")
        if perm.get("Ipv6Ranges"):
            raise ValueError("IPv6 peers are outside the IPv4 CPM scope")
        if perm.get("PrefixListIds"):
            raise ValueError("prefix-list identities require unsupported resolution")
        proto = _PROTO.get(str(perm.get("IpProtocol", "")).lower())
        if proto is None:
            raise ValueError(f"unsupported AWS protocol: {perm.get('IpProtocol')!r}")
        if proto is Protocol.ICMP and (perm.get("FromPort", -1), perm.get("ToPort", -1)) != (-1, -1):
            raise ValueError("ICMP type/code restrictions are not represented by the CPM")
        if proto in (Protocol.ICMP, Protocol.ANY):
            p_lo, p_hi = PORT_MIN, PORT_MAX
        else:
            p_lo, p_hi = perm.get("FromPort"), perm.get("ToPort")
            if type(p_lo) is not int or type(p_hi) is not int or not PORT_MIN <= p_lo <= p_hi <= PORT_MAX:
                raise ValueError("TCP/UDP require valid FromPort/ToPort integers in 0..65535")

        peers: List[tuple] = []  # (frozenset[CIDR], provenance)
        for r in perm.get("IpRanges", []):
            if not isinstance(r, dict) or set(r) - {"CidrIp", "Description"}:
                raise ValueError("unsupported IPv4 peer fields")
            net = ipaddress.ip_network(r["CidrIp"])
            if net.version != 4:
                raise ValueError("IPv4 peer field contains a non-IPv4 CIDR")
            peers.append((frozenset({net}), r["CidrIp"]))
        for pair in perm.get("UserIdGroupPairs", []):
            sg_id = pair.get("GroupId", "")
            resolved = self.sg_membership.get(sg_id)
            if not resolved:
                raise ValueError(f"unresolved SG reference: {sg_id!r}; supply IPv4 membership")
            peers.append((resolved, f"sg-ref {sg_id}"))
        if not peers:
            raise ValueError("permission has no supported peer identity")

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
