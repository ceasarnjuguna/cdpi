"""Canonical Policy Model (CPM).

The CPM is the unified, vendor-neutral representation into which both
Cisco IOS ACL/VRF rules and AWS Security Group rules are translated.
It is the primary theoretical contribution of the research (Proposal,
Definition of Terms; Section 2.8).

Field set (exactly as specified in Chapter 3 and the work plan, O1.1):
    1. source identity
    2. destination identity
    3. protocol
    4. port range
    5. action (permit / deny)
    6. direction
    7. domain origin (on-prem / cloud)

Abstraction semantics (soundness criterion)
-------------------------------------------
Translation into the CPM must OVER-APPROXIMATE the concrete semantics of
the source policy (Abstract Interpretation Theory; Cousot & Cousot 1977,
as adopted in the proposal's conceptual framework and in ZELKOVA's
treatment of AWS policies, Backes et al. 2018). Practically:

* Identities are represented as sets of IPv4 CIDR blocks. Native parsers
  reject unresolved remote SG references and prefix lists. Unknown LOCAL
  SG membership retains the existing 0.0.0.0/0 abstraction, scoped by the
  verifier to the named on-prem estate. Results depend on that estate
  assumption; SMT cannot recover identity information lost in translation.
* The symbolic packet universe contains TCP, UDP and generic ICMP. ANY
  ranges over those modelled protocols. A conclusive CPM result does not
  establish equivalence for arbitrary IP protocols or live device state.
* AWS Security Groups express only `allow` rules with an implicit
  default deny; statefulness is a property of the enforcement model,
  not of the rule. The CPM records the rule as written and retains the
  enforcement context via `domain` (and `direction`), so cross-domain
  comparison logic can apply the correct semantics per domain
  (stateless on-prem ACL vs stateful cloud SG; Proposal Section 2.8).
* Port ranges are closed integer intervals [start, end] in 0..65535.
  Protocols without ports (e.g. ICMP) carry the full range, which is
  again a sound over-approximation.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from enum import Enum
from typing import FrozenSet, Tuple


class Action(str, Enum):
    PERMIT = "permit"
    DENY = "deny"


class Direction(str, Enum):
    INGRESS = "ingress"
    EGRESS = "egress"


class Domain(str, Enum):
    ONPREM = "onprem"   # Cisco IOS ACL / VRF
    CLOUD = "cloud"     # AWS Security Group


class Protocol(str, Enum):
    TCP = "tcp"
    UDP = "udp"
    ICMP = "icmp"
    ANY = "ip"          # Cisco 'ip' keyword / AWS protocol "-1"


PORT_MIN = 0
PORT_MAX = 65535


def _normalise_networks(blocks) -> FrozenSet[ipaddress.IPv4Network]:
    """Validate and freeze a collection of CIDR strings/objects."""
    out = set()
    for b in blocks:
        net = ipaddress.ip_network(str(b), strict=False)
        if not isinstance(net, ipaddress.IPv4Network):
            raise ValueError(f"CPM v1 scope is IPv4 only (Chapter 3 scope): {b}")
        out.add(net)
    if not out:
        raise ValueError("identity must contain at least one CIDR block")
    return frozenset(out)


@dataclass(frozen=True)
class CPMRule:
    """One canonical policy rule. Immutable and hashable so rules can be
    used as graph-node attributes (O2 first pass) and Z3 constraint
    sources (O2 second pass, O3 synthesis) without copying."""

    # 1 & 2: identities as sets of IPv4 CIDR blocks (over-approximation
    #        for unresolvable cloud identities -> 0.0.0.0/0)
    src: FrozenSet[ipaddress.IPv4Network]
    dst: FrozenSet[ipaddress.IPv4Network]
    # 3
    protocol: Protocol
    # 4: closed interval [port_start, port_end]
    port_start: int
    port_end: int
    # 5
    action: Action
    # 6
    direction: Direction
    # 7
    domain: Domain
    # provenance: position in source policy (ACL line / SG rule index),
    # required for shadow-rule (category C) reasoning and for reverse
    # translation in O3.
    order: int = 0
    source_ref: str = field(default="", compare=False)

    def __post_init__(self):
        object.__setattr__(self, "src", _normalise_networks(self.src))
        object.__setattr__(self, "dst", _normalise_networks(self.dst))
        if not (PORT_MIN <= self.port_start <= self.port_end <= PORT_MAX):
            raise ValueError(
                f"invalid port range [{self.port_start}, {self.port_end}]")
        if self.protocol in (Protocol.ICMP, Protocol.ANY) and (
                self.port_start, self.port_end) != (PORT_MIN, PORT_MAX):
            # sound over-approximation: portless protocols span all ports
            raise ValueError(
                "ICMP/ANY rules must carry the full port range "
                "(over-approximation; see module docstring)")

    # -- convenience predicates used by the O2 graph pass ----------------
    def overlaps_space(self, other: "CPMRule") -> bool:
        """True if the two rules can match at least one common packet
        (src ∩, dst ∩, protocol compatible, port ranges intersect).
        This is the candidate-conflict predicate for the graph first
        pass; formal confirmation is the SMT second pass's job."""
        proto_ok = (self.protocol == other.protocol
                    or Protocol.ANY in (self.protocol, other.protocol))
        ports_ok = not (self.port_end < other.port_start
                        or other.port_end < self.port_start)
        return (proto_ok and ports_ok
                and _sets_overlap(self.src, other.src)
                and _sets_overlap(self.dst, other.dst))


def _sets_overlap(a: FrozenSet[ipaddress.IPv4Network],
                  b: FrozenSet[ipaddress.IPv4Network]) -> bool:
    return any(x.overlaps(y) for x in a for y in b)


@dataclass(frozen=True)
class CPMPolicy:
    """An ordered policy: the unit of comparison for a configuration
    pair. Order is semantically significant on-prem (first-match wins in
    Cisco ACLs) and recorded-but-unordered semantics apply in AWS SGs
    (most-permissive union); both facts are consumed by the engines."""

    name: str
    domain: Domain
    rules: Tuple[CPMRule, ...]

    def __post_init__(self):
        if any(r.domain != self.domain for r in self.rules):
            raise ValueError("all rules must share the policy's domain")
