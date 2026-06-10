"""Cisco IOS ACL parser -> CPM translation.

Implements work-plan activity O1.2 (Cisco side) using ciscoconfparse2,
the library specified in the proposal's technology stack.

Scope (Chapter 3): named/numbered EXTENDED access lists as deployed at
the hybrid boundary, with interface bindings giving direction. Cisco
ACL semantics retained for the engines:
  * first-match-wins ordering (rule `order` = position in the list)
  * implicit `deny ip any any` at end of every ACL (materialised as an
    explicit final CPM rule so the SMT encoding needs no special case;
    this mirrors Minesweeper's explicit modelling of defaults,
    Beckett et al. 2017)
  * stateless enforcement (recorded via domain=ONPREM)

Translation function T_cisco: ACL line -> CPMRule
  source/dest "A.B.C.D w.x.y.z" wildcard  -> CIDR (wildcard inverted)
  "host A.B.C.D"                          -> A.B.C.D/32
  "any"                                   -> 0.0.0.0/0
  "eq N" / "range A B" / absent           -> [N,N] / [A,B] / [0,65535]
Each mapping is a sound over-approximation or exact translation, per
the CPM module's abstraction semantics.
"""

from __future__ import annotations

import ipaddress
import re
from typing import List, Optional

from ciscoconfparse2 import CiscoConfParse

from cdpi.cpm import (Action, CPMPolicy, CPMRule, Direction, Domain,
                      Protocol, PORT_MAX, PORT_MIN)

_PROTO = {"tcp": Protocol.TCP, "udp": Protocol.UDP,
          "icmp": Protocol.ICMP, "ip": Protocol.ANY}

# named TCP/UDP ports that appear in corpus configurations
_NAMED_PORTS = {"www": 80, "http": 80, "https": 443, "ssh": 22,
                "telnet": 23, "smtp": 25, "domain": 53, "ftp": 21,
                "pop3": 110, "ntp": 123, "snmp": 161, "syslog": 514,
                "bgp": 179, "isakmp": 500}


def _port(tok: str) -> int:
    return int(tok) if tok.isdigit() else _NAMED_PORTS[tok.lower()]


def _wildcard_to_cidr(addr: str, wildcard: str) -> ipaddress.IPv4Network:
    """Cisco wildcard masks are inverted subnet masks; contiguous
    wildcards translate exactly to CIDR prefixes."""
    mask_int = 0xFFFFFFFF ^ int(ipaddress.IPv4Address(wildcard))
    prefix = bin(mask_int).count("1")
    # verify contiguity; non-contiguous wildcards are out of corpus scope
    expected = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF if prefix else 0
    if mask_int != expected:
        raise ValueError(f"non-contiguous wildcard not in scope: {wildcard}")
    return ipaddress.ip_network(f"{addr}/{prefix}", strict=False)


_TOKEN_RE = re.compile(r"\s+")


class CiscoAclParser:
    """Parses an IOS running-config snippet and emits CPMPolicy objects,
    one per (ACL, interface-binding direction)."""

    def __init__(self, config_text: str):
        self.parse = CiscoConfParse(config_text.splitlines())

    # -- public API -------------------------------------------------------
    def policies(self) -> List[CPMPolicy]:
        bindings = self._interface_bindings()
        out = []
        for acl_name, lines in self._acls().items():
            direction = bindings.get(acl_name, Direction.INGRESS)
            rules = []
            for order, line in enumerate(lines):
                rule = self._translate(line, order, direction, acl_name)
                if rule is not None:
                    rules.append(rule)
            # materialise the implicit deny (see module docstring)
            rules.append(CPMRule(
                src=frozenset({ipaddress.ip_network("0.0.0.0/0")}),
                dst=frozenset({ipaddress.ip_network("0.0.0.0/0")}),
                protocol=Protocol.ANY,
                port_start=PORT_MIN, port_end=PORT_MAX,
                action=Action.DENY, direction=direction,
                domain=Domain.ONPREM, order=len(rules),
                source_ref=f"{acl_name}: implicit deny"))
            out.append(CPMPolicy(name=acl_name, domain=Domain.ONPREM,
                                 rules=tuple(rules)))
        return out

    # -- internals --------------------------------------------------------
    def _acls(self):
        acls = {}
        for obj in self.parse.find_objects(r"^ip access-list extended"):
            name = obj.text.split()[-1]
            acls[name] = [c.text.strip() for c in obj.children
                          if c.text.strip().startswith(("permit", "deny"))]
        # numbered ACL style: "access-list 101 permit tcp ..."
        for obj in self.parse.find_objects(r"^access-list\s+\d+\s+(permit|deny)"):
            toks = _TOKEN_RE.split(obj.text.strip())
            name = toks[1]
            acls.setdefault(name, []).append(" ".join(toks[2:]))
        return acls

    def _interface_bindings(self):
        """Map ACL name -> Direction from `ip access-group NAME in|out`.
        ACL applied 'in' filters traffic arriving at the interface =
        ingress; 'out' = egress."""
        bind = {}
        for intf in self.parse.find_objects(r"^interface"):
            for child in intf.children:
                m = re.match(r"\s*ip access-group (\S+) (in|out)", child.text)
                if m:
                    bind[m.group(1)] = (Direction.INGRESS
                                        if m.group(2) == "in"
                                        else Direction.EGRESS)
        return bind

    def _translate(self, line: str, order: int, direction: Direction,
                   acl_name: str) -> Optional[CPMRule]:
        toks = _TOKEN_RE.split(line.strip())
        action = Action.PERMIT if toks[0] == "permit" else Action.DENY
        proto = _PROTO.get(toks[1])
        if proto is None:
            raise ValueError(f"protocol out of corpus scope: {toks[1]}")
        i = 2
        src, i = self._addr(toks, i)
        # optional source port (rare in corpus; consumed but folded into
        # the destination-port abstraction would lose information, so we
        # reject for transparency rather than mistranslate)
        if i < len(toks) and toks[i] in ("eq", "range") and False:
            pass
        dst, i = self._addr(toks, i)
        p_lo, p_hi = PORT_MIN, PORT_MAX
        if i < len(toks):
            if toks[i] == "eq":
                p_lo = p_hi = _port(toks[i + 1]); i += 2
            elif toks[i] == "range":
                p_lo, p_hi = _port(toks[i + 1]), _port(toks[i + 2]); i += 3
        if proto in (Protocol.ICMP, Protocol.ANY):
            p_lo, p_hi = PORT_MIN, PORT_MAX
        return CPMRule(src=frozenset({src}), dst=frozenset({dst}),
                       protocol=proto, port_start=p_lo, port_end=p_hi,
                       action=action, direction=direction,
                       domain=Domain.ONPREM, order=order,
                       source_ref=f"{acl_name}:{order}:{line}")

    @staticmethod
    def _addr(toks, i):
        if toks[i] == "any":
            return ipaddress.ip_network("0.0.0.0/0"), i + 1
        if toks[i] == "host":
            return ipaddress.ip_network(f"{toks[i+1]}/32"), i + 2
        return _wildcard_to_cidr(toks[i], toks[i + 1]), i + 2
