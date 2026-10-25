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
Sequence-numbered entries are ordered numerically. Single destination
eq/range/lt/gt predicates are exact; multiple equality ports, source-port
predicates, state/type qualifiers and other unsupported tokens are rejected.
Only non-filtering remark and trailing log/log-input annotations are ignored.
"""

from __future__ import annotations

import ipaddress
import re
from typing import List, Optional

from ciscoconfparse2 import CiscoConfParse

from cdpi.cpm import (Action, CPMPolicy, CPMRule, Direction, Domain,
                      Protocol, PORT_MAX, PORT_MIN)
from cdpi.parsers import UnsupportedPolicyError

_PROTO = {"tcp": Protocol.TCP, "udp": Protocol.UDP,
          "icmp": Protocol.ICMP, "ip": Protocol.ANY}

# named TCP/UDP ports that appear in corpus configurations
_NAMED_PORTS = {"www": 80, "http": 80, "https": 443, "ssh": 22,
                "telnet": 23, "smtp": 25, "domain": 53, "ftp": 21,
                "pop3": 110, "ntp": 123, "snmp": 161, "syslog": 514,
                "bgp": 179, "isakmp": 500}


def _port(tok: str) -> int:
    value = int(tok) if tok.isdigit() else _NAMED_PORTS[tok.lower()]
    if not PORT_MIN <= value <= PORT_MAX:
        raise ValueError(f"port outside 0..65535: {tok}")
    return value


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
        acls = self._acls()
        if not acls:
            raise UnsupportedPolicyError("Cisco input contains no supported extended ACL")
        if set(bindings) - set(acls):
            raise UnsupportedPolicyError("Cisco binding references an undefined/unsupported ACL: "
                                         + ", ".join(sorted(set(bindings) - set(acls))))
        out = []
        for acl_name, lines in acls.items():
            direction = bindings.get(acl_name, Direction.INGRESS)
            rules = []
            for order, line in enumerate(lines):
                try:
                    rule = self._translate(line, order, direction, acl_name)
                except (ValueError, IndexError, KeyError) as exc:
                    raise UnsupportedPolicyError(
                        f"Cisco ACL {acl_name}, entry {line!r}: {exc}") from exc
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
        headers = self.parse.find_objects(r"^ip access-list\b")
        header_lines = {obj.linenum for obj in headers}
        for obj in self.parse.find_objects(r"^\s*(?:\d+\s+)?(?:permit|deny|remark)\b"):
            if obj.parent.linenum not in header_lines:
                raise UnsupportedPolicyError(
                    f"orphaned or unindented Cisco ACL entry: {obj.text.strip()!r}")
        if self.parse.find_objects(r"^ipv6 access-list\b"):
            raise UnsupportedPolicyError("IPv6 ACLs are outside the IPv4 CPM scope")
        for obj in headers:
            header = re.fullmatch(r"ip access-list extended\s+(\S+)", obj.text.strip())
            if not header:
                raise UnsupportedPolicyError(f"unsupported Cisco ACL header: {obj.text.strip()}")
            name = header.group(1)
            if name in acls:
                raise UnsupportedPolicyError(f"duplicate Cisco ACL definition: {name}")
            acls[name] = [c.text.strip() for c in obj.children]
        # numbered ACL style: "access-list 101 permit tcp ..."
        for obj in self.parse.find_objects(r"^access-list\s+"):
            toks = _TOKEN_RE.split(obj.text.strip())
            if len(toks) < 3 or not toks[1].isdigit():
                raise UnsupportedPolicyError(f"unsupported numbered ACL: {obj.text.strip()}")
            name = toks[1]
            acls.setdefault(name, []).append(" ".join(toks[2:]))
        ordered = {name: self._ordered_entries(lines, name) for name, lines in acls.items()}
        for name, lines in ordered.items():
            if not lines:
                raise UnsupportedPolicyError(
                    f"Cisco ACL {name} has no filtering entries; "
                    "empty/remark-only ACL semantics are unsupported")
        return ordered

    @staticmethod
    def _ordered_entries(lines, name):
        entries = []
        for line in lines:
            if not line or line.startswith("!"):
                continue
            m = re.fullmatch(r"(?:(\d+)\s+)?(.*)", line)
            sequence, body = m.groups()
            if body.split(maxsplit=1)[0] == "remark":
                continue
            if body.split(maxsplit=1)[0] not in ("permit", "deny"):
                raise UnsupportedPolicyError(f"Cisco ACL {name}: unsupported entry {line!r}")
            if sequence is not None and int(sequence) <= 0:
                raise UnsupportedPolicyError(f"Cisco ACL {name}: only positive sequence numbers supported")
            entries.append((None if sequence is None else int(sequence), line))
        sequences = [s for s, line in entries if s is not None]
        if sequences:
            if len(sequences) != len(entries) or len(set(sequences)) != len(sequences):
                raise UnsupportedPolicyError(f"Cisco ACL {name}: mixed or duplicate sequence numbers")
            entries.sort(key=lambda e: e[0])
        return [line for sequence, line in entries]

    def _interface_bindings(self):
        """Map ACL name -> Direction from `ip access-group NAME in|out`.
        ACL applied 'in' filters traffic arriving at the interface =
        ingress; 'out' = egress."""
        bind = {}
        for intf in self.parse.find_objects(r"^interface"):
            for child in intf.children:
                m = re.match(r"\s*ip access-group (\S+) (in|out)", child.text)
                if m:
                    if child.text.strip() != m.group(0).strip():
                        raise UnsupportedPolicyError(f"unsupported Cisco binding: {child.text.strip()}")
                    direction = Direction.INGRESS if m.group(2) == "in" else Direction.EGRESS
                    name = m.group(1)
                    if name in bind and bind[name] is not direction:
                        raise UnsupportedPolicyError(f"ACL {name} bound in multiple directions is unsupported")
                    bind[name] = direction
                elif child.text.strip().startswith("ip access-group"):
                    raise UnsupportedPolicyError(f"unsupported Cisco binding: {child.text.strip()}")
        return bind

    def _translate(self, line: str, order: int, direction: Direction,
                   acl_name: str) -> Optional[CPMRule]:
        toks = _TOKEN_RE.split(line.strip())
        if toks[0].isdigit():
            toks = toks[1:]
        if len(toks) < 4 or toks[0] not in ("permit", "deny"):
            raise ValueError("expected permit/deny, protocol, source and destination")
        action = Action(toks[0])
        proto = _PROTO.get(toks[1])
        if proto is None:
            raise ValueError(f"protocol out of corpus scope: {toks[1]}")
        i = 2
        src, i = self._addr(toks, i)
        if i < len(toks) and toks[i] in ("eq", "range", "lt", "gt", "neq"):
            raise ValueError("source-port predicates are not represented by the CPM")
        dst, i = self._addr(toks, i)
        p_lo, p_hi = PORT_MIN, PORT_MAX
        if i < len(toks) and toks[i] in ("eq", "range", "lt", "gt", "neq"):
            if proto not in (Protocol.TCP, Protocol.UDP):
                raise ValueError("port predicates require TCP or UDP")
            if toks[i] == "eq":
                p_lo = p_hi = _port(toks[i + 1]); i += 2
            elif toks[i] == "range":
                p_lo, p_hi = _port(toks[i + 1]), _port(toks[i + 2]); i += 3
            elif toks[i] == "lt":
                p_hi = _port(toks[i + 1]) - 1; i += 2
            elif toks[i] == "gt":
                p_lo = _port(toks[i + 1]) + 1; i += 2
            else:
                raise ValueError("neq requires a disconnected port set and is unsupported")
        if i < len(toks) and toks[i] in ("log", "log-input"):
            i += 1
        if i != len(toks):
            raise ValueError("unsupported trailing predicate or multiple ports: " + " ".join(toks[i:]))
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
