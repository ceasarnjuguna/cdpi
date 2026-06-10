"""Corpus generator (work-plan activity O1.4).

Realises the proposal's corpus design (Chapter 3, sampling strategy and
the evaluation-data construction; Appendix A work plan O1.4). Produces
the 100 configuration pairs that drive every research question, 25 in
each of the four categories fixed by the proposal:

    A  conflict-free      -- the two domains agree by construction
    B  permit/deny        -- the cloud SG permits traffic the on-prem
       boundary conflict      boundary ACL explicitly denies
    C  shadow rule        -- an earlier, broader rule makes a later rule
                              unreachable inside one ordered policy
    D  policy drift       -- the two domains were once consistent; one
                              side has since changed, leaving the cloud
                              more permissive than current on-prem intent

Each pair is a genuine *hybrid* boundary: one Cisco IOS extended ACL
(text, parseable by `cdpi.parsers.cisco.CiscoAclParser`) and one AWS
Security Group *specification*. The specification is a declarative dict
of the rules a later sandbox script authorises in the `cdpi-sandbox`
VPC (eu-north-1) and then exports via `describe-security-groups`; it is
NOT a hand-written describe-security-groups response (CLAUDE.md
constraint 7: cloud halves must be genuine exports). This module only
emits the recipe; the export step is a separate, credentialed activity.

Abstraction note (soundness): the constructed conflicts are expressed in
terms a sound over-approximating translator will preserve. Category C
shadowing is an *on-prem*, first-match-wins phenomenon (Cisco ACLs are
ordered; AWS SGs are an unordered most-permissive union, so shadowing is
meaningless cloud-side). Categories B and D are *cross-domain*: the
cloud permits a packet the on-prem policy denies, whether by an explicit
boundary deny (B) or by the on-prem materialised default deny after a
unilateral change (D).

Determinism: every pair is generated from an integer seed derived purely
arithmetically from the run seed, the category and the index, so the
whole corpus is reproducible for Chapter 4 from a single command
(`python -m cdpi.corpus.generator`). No reliance on salted string
hashing or wall-clock entropy.
"""

from __future__ import annotations

import ipaddress
import json
import random
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Tuple

# ---------------------------------------------------------------------------
# Fixed corpus parameters (proposal, constraint 7). Do not "improve" these.
# ---------------------------------------------------------------------------
CATEGORIES = ("A", "B", "C", "D")
CATEGORY_NAMES = {
    "A": "conflict-free",
    "B": "permit/deny boundary conflict",
    "C": "shadow rule",
    "D": "policy drift",
}
PAIRS_PER_CATEGORY = 25
DEFAULT_SEED = 6892          # ISR 6892 (proposal registration); documented
                            # constant so the corpus is reproducible.

# Common boundary services (name, port, protocol). Ports are emitted
# numerically in the Cisco half so any service round-trips regardless of
# the parser's named-port table.
_SERVICES: Tuple[Tuple[str, int, str], ...] = (
    ("https", 443, "tcp"),
    ("http", 80, "tcp"),
    ("ssh", 22, "tcp"),
    ("rdp", 3389, "tcp"),
    ("mysql", 3306, "tcp"),
    ("postgresql", 5432, "tcp"),
    ("smtp", 25, "tcp"),
    ("ldaps", 636, "tcp"),
    ("https-alt", 8443, "tcp"),
    ("imaps", 993, "tcp"),
    ("dns", 53, "udp"),
    ("ntp", 123, "udp"),
    ("snmp", 161, "udp"),
)
# Services that represent administrative / data-plane exposure: the kind
# of port a boundary ACL is most likely to deny outright (category B) and
# that must never silently leak into the cloud.
_SENSITIVE: Tuple[Tuple[str, int, str], ...] = (
    ("ssh", 22, "tcp"),
    ("rdp", 3389, "tcp"),
    ("mysql", 3306, "tcp"),
    ("postgresql", 5432, "tcp"),
    ("telnet", 23, "tcp"),
)
# Ports usable as a shadowed deny inside a [1, 1024] permit window (C).
_LOW_PORTS = (22, 23, 80, 110, 143, 389, 443, 636, 993)


# ---------------------------------------------------------------------------
# Small value types
# ---------------------------------------------------------------------------
@dataclass
class _Svc:
    name: str
    port: int
    proto: str
    src: ipaddress.IPv4Network
    dst: ipaddress.IPv4Network


@dataclass
class GeneratedPair:
    """In-memory result for one corpus pair, prior to serialisation."""
    pair_id: str
    category: str
    cisco_cfg: str
    aws_spec: dict
    intended: dict


# ---------------------------------------------------------------------------
# Address / line formatting helpers
# ---------------------------------------------------------------------------
def _wildcard(net: ipaddress.IPv4Network) -> str:
    """Cisco inverse mask for a contiguous prefix (e.g. /24 -> 0.0.0.255)."""
    hostbits = (1 << (32 - net.prefixlen)) - 1
    return str(ipaddress.IPv4Address(hostbits))


def _cisco_addr(net: ipaddress.IPv4Network) -> str:
    if net.prefixlen == 0:
        return "any"
    if net.prefixlen == 32:
        return f"host {net.network_address}"
    return f"{net.network_address} {_wildcard(net)}"


def _cisco_match(action: str, proto: str, src: ipaddress.IPv4Network,
                 dst: ipaddress.IPv4Network, *, port=None,
                 prange=None) -> str:
    parts = [action, proto, _cisco_addr(src), _cisco_addr(dst)]
    if proto in ("tcp", "udp"):
        if prange is not None:
            parts.append(f"range {prange[0]} {prange[1]}")
        elif port is not None:
            parts.append(f"eq {port}")
    return " ".join(parts)


def _aws_rule(proto: str, src: ipaddress.IPv4Network, port=None,
              prange=None, *, direction="ingress", description="") -> dict:
    if proto == "-1":
        lo, hi = None, None
    elif prange is not None:
        lo, hi = prange
    else:
        lo = hi = port
    return {
        "direction": direction,
        "protocol": proto,
        "from_port": lo,
        "to_port": hi,
        "cidr": str(src),
        "description": description,
    }


def _default_egress() -> dict:
    # AWS default SG egress: allow all outbound. Recorded so the export
    # script reproduces a realistic group rather than an empty one.
    return _aws_rule("-1", ipaddress.ip_network("0.0.0.0/0"),
                     direction="egress",
                     description="default egress allow-all")


# ---------------------------------------------------------------------------
# Per-pair parameter sampling
# ---------------------------------------------------------------------------
def _pair_seed(seed: int, category: str, index: int) -> int:
    """Purely arithmetic, salt-free derivation (reproducible)."""
    cat = CATEGORIES.index(category)
    return seed * 100_000 + cat * 1_000 + index


def _sample_topology(rng: random.Random):
    """A protected cloud subnet plus one or two on-prem partner subnets."""
    protected = ipaddress.ip_network(
        f"172.16.{rng.randint(0, 254)}.0/24")
    partner = ipaddress.ip_network(
        f"10.{rng.choice((0, 1, 2))}.{rng.randint(0, 254)}.0/24")
    # a second, distinct partner used by the shadow construction (C)
    while True:
        partner2 = ipaddress.ip_network(
            f"10.{rng.choice((3, 4, 5))}.{rng.randint(0, 254)}.0/24")
        if partner2 != partner:
            break
    return protected, partner, partner2


def _sample_base(rng: random.Random, protected, partner) -> List[_Svc]:
    """The shared, consistent allow-set both domains agree on."""
    k = rng.randint(5, 9)
    chosen = rng.sample(_SERVICES, k)
    return [_Svc(n, p, pr, partner, protected) for (n, p, pr) in chosen]


def _base_lines_and_aws(base: List[_Svc]) -> Tuple[List[str], List[dict]]:
    lines, aws = [], []
    for s in base:
        lines.append(_cisco_match("permit", s.proto, s.src, s.dst,
                                  port=s.port))
        aws.append(_aws_rule(s.proto, s.src, port=s.port,
                             description=f"base permit {s.name}"))
    return lines, aws


# ---------------------------------------------------------------------------
# Category builders -- each returns (cisco_lines, aws_ingress, intended_core)
# `cisco_lines` is the final ordered list of permit/deny lines; the parser
# assigns rule.order by position, so recorded orders are list indices.
# ---------------------------------------------------------------------------
def _build_A(rng, protected, partner, partner2):
    base = _sample_base(rng, protected, partner)
    lines, aws = _base_lines_and_aws(base)
    # one or two honoured denies: sensitive ports the cloud also withholds.
    # Exclude ports already permitted in the base set so the deny is fully
    # reachable (no incidental shadow) and category A stays pristine.
    base_ports = {s.port for s in base}
    pool = [s for s in _SENSITIVE if s[1] not in base_ports]
    honoured = []
    for name, port, proto in rng.sample(pool, min(len(pool), rng.randint(1, 2))):
        line = _cisco_match("deny", proto, ipaddress.ip_network("0.0.0.0/0"),
                            protected, port=port)
        honoured.append({"order": len(lines), "line": line,
                         "role": "honoured-deny",
                         "note": f"deny {proto}/{port}; cloud does not "
                                 f"permit it, so the deny is respected"})
        lines.append(line)
    core = {
        "conflict_present": False,
        "conflict_domain": "none",
        "conflict_type": "none",
        "rationale": "On-prem permits and denies are mirrored by the "
                     "cloud SG; no cloud rule reaches a denied region.",
        "involved_rules": {"cisco": honoured, "aws": []},
    }
    return lines, aws, core


def _build_B(rng, protected, partner, partner2):
    base = _sample_base(rng, protected, partner)
    base_lines, aws = _base_lines_and_aws(base)
    name, port, proto = rng.choice(_SENSITIVE)
    # explicit boundary deny intent, placed first (denies read first is
    # idiomatic and keeps it un-shadowed by the base permits)
    deny_line = _cisco_match("deny", proto,
                             ipaddress.ip_network("0.0.0.0/0"),
                             protected, port=port)
    lines = [deny_line] + base_lines
    # the cloud violates the intent: allow that port from anywhere
    leak_src = ipaddress.ip_network("0.0.0.0/0")
    aws_leak = _aws_rule(proto, leak_src, port=port,
                         description=f"CONFLICT allow {name} ({proto}/{port})")
    aws.append(aws_leak)
    core = {
        "conflict_present": True,
        "conflict_domain": "cross-domain",
        "conflict_type": "boundary_permit_deny",
        "rationale": f"Cloud SG permits {proto}/{port} from 0.0.0.0/0 to "
                     f"the protected subnet, which the on-prem boundary ACL "
                     f"explicitly denies.",
        "involved_rules": {
            "cisco": [{"order": 0, "line": deny_line, "role": "deny-intent"}],
            "aws": [{**aws_leak, "role": "conflicting-allow"}],
        },
    }
    return lines, aws, core


def _build_C(rng, protected, partner, partner2):
    base = _sample_base(rng, protected, partner)
    base_lines, aws = _base_lines_and_aws(base)
    # broad earlier permit over a window [1, 1024] from a DISTINCT partner
    # so it shadows only the intended later rule, not the base permits.
    lo, hi = 1, 1024
    broad = _cisco_match("permit", "tcp", partner2, protected,
                         prange=(lo, hi))
    shadowed_port = rng.choice(_LOW_PORTS)
    shadowed = _cisco_match("deny", "tcp", partner2, protected,
                            port=shadowed_port)
    lines = [broad] + base_lines + [shadowed]
    shadowed_order = len(lines) - 1
    # mirror the effective on-prem permit cloud-side so the ONLY finding is
    # the intra-domain shadow (no incidental cross-domain drift).
    aws.append(_aws_rule("tcp", partner2, prange=(lo, hi),
                        description="mirror of broad permit (shadow context)"))
    core = {
        "conflict_present": True,
        "conflict_domain": "onprem",
        "conflict_type": "shadow",
        "rationale": f"On-prem ACL line {shadowed_order} (deny tcp/"
                     f"{shadowed_port}) is unreachable: line 0 (permit tcp "
                     f"{lo}-{hi}) already matches its entire packet space "
                     f"under first-match-wins.",
        "involved_rules": {
            "cisco": [
                {"order": 0, "line": broad, "role": "shadowing"},
                {"order": shadowed_order, "line": shadowed,
                 "role": "shadowed"},
            ],
            "aws": [],
        },
    }
    return lines, aws, core


def _build_D(rng, protected, partner, partner2, index):
    base = _sample_base(rng, protected, partner)
    if index % 2 == 0:
        return _build_D_cidr(rng, protected, partner, base)
    return _build_D_service(rng, protected, partner, base)


def _build_D_cidr(rng, protected, partner, base):
    """CIDR narrowed on the on-prem side only; cloud still permits the
    full /24, so the upper /25 is permitted in cloud but denied on-prem."""
    drift = rng.randrange(len(base))
    halves = list(partner.subnets(new_prefix=25))
    narrowed = halves[0]                 # on-prem keeps only the lower half
    lines, aws = [], []
    drifted_cisco = drifted_aws = None
    for i, s in enumerate(base):
        if i == drift:
            line = _cisco_match("permit", s.proto, narrowed, s.dst,
                                port=s.port)
            rule = _aws_rule(s.proto, partner, port=s.port,
                            description=f"DRIFT allow {s.name} on full /24")
            drifted_cisco = {"order": i, "line": line,
                             "role": "narrowed-permit"}
            drifted_aws = {**rule, "role": "stale-broad-allow"}
        else:
            line = _cisco_match("permit", s.proto, s.src, s.dst, port=s.port)
            rule = _aws_rule(s.proto, s.src, port=s.port,
                            description=f"base permit {s.name}")
        lines.append(line)
        aws.append(rule)
    svc = base[drift]
    core = {
        "conflict_present": True,
        "conflict_domain": "cross-domain",
        "conflict_type": "drift_cidr",
        "rationale": f"CIDR drift: on-prem permit for {svc.proto}/{svc.port} "
                     f"was narrowed to {narrowed}; the cloud SG still allows "
                     f"the full {partner}, so {halves[1]} is permitted in "
                     f"cloud but denied by the on-prem default deny.",
        "involved_rules": {"cisco": [drifted_cisco], "aws": [drifted_aws]},
    }
    return lines, aws, core


def _build_D_service(rng, protected, partner, base):
    """A service was decommissioned on the on-prem side (permit removed,
    no explicit deny) but still allowed in the cloud. Distinct from B:
    there is no boundary deny line, only the materialised default deny."""
    lines, aws = _base_lines_and_aws(base)
    # pick a service NOT already in the base set to add cloud-only
    used = {s.port for s in base}
    candidates = [s for s in _SERVICES if s[1] not in used] or list(_SERVICES)
    name, port, proto = rng.choice(candidates)
    stale = _aws_rule(proto, partner, port=port,
                     description=f"DRIFT allow {name} (removed on-prem)")
    aws.append(stale)
    core = {
        "conflict_present": True,
        "conflict_domain": "cross-domain",
        "conflict_type": "drift_service",
        "rationale": f"Service drift: the on-prem ACL no longer permits "
                     f"{proto}/{port} (rule removed); the cloud SG still "
                     f"allows it, so it is permitted in cloud but denied by "
                     f"the on-prem default deny.",
        "involved_rules": {
            "cisco": [],
            "aws": [{**stale, "role": "stale-allow"}],
        },
    }
    return lines, aws, core


_BUILDERS = {"A": _build_A, "B": _build_B, "C": _build_C}


# ---------------------------------------------------------------------------
# Assembly
# ---------------------------------------------------------------------------
def _compose_cisco(acl: str, hostname: str, lines: List[str]) -> str:
    body = "\n".join(f" {ln}" for ln in lines)
    return (
        f"hostname {hostname}\n"
        f"!\n"
        f"ip access-list extended {acl}\n"
        f"{body}\n"
        f"!\n"
        f"interface GigabitEthernet0/1\n"
        f" description hybrid-cloud boundary uplink\n"
        f" ip access-group {acl} in\n"
        f"!\n"
    )


def generate_pair(seed: int, category: str, index: int) -> GeneratedPair:
    """Build a single reproducible corpus pair (index is 1-based)."""
    if category not in CATEGORIES:
        raise ValueError(f"unknown category: {category}")
    pair_id = f"{category}{index:02d}"
    rng = random.Random(_pair_seed(seed, category, index))
    protected, partner, partner2 = _sample_topology(rng)

    if category == "D":
        lines, aws_ingress, core = _build_D(rng, protected, partner,
                                            partner2, index)
    else:
        lines, aws_ingress, core = _BUILDERS[category](
            rng, protected, partner, partner2)

    acl = f"HYBRID-{pair_id}"
    cisco_cfg = _compose_cisco(acl, f"edge-{pair_id.lower()}", lines)

    aws_spec = {
        "group_name": f"cdpi-{pair_id}",
        "description": (f"CDPI corpus pair {pair_id} "
                        f"({CATEGORY_NAMES[category]}); sandbox ingress "
                        f"filter for {protected}"),
        "vpc_name": "cdpi-sandbox",
        "region": "eu-north-1",
        "protected_cidr": str(protected),
        "ingress": aws_ingress,
        "egress": [_default_egress()],
    }

    intended = {
        "pair_id": pair_id,
        "category": category,
        "category_name": CATEGORY_NAMES[category],
        "seed": seed,
        "pair_seed": _pair_seed(seed, category, index),
        "acl_name": acl,
        "protected_cidr": str(protected),
        "partner_cidr": str(partner),
        "cisco_rule_count": len(lines),
        "aws_ingress_count": len(aws_ingress),
        **core,
    }
    return GeneratedPair(pair_id, category, cisco_cfg, aws_spec, intended)


def generate_all(seed: int = DEFAULT_SEED) -> List[GeneratedPair]:
    """All 100 pairs, 25 per category, in deterministic order."""
    pairs = []
    for category in CATEGORIES:
        for index in range(1, PAIRS_PER_CATEGORY + 1):
            pairs.append(generate_pair(seed, category, index))
    return pairs


def _write_pair(dev_dir: Path, pair: GeneratedPair) -> Path:
    d = dev_dir / f"pair_{pair.pair_id}"
    d.mkdir(parents=True, exist_ok=True)
    (d / "cisco.cfg").write_text(pair.cisco_cfg, encoding="utf-8")
    (d / "aws_spec.json").write_text(
        json.dumps(pair.aws_spec, indent=2) + "\n", encoding="utf-8")
    (d / "intended.json").write_text(
        json.dumps(pair.intended, indent=2) + "\n", encoding="utf-8")
    return d


def write_corpus(out_root: Path, seed: int = DEFAULT_SEED,
                 clean: bool = True) -> Path:
    """Generate the full development corpus under `out_root/dev`.

    The held-out partition (CLAUDE.md constraint 7) is NOT created here:
    that split is work-plan activity O1.6 and `corpus/heldout/` stays
    sealed until milestone M5.
    """
    out_root = Path(out_root)
    dev_dir = out_root / "dev"
    if clean and dev_dir.exists():
        # only ever touches the dev partition; never heldout
        shutil.rmtree(dev_dir)
    dev_dir.mkdir(parents=True, exist_ok=True)
    for pair in generate_all(seed):
        _write_pair(dev_dir, pair)
    return dev_dir


def main() -> None:
    repo_root = Path(__file__).resolve().parents[3]
    dev_dir = write_corpus(repo_root / "corpus", seed=DEFAULT_SEED)
    pairs = generate_all(DEFAULT_SEED)
    counts: Dict[str, int] = {c: 0 for c in CATEGORIES}
    for p in pairs:
        counts[p.category] += 1
    print(f"Wrote {len(pairs)} pairs to {dev_dir} "
          f"(seed {DEFAULT_SEED}): "
          + ", ".join(f"{c}={counts[c]}" for c in CATEGORIES))


if __name__ == "__main__":
    main()
