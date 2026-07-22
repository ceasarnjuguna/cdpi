"""O1.4 tests: the corpus generator.

Verifies the deliverable described in the work plan (O1.4): 100
configuration pairs, 25 per category, each a hybrid boundary whose Cisco
half round-trips through the existing parser and whose constructed
conflict is genuine in CPM terms. The held-out partition is deliberately
NOT generated here (O1.6 / milestone M5).

The cloud half is validated by reconstructing the
describe-security-groups response the sandbox export WOULD yield from the
spec, in memory only, and feeding it to the real AwsSgParser. No
describe-security-groups JSON is written to the corpus (cloud halves
must be genuine exports).
"""

import ipaddress
import json

import pytest

from cdpi.cpm import Action, Domain, Protocol
from cdpi.parsers.cisco import CiscoAclParser
from cdpi.parsers.aws import AwsSgParser
from cdpi.corpus import generator as gen


# --------------------------------------------------------------- helpers --
def _host(cidr: str, offset: int = 10) -> ipaddress.IPv4Address:
    net = ipaddress.ip_network(cidr)
    if cidr == "0.0.0.0/0":
        return ipaddress.IPv4Address("203.0.113.5")   # TEST-NET-3
    if net.prefixlen == 32:
        return net.network_address
    return net.network_address + offset


def _spec_to_describe(spec: dict) -> dict:
    """Reconstruct the boto3 describe-security-groups shape the sandbox
    export would produce from this declarative spec (test-only; never
    written to disk)."""
    def perm(r):
        d = {"IpProtocol": r["protocol"],
             "IpRanges": [{"CidrIp": r["cidr"]}]}
        if r["protocol"] != "-1":
            d["FromPort"], d["ToPort"] = r["from_port"], r["to_port"]
        return d
    return {"SecurityGroups": [{
        "GroupId": spec["group_name"],
        "GroupName": spec["group_name"],
        "IpPermissions": [perm(r) for r in spec["ingress"]],
        "IpPermissionsEgress": [perm(r) for r in spec["egress"]],
    }]}


def _rule_matches(rule, s, d, proto, port) -> bool:
    pe = Protocol(proto)
    proto_ok = (rule.protocol == pe or rule.protocol == Protocol.ANY
                or pe == Protocol.ANY)
    port_ok = rule.port_start <= port <= rule.port_end
    src_ok = any(s in n for n in rule.src)
    dst_ok = any(d in n for n in rule.dst)
    return proto_ok and port_ok and src_ok and dst_ok


def _onprem_decision(policy, s, d, proto, port) -> Action:
    """First-match-wins evaluation (Cisco semantics)."""
    for rule in policy.rules:
        if _rule_matches(rule, s, d, proto, port):
            return rule.action
    return Action.DENY


def _cloud_permits(policy, s, d, proto, port) -> bool:
    """Most-permissive-union evaluation (AWS SG semantics)."""
    return any(r.action == Action.PERMIT and _rule_matches(r, s, d, proto, port)
               for r in policy.rules)


def _covers(a, b) -> bool:
    """Does rule a's packet space fully contain rule b's? (shadow test)"""
    proto_ok = a.protocol == Protocol.ANY or a.protocol == b.protocol
    port_ok = a.port_start <= b.port_start and b.port_end <= a.port_end
    src_ok = all(any(nb.subnet_of(na) for na in a.src) for nb in b.src)
    dst_ok = all(any(nb.subnet_of(na) for na in a.dst) for nb in b.dst)
    return proto_ok and port_ok and src_ok and dst_ok


def _conflict_packet(intended):
    """Representative (src, dst, proto, port) the cloud permits but the
    on-prem policy denies, derived from the recorded conflict."""
    dst = _host(intended["protected_cidr"], 10)
    aws = intended["involved_rules"]["aws"][0]
    proto, port = aws["protocol"], aws["from_port"]
    ct = intended["conflict_type"]
    if ct == "boundary_permit_deny":
        src = ipaddress.IPv4Address("203.0.113.5")
    elif ct == "drift_cidr":
        partner = ipaddress.ip_network(intended["partner_cidr"])
        upper = list(partner.subnets(new_prefix=25))[1]
        src = upper.network_address + 5
    elif ct == "drift_service":
        src = _host(intended["partner_cidr"], 10)
    else:
        raise AssertionError(f"unexpected cross-domain type: {ct}")
    return src, dst, proto, port


# ------------------------------------------------------------- fixtures --
@pytest.fixture(scope="module")
def pairs():
    return gen.generate_all(gen.DEFAULT_SEED)


@pytest.fixture(scope="module")
def written(tmp_path_factory):
    root = tmp_path_factory.mktemp("corpus_root")
    dev = gen.write_corpus(root, seed=gen.DEFAULT_SEED)
    return root, dev


# ------------------------------------------------------------ structure --
def test_total_and_per_category_counts(pairs):
    assert len(pairs) == 100
    counts = {c: 0 for c in gen.CATEGORIES}
    for p in pairs:
        counts[p.category] += 1
    assert counts == {c: gen.PAIRS_PER_CATEGORY for c in gen.CATEGORIES}


def test_pair_ids_are_unique_and_well_formed(pairs):
    ids = [p.pair_id for p in pairs]
    assert len(set(ids)) == 100
    for c in gen.CATEGORIES:
        assert f"{c}01" in ids and f"{c}25" in ids


def test_files_written_and_heldout_absent(written):
    root, dev = written
    dirs = sorted(p.name for p in dev.iterdir() if p.is_dir())
    assert len(dirs) == 100
    for d in dev.iterdir():
        for fn in ("cisco.cfg", "aws_spec.json", "intended.json"):
            assert (d / fn).is_file(), f"{d.name} missing {fn}"
    # constraint 7: the held-out partition must not be created by O1.4
    assert not (root / "heldout").exists()


def test_rule_counts_in_realistic_band(pairs):
    for p in pairs:
        n_cisco = p.intended["cisco_rule_count"]
        n_aws = p.intended["aws_ingress_count"]
        assert 5 <= n_cisco <= 15, f"{p.pair_id}: {n_cisco} cisco rules"
        assert 5 <= n_aws <= 15, f"{p.pair_id}: {n_aws} aws rules"


# ----------------------------------------------------------- round-trip --
def test_every_cisco_config_round_trips(pairs):
    """Core O1.4 requirement: each generated Cisco config parses cleanly."""
    for p in pairs:
        policies = CiscoAclParser(p.cisco_cfg).policies()
        assert len(policies) == 1, p.pair_id
        pol = policies[0]
        assert pol.domain == Domain.ONPREM
        # parsed rules = emitted lines + 1 materialised implicit deny
        assert len(pol.rules) == p.intended["cisco_rule_count"] + 1, p.pair_id
        assert pol.rules[-1].action == Action.DENY
        assert "implicit deny" in pol.rules[-1].source_ref
        assert [r.order for r in pol.rules] == list(range(len(pol.rules)))


def test_every_aws_spec_is_coherent_and_parses(pairs):
    for p in pairs:
        spec = p.aws_spec
        assert spec["vpc_name"] == "cdpi-sandbox"
        assert spec["region"] == "eu-north-1"
        assert isinstance(spec["ingress"], list) and spec["ingress"]
        for r in spec["ingress"]:
            assert {"direction", "protocol", "from_port", "to_port",
                    "cidr", "description"} <= set(r)
            assert r["direction"] == "ingress"
            ipaddress.ip_network(r["cidr"])      # valid CIDR
        # the reconstructed export parses through the real AWS translator
        cloud = AwsSgParser(_spec_to_describe(spec)).policies()
        assert len(cloud) == 1 and cloud[0].domain == Domain.CLOUD


# ---------------------------------------------------------- determinism --
def test_generation_is_deterministic():
    a = gen.generate_all(gen.DEFAULT_SEED)
    b = gen.generate_all(gen.DEFAULT_SEED)
    assert [x.cisco_cfg for x in a] == [x.cisco_cfg for x in b]
    assert [x.aws_spec for x in a] == [x.aws_spec for x in b]
    assert [x.intended for x in a] == [x.intended for x in b]


def test_different_seed_changes_corpus():
    a = gen.generate_all(gen.DEFAULT_SEED)
    b = gen.generate_all(gen.DEFAULT_SEED + 1)
    assert [x.cisco_cfg for x in a] != [x.cisco_cfg for x in b]


def test_written_files_match_in_memory(written, pairs):
    _, dev = written
    by_id = {p.pair_id: p for p in pairs}
    for d in dev.iterdir():
        pid = d.name.removeprefix("pair_")
        assert d / "cisco.cfg"
        assert (d / "cisco.cfg").read_text(encoding="utf-8") == \
            by_id[pid].cisco_cfg
        assert json.loads((d / "intended.json").read_text(encoding="utf-8")) \
            == by_id[pid].intended


# -------------------------------------------------------- intended.json --
_VALID_TYPES = {"none", "boundary_permit_deny", "shadow",
                "drift_cidr", "drift_service"}


def test_intended_schema(pairs):
    for p in pairs:
        it = p.intended
        assert it["pair_id"] == p.pair_id
        assert it["category"] == p.category
        assert it["conflict_type"] in _VALID_TYPES
        assert isinstance(it["conflict_present"], bool)
        assert it["conflict_domain"] in {"none", "onprem", "cross-domain"}
        assert it["rationale"] and isinstance(it["rationale"], str)
        assert "cisco" in it["involved_rules"]
        assert "aws" in it["involved_rules"]
        # category A is the only conflict-free class
        assert it["conflict_present"] == (p.category != "A")


# --------------------------------------------- conflicts are genuine -----
def test_category_B_conflicts_are_genuine(pairs):
    for p in (x for x in pairs if x.category == "B"):
        onprem = CiscoAclParser(p.cisco_cfg).policies()[0]
        cloud = AwsSgParser(_spec_to_describe(p.aws_spec)).policies()[0]
        s, d, proto, port = _conflict_packet(p.intended)
        assert _onprem_decision(onprem, s, d, proto, port) == Action.DENY, \
            p.pair_id
        assert _cloud_permits(cloud, s, d, proto, port), p.pair_id


def test_category_D_drift_is_genuine(pairs):
    seen_types = set()
    for p in (x for x in pairs if x.category == "D"):
        seen_types.add(p.intended["conflict_type"])
        onprem = CiscoAclParser(p.cisco_cfg).policies()[0]
        cloud = AwsSgParser(_spec_to_describe(p.aws_spec)).policies()[0]
        s, d, proto, port = _conflict_packet(p.intended)
        assert _onprem_decision(onprem, s, d, proto, port) == Action.DENY, \
            p.pair_id
        assert _cloud_permits(cloud, s, d, proto, port), p.pair_id
    # both drift variants are exercised across the 25 D pairs
    assert seen_types == {"drift_cidr", "drift_service"}


def test_category_C_shadow_is_genuine(pairs):
    for p in (x for x in pairs if x.category == "C"):
        pol = CiscoAclParser(p.cisco_cfg).policies()[0]
        inv = p.intended["involved_rules"]["cisco"]
        shadowing = next(r for r in inv if r["role"] == "shadowing")
        shadowed = next(r for r in inv if r["role"] == "shadowed")
        i, j = shadowing["order"], shadowed["order"]
        assert i < j, p.pair_id          # earlier rule wins first-match
        assert _covers(pol.rules[i], pol.rules[j]), p.pair_id


def test_category_A_is_conflict_free(pairs):
    """No cloud-permitted packet is denied by the on-prem policy."""
    for p in (x for x in pairs if x.category == "A"):
        onprem = CiscoAclParser(p.cisco_cfg).policies()[0]
        for r in p.aws_spec["ingress"]:
            s = _host(r["cidr"], 10)
            d = _host(p.aws_spec["protected_cidr"], 10)
            assert _onprem_decision(onprem, s, d, r["protocol"],
                                    r["from_port"]) == Action.PERMIT, \
                f"{p.pair_id}: cloud allows {r['protocol']}/{r['from_port']} " \
                f"but on-prem denies it"
