"""O2 engine tests: two-pass verification (graph candidates + SMT).

Fixtures are hand-crafted (not corpus-derived) and pass through the
real O1.2 parsers, so the engine is exercised on the same CPM objects
it meets on real pairs. The protected estate in every fixture is
172.16.1.0/24 behind an ingress boundary ACL, mirroring the corpus
shape without reusing any corpus content.
"""

import ipaddress
import json
from pathlib import Path

import pytest
import z3

from cdpi.engine import verify_pair
from cdpi.engine import graph_pass, smt_pass
from cdpi.parsers.aws import AwsSgParser
from cdpi.parsers.cisco import CiscoAclParser


# ------------------------------------------------------------- fixtures --
def _cisco_cfg(acl_lines):
    body = "\n".join(f" {line}" for line in acl_lines)
    return ("hostname edge-fixture\n"
            "!\n"
            "ip access-list extended HYBRID-FIX\n"
            f"{body}\n"
            "!\n"
            "interface GigabitEthernet0/1\n"
            " ip access-group HYBRID-FIX in\n"
            "!\n")


def _sg_export(ingress):
    """describe-security-groups shape; `ingress` is a list of
    (protocol, from_port, to_port, cidr, description) tuples."""
    perms = [{"IpProtocol": proto, "FromPort": lo, "ToPort": hi,
              "UserIdGroupPairs": [], "Ipv6Ranges": [], "PrefixListIds": [],
              "IpRanges": [{"Description": desc, "CidrIp": cidr}]}
             for proto, lo, hi, cidr, desc in ingress]
    return {"SecurityGroups": [{
        "GroupId": "sg-fixture01", "GroupName": "cdpi-fixture",
        "Description": "engine test fixture",
        "IpPermissions": perms,
        "IpPermissionsEgress": [{
            "IpProtocol": "-1", "UserIdGroupPairs": [], "Ipv6Ranges": [],
            "PrefixListIds": [],
            "IpRanges": [{"Description": "default egress allow-all",
                          "CidrIp": "0.0.0.0/0"}]}],
    }]}


def _write_pair(tmp_path, acl_lines, ingress):
    pair = tmp_path / "pair_T01"
    pair.mkdir()
    (pair / "cisco.cfg").write_text(_cisco_cfg(acl_lines), encoding="utf-8")
    (pair / "aws_export.json").write_text(json.dumps(_sg_export(ingress)),
                                          encoding="utf-8")
    return pair


def _rules_by_ref(pair):
    onprem = CiscoAclParser((pair / "cisco.cfg").read_text()).policies()
    cloud = AwsSgParser((pair / "aws_export.json").read_text()).policies()
    return {r.source_ref: r for p in onprem + cloud for r in p.rules}


def _witness_within(witness, rule):
    """The witness packet lies inside the rule's packet space."""
    src = ipaddress.ip_address(witness.src_ip)
    dst = ipaddress.ip_address(witness.dst_ip)
    proto_ok = rule.protocol.value in ("ip", witness.protocol)
    return (proto_ok
            and rule.port_start <= witness.port <= rule.port_end
            and any(src in n for n in rule.src)
            and any(dst in n for n in rule.dst))


# Reusable fixture shapes
_CLEAN_ACL = ["permit tcp 10.0.0.0 0.0.0.255 172.16.1.0 0.0.0.255 eq 443",
              "permit udp 10.0.0.0 0.0.0.255 172.16.1.0 0.0.0.255 eq 53"]
_CLEAN_SG = [("tcp", 443, 443, "10.0.0.0/24", "https"),
             ("udp", 53, 53, "10.0.0.0/24", "dns")]

_B_ACL = ["deny tcp any 172.16.1.0 0.0.0.255 eq 3306",
          "permit tcp 10.0.0.0 0.0.0.255 172.16.1.0 0.0.0.255 eq 443"]
_B_SG = [("tcp", 3306, 3306, "0.0.0.0/0", "CONFLICT mysql"),
         ("tcp", 443, 443, "10.0.0.0/24", "https")]

_MIXED_ACL = ["deny tcp any 172.16.1.0 0.0.0.255 eq 443",
              "permit tcp 10.0.0.0 0.0.0.255 172.16.1.0 0.0.0.255 eq 443"]
_MIXED_SG = [("tcp", 443, 443, "10.0.0.0/24", "https")]


# ------------------------------------------------- clean / over-report ---
def test_clean_pair_reports_no_conflicts(tmp_path):
    pair = _write_pair(tmp_path, _CLEAN_ACL, _CLEAN_SG)
    verdict = verify_pair(pair)
    assert verdict.conflict_present is False
    assert verdict.conflicts == ()
    assert verdict.undecided == ()
    # the graph pass still over-reported and the SMT pass discharged
    assert verdict.graph_candidates == 2


def test_graph_pass_overreports_every_governed_cloud_permit(tmp_path):
    """Soundness posture: each ingress cloud permit yields at least one
    candidate (against the materialised deny) even on a clean pair."""
    pair = _write_pair(tmp_path, _CLEAN_ACL, _CLEAN_SG)
    onprem = CiscoAclParser((pair / "cisco.cfg").read_text()).policies()
    cloud = AwsSgParser((pair / "aws_export.json").read_text()).policies()
    cands = graph_pass.find_candidates(onprem, cloud)
    assert len(cands) == 2
    assert all(c.kind == graph_pass.KIND_BOUNDARY for c in cands)
    assert all(graph_pass.is_materialised_deny(c.onprem_rule) for c in cands)
    assert all(c.source_refs for c in cands)


# ------------------------------------------------------------ category B -
def test_live_explicit_deny_vs_cloud_permit_is_B(tmp_path):
    pair = _write_pair(tmp_path, _B_ACL, _B_SG)
    verdict = verify_pair(pair)
    assert verdict.conflict_present is True
    assert verdict.undecided == ()
    assert len(verdict.conflicts) == 1
    finding = verdict.conflicts[0]
    assert finding.category == "B"

    rules = _rules_by_ref(pair)
    cloud_rule = rules[finding.rules[0]]
    deny_rule = rules[finding.rules[1]]
    assert "3306" in deny_rule.source_ref and deny_rule.source_ref.startswith("HYBRID-FIX:0:")
    # witness verified inside both the deny's and the cloud permit's space
    assert finding.witness is not None
    assert finding.witness.port == 3306
    assert finding.witness.protocol == "tcp"
    assert _witness_within(finding.witness, deny_rule)
    assert _witness_within(finding.witness, cloud_rule)


# ------------------------------------------------------------ category D -
def test_drift_by_missing_permit_is_D(tmp_path):
    pair = _write_pair(
        tmp_path,
        ["permit tcp 10.0.0.0 0.0.0.255 172.16.1.0 0.0.0.255 eq 443"],
        [("tcp", 443, 443, "10.0.0.0/24", "https"),
         ("tcp", 8080, 8080, "10.9.0.0/24", "CONFLICT alt-http")])
    verdict = verify_pair(pair)
    assert len(verdict.conflicts) == 1
    finding = verdict.conflicts[0]
    assert finding.category == "D"
    assert "implicit deny" in finding.rules[1]
    assert finding.witness is not None and finding.witness.port == 8080


def test_drift_by_cidr_narrowing_is_D(tmp_path):
    """On-prem permits a /24; the cloud permits the surrounding /16. The
    witness must come from the uncovered remainder."""
    pair = _write_pair(
        tmp_path,
        ["permit tcp 10.0.0.0 0.0.0.255 172.16.1.0 0.0.0.255 eq 443"],
        [("tcp", 443, 443, "10.0.0.0/16", "wide https")])
    verdict = verify_pair(pair)
    assert len(verdict.conflicts) == 1
    finding = verdict.conflicts[0]
    assert finding.category == "D"
    assert "implicit deny" in finding.rules[1]
    src = ipaddress.ip_address(finding.witness.src_ip)
    assert src in ipaddress.ip_network("10.0.0.0/16")
    assert src not in ipaddress.ip_network("10.0.0.0/24")
    assert finding.witness.port == 443


# ------------------------------------------------------------ category C -
def test_shadowed_rule_is_C_without_witness(tmp_path):
    pair = _write_pair(
        tmp_path,
        ["permit tcp 10.0.0.0 0.0.255.255 172.16.1.0 0.0.0.255 eq 443",
         "permit tcp 10.0.5.0 0.0.0.255 172.16.1.0 0.0.0.255 eq 443"],
        [("tcp", 443, 443, "10.0.0.0/16", "https")])
    verdict = verify_pair(pair)
    assert len(verdict.conflicts) == 1
    finding = verdict.conflicts[0]
    assert finding.category == "C"
    assert finding.witness is None        # UNSAT proof, no model
    assert finding.rules[0].startswith("HYBRID-FIX:0:")   # the cover
    assert finding.rules[-1].startswith("HYBRID-FIX:1:")  # the shadowed rule


def test_partial_overlap_is_a_candidate_but_not_confirmed(tmp_path):
    """A later rule that merely overlaps (but stays reachable) must be
    flagged by pass 1 and discharged by pass 2."""
    pair = _write_pair(
        tmp_path,
        ["permit tcp 10.0.0.0 0.0.0.255 172.16.1.0 0.0.0.255 eq 443",
         "permit tcp 10.0.0.0 0.0.255.255 172.16.1.0 0.0.0.255 eq 443"],
        [("tcp", 443, 443, "10.0.0.0/16", "https")])
    onprem = CiscoAclParser((pair / "cisco.cfg").read_text()).policies()
    cloud = AwsSgParser((pair / "aws_export.json").read_text()).policies()
    cands = graph_pass.find_candidates(onprem, cloud)
    assert any(c.kind == graph_pass.KIND_SHADOW for c in cands)
    verdict = verify_pair(pair)
    assert verdict.conflicts == ()


# ----------------------------------------------------- B12-style mixed ---
def test_mixed_top_deny_shadowing_permit_is_B_plus_C(tmp_path):
    """A top-of-list deny both conflicts with the cloud permit (B) and
    shadows the later on-prem permit (C); both must be reported."""
    pair = _write_pair(tmp_path, _MIXED_ACL, _MIXED_SG)
    verdict = verify_pair(pair)
    assert [f.category for f in verdict.conflicts] == ["B", "C"]

    b, c = verdict.conflicts
    rules = _rules_by_ref(pair)
    deny_rule = rules[b.rules[1]]
    cloud_rule = rules[b.rules[0]]
    assert deny_rule.source_ref.startswith("HYBRID-FIX:0:")
    assert b.witness is not None
    assert _witness_within(b.witness, deny_rule)
    assert _witness_within(b.witness, cloud_rule)
    # the shadowed permit is reported, with the deny as its cover
    assert c.rules[0].startswith("HYBRID-FIX:0:")
    assert c.rules[-1].startswith("HYBRID-FIX:1:")
    assert "permit" in c.rules[-1]


# ------------------------------------------------------------- timeout ---
def test_timed_out_query_is_undecided_not_a_result(tmp_path, monkeypatch):
    """When the solver exhausts its budget the candidate is reported as
    undecided; it must appear neither as a conflict nor as a discharge."""
    monkeypatch.setattr(smt_pass, "_check", lambda solver: z3.unknown)
    pair = _write_pair(tmp_path, _B_ACL, _B_SG)
    verdict = verify_pair(pair)
    assert verdict.conflicts == ()
    assert verdict.conflict_present is None
    assert verdict.verification_status == "inconclusive"
    assert not verdict.verified_conflict_free
    assert verdict.graph_candidates > 0
    assert len(verdict.undecided) == verdict.graph_candidates
    assert all(u.kind and u.rules for u in verdict.undecided)


# -------------------------------------------------------- determinism ----
def test_output_ordering_is_deterministic(tmp_path):
    pair = _write_pair(tmp_path, _MIXED_ACL, _MIXED_SG)
    first = verify_pair(pair)
    second = verify_pair(pair)
    project = lambda v: [(f.category, f.rules, f.witness) for f in v.conflicts]
    assert project(first) == project(second)
    keys = [(f.category, f.rules) for f in first.conflicts]
    assert keys == sorted(keys)


def test_timings_are_recorded_per_pass_and_per_query(tmp_path):
    pair = _write_pair(tmp_path, _B_ACL, _B_SG)
    verdict = verify_pair(pair)
    assert verdict.graph_seconds >= 0.0
    assert verdict.smt_seconds > 0.0
    assert all(f.solver_seconds >= 0.0 for f in verdict.conflicts)


# ------------------------------------------------- direction handling ----
def test_cloud_egress_not_compared_without_onprem_egress_policy(tmp_path):
    """The SG's default egress allow-all has no same-direction on-prem
    policy to drift from, so it must produce no candidates."""
    pair = _write_pair(tmp_path, _CLEAN_ACL, [])
    onprem = CiscoAclParser((pair / "cisco.cfg").read_text()).policies()
    cloud = AwsSgParser((pair / "aws_export.json").read_text()).policies()
    assert graph_pass.find_candidates(onprem, cloud) == ()
    assert verify_pair(pair).conflicts == ()


def test_materialised_deny_is_not_a_shadow_subject():
    """The engine-materialised final deny overlaps every earlier rule by
    construction; treating it as shadowable would be noise."""
    onprem = CiscoAclParser(_cisco_cfg(["permit tcp any any eq 22"])).policies()
    cands = graph_pass.find_candidates(onprem, [])
    assert not any(c.kind == graph_pass.KIND_SHADOW for c in cands)


# ------------------------------------------------------------ blinding ---
def test_engine_ignores_ground_truth_files_in_pair_dir(tmp_path):
    """Unparseable ground-truth and annotation files in the pair
    directory must not disturb verification: the engine never opens
    them. (All other tests run without intended.json present at all,
    covering the absent case.)"""
    pair = _write_pair(tmp_path, _B_ACL, _B_SG)
    for name in ("intended.json", "label_step1.json", "label_final.json"):
        (pair / name).write_text("{{{ not json", encoding="utf-8")
    verdict = verify_pair(pair)
    assert [f.category for f in verdict.conflicts] == ["B"]


def test_engine_package_sources_are_blind():
    """Seal/blinding discipline extended to the engine package: its
    sources must never mention ground-truth, annotation or sealed-set
    artefacts (complements the repo-wide seal test in
    test_o1_partition.py)."""
    engine_dir = Path(__file__).resolve().parents[1] / "src" / "cdpi" / "engine"
    assert engine_dir.is_dir()
    for py in engine_dir.glob("*.py"):
        text = py.read_text(encoding="utf-8").lower()
        for token in ("intended", "label", "heldout"):
            assert token not in text, f"{py.name} mentions {token!r}"
