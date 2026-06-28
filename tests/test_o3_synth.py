"""O3 synthesis spike tests: Category B MaxSMT repair + reverify.

Fixtures are hand-crafted Category B configuration pairs (no corpus
content) that pass through the real O1.2 parsers, the real O2 engine, and
the spike's repair/reverify. Coverage:

  * three distinct Category B pairs - removal, narrowing, and a
    multi-permit pair - each repaired and confirmed RESOLVED by the
    existing engine;
  * the security-preserving / repair-direction guarantee: the repair
    TIGHTENS (the patched model is not more permissive than the original on
    the conflicting traffic) and never touches the stricter on-prem side;
  * the four-type failure taxonomy: a forced timeout (-> timeout), a forced
    unsat (-> semantic), and a no-op repair (-> regression);
  * the spike refuses non-B findings and the runner stays dev-sealed.
"""

import ipaddress
from pathlib import Path

import pytest
import z3

from cdpi.cpm import Action, Direction, Domain
from cdpi.engine import verify_policies
from cdpi.parsers.aws import AwsSgParser
from cdpi.parsers.cisco import CiscoAclParser
from cdpi.synth import synth_pass, shadow_pass       # submodules, for monkeypatch
from cdpi.synth import (MOVE_REMOVE, MOVE_REORDER, RepairResult,
                        STATUS_INSECURE, STATUS_SYNTHESISED, STATUS_TIMEOUT,
                        STATUS_UNSAT, TAG_REGRESSION, TAG_SEMANTIC, TAG_TIMEOUT,
                        apply_repair, reverify, reverify_shadow,
                        synthesise_b_repair, synthesise_c_repair,
                        synthesise_d_repair)


# =============================================================== fixtures ==
def _cisco_cfg(acl_lines):
    body = "\n".join(f" {line}" for line in acl_lines)
    return ("hostname edge-fixture\n!\n"
            "ip access-list extended HYBRID-FIX\n"
            f"{body}\n!\n"
            "interface GigabitEthernet0/1\n"
            " ip access-group HYBRID-FIX in\n!\n")


def _sg_export(ingress):
    """`ingress`: list of (protocol, from_port, to_port, cidr, description)."""
    perms = [{"IpProtocol": proto, "FromPort": lo, "ToPort": hi,
              "UserIdGroupPairs": [], "Ipv6Ranges": [], "PrefixListIds": [],
              "IpRanges": [{"Description": desc, "CidrIp": cidr}]}
             for proto, lo, hi, cidr, desc in ingress]
    return {"SecurityGroups": [{
        "GroupId": "sg-fixture01", "GroupName": "cdpi-fixture",
        "Description": "synth test fixture",
        "IpPermissions": perms,
        "IpPermissionsEgress": [{
            "IpProtocol": "-1", "UserIdGroupPairs": [], "Ipv6Ranges": [],
            "PrefixListIds": [],
            "IpRanges": [{"Description": "default egress allow-all",
                          "CidrIp": "0.0.0.0/0"}]}],
    }]}


def _policies(acl_lines, ingress):
    onprem = CiscoAclParser(_cisco_cfg(acl_lines)).policies()
    cloud = AwsSgParser(_sg_export(ingress)).policies()
    return onprem, cloud


def _b_finding(verdict):
    bs = [f for f in verdict.conflicts if f.category == "B"]
    assert bs, "fixture did not produce a Category B finding"
    return bs[0]


def _subset_space(rep, orig) -> bool:
    """rep's matched packet set is a subset of orig's (same direction /
    protocol / destination; port interval and source narrowed only)."""
    return (orig.port_start <= rep.port_start <= rep.port_end <= orig.port_end
            and rep.protocol == orig.protocol
            and rep.direction == orig.direction
            and rep.dst == orig.dst
            and all(any(x.subnet_of(y) for y in orig.src) for x in rep.src))


# Three Category B shapes.
REMOVE_ACL = ["deny tcp any 172.16.1.0 0.0.0.255 eq 3306",
              "permit tcp 10.0.0.0 0.0.0.255 172.16.1.0 0.0.0.255 eq 443"]
REMOVE_SG = [("tcp", 3306, 3306, "0.0.0.0/0", "CONFLICT mysql"),
             ("tcp", 443, 443, "10.0.0.0/24", "https")]

NARROW_ACL = ["deny tcp any 172.16.1.0 0.0.0.255 eq 22",
              "permit tcp 10.0.0.0 0.0.0.255 172.16.1.0 0.0.0.255 range 20 22"]
NARROW_SG = [("tcp", 20, 22, "10.0.0.0/24", "mgmt range incl ssh")]

MULTI_ACL = ["deny tcp any 172.16.1.0 0.0.0.255 eq 3389",
             "permit tcp 10.0.0.0 0.0.0.255 172.16.1.0 0.0.0.255 eq 443"]
MULTI_SG = [("tcp", 3389, 3389, "10.0.0.0/24", "CONFLICT rdp a"),
            ("tcp", 3389, 3389, "0.0.0.0/0", "CONFLICT rdp b"),
            ("tcp", 443, 443, "10.0.0.0/24", "https")]


# ============================================== three B pairs: resolution ==
def test_removal_repair_resolves(tmp_path):
    onprem, cloud = _policies(REMOVE_ACL, REMOVE_SG)
    verdict = verify_policies(onprem, cloud, "REMOVE")
    finding = _b_finding(verdict)

    repair = synthesise_b_repair(onprem, cloud, finding)
    assert repair.status == STATUS_SYNTHESISED
    assert len(repair.removed) == 1 and len(repair.narrowed) == 0

    outcome = reverify(onprem, cloud, repair, finding, verdict, "REMOVE")
    assert outcome.resolved is True
    assert outcome.target_conflict_gone is True
    assert outcome.new_conflicts == ()
    assert outcome.failure_tag is None


def test_narrowing_repair_resolves_and_tightens(tmp_path):
    """The cloud permit covers ports 20-22; only 22 is denied, so the
    minimal repair KEEPS the rule and narrows the port range off 22 rather
    than removing it - and the narrowed rule is strictly tighter."""
    onprem, cloud = _policies(NARROW_ACL, NARROW_SG)
    verdict = verify_policies(onprem, cloud, "NARROW")
    finding = _b_finding(verdict)

    repair = synthesise_b_repair(onprem, cloud, finding)
    assert repair.status == STATUS_SYNTHESISED
    assert len(repair.narrowed) == 1 and len(repair.removed) == 0

    edit = repair.edits[0]
    repaired = edit.repaired_rule()
    # tightens, never loosens: repaired space is a subset of the original
    assert _subset_space(repaired, edit.original)
    # and it no longer permits the denied port (the conflicting traffic)
    assert not (repaired.port_start <= 22 <= repaired.port_end)

    outcome = reverify(onprem, cloud, repair, finding, verdict, "NARROW")
    assert outcome.resolved is True and outcome.new_conflicts == ()


def test_multi_permit_pair_resolves(tmp_path):
    """Two cloud permits both reach the denied port; both must be tightened
    for the conflict to be absent."""
    onprem, cloud = _policies(MULTI_ACL, MULTI_SG)
    verdict = verify_policies(onprem, cloud, "MULTI")
    finding = _b_finding(verdict)

    repair = synthesise_b_repair(onprem, cloud, finding)
    assert repair.status == STATUS_SYNTHESISED
    assert len(repair.removed) == 2          # both rdp permits dropped

    outcome = reverify(onprem, cloud, repair, finding, verdict, "MULTI")
    assert outcome.resolved is True and outcome.new_conflicts == ()


# ===================================== security-preserving repair direction =
def test_repair_only_tightens_the_cloud_side(tmp_path):
    """Every edit targets a cloud PERMIT, every kept rule is a subset of its
    original (no widening), and the on-prem policy is untouched."""
    onprem, cloud = _policies(NARROW_ACL, NARROW_SG)
    verdict = verify_policies(onprem, cloud, "DIR")
    finding = _b_finding(verdict)
    onprem_before = tuple(onprem[0].rules)

    repair = synthesise_b_repair(onprem, cloud, finding)
    for edit in repair.edits:
        assert edit.original.domain is Domain.CLOUD
        assert edit.original.action is Action.PERMIT
        rep = edit.repaired_rule()
        if rep is not None:                  # kept: must not widen
            assert _subset_space(rep, edit.original)
    # the stricter on-prem side was never a decision variable
    assert tuple(onprem[0].rules) == onprem_before


def test_repaired_cloud_no_longer_permits_the_witness(tmp_path):
    """End-to-end tightening: the patched cloud policy does not permit the
    witness packet that proved the conflict."""
    onprem, cloud = _policies(REMOVE_ACL, REMOVE_SG)
    verdict = verify_policies(onprem, cloud, "WIT")
    finding = _b_finding(verdict)
    witness = finding.witness
    assert witness is not None

    repair = synthesise_b_repair(onprem, cloud, finding)
    patched_cloud = apply_repair(cloud, repair)

    def permits(pol, w):
        ip_s = ipaddress.ip_address(w.src_ip)
        ip_d = ipaddress.ip_address(w.dst_ip)
        for r in pol.rules:
            # the witness is an ingress packet: only ingress permits govern it
            if r.action is not Action.PERMIT or r.direction is not Direction.INGRESS:
                continue
            if (r.port_start <= w.port <= r.port_end
                    and (r.protocol.value in ("ip", w.protocol))
                    and any(ip_s in n for n in r.src)
                    and any(ip_d in n for n in r.dst)):
                return True
        return False

    assert any(permits(p, witness) for p in cloud)          # before: permitted
    assert not any(permits(p, witness) for p in patched_cloud)  # after: not


# ================================================== failure taxonomy =======
def test_timeout_is_tagged_timeout(tmp_path, monkeypatch):
    monkeypatch.setattr(synth_pass, "_opt_check", lambda opt: z3.unknown)
    onprem, cloud = _policies(REMOVE_ACL, REMOVE_SG)
    verdict = verify_policies(onprem, cloud, "TO")
    finding = _b_finding(verdict)

    repair = synthesise_b_repair(onprem, cloud, finding)
    assert repair.status == STATUS_TIMEOUT and repair.edits == ()

    outcome = reverify(onprem, cloud, repair, finding, verdict, "TO")
    assert outcome.resolved is False
    assert outcome.failure_tag == TAG_TIMEOUT


def test_unsat_is_tagged_semantic(tmp_path, monkeypatch):
    monkeypatch.setattr(synth_pass, "_opt_check", lambda opt: z3.unsat)
    onprem, cloud = _policies(REMOVE_ACL, REMOVE_SG)
    verdict = verify_policies(onprem, cloud, "US")
    finding = _b_finding(verdict)

    repair = synthesise_b_repair(onprem, cloud, finding)
    assert repair.status == STATUS_UNSAT

    outcome = reverify(onprem, cloud, repair, finding, verdict, "US")
    assert outcome.resolved is False
    assert outcome.failure_tag == TAG_SEMANTIC


def test_noop_repair_is_tagged_regression(tmp_path):
    """A repair that changes nothing must be caught by re-verification as an
    unresolved regression, not silently accepted."""
    onprem, cloud = _policies(REMOVE_ACL, REMOVE_SG)
    verdict = verify_policies(onprem, cloud, "RG")
    finding = _b_finding(verdict)

    cloud_pol = next(p for p in cloud
                     if any(r.source_ref == finding.rules[0] for r in p.rules))
    noop = RepairResult(status=STATUS_SYNTHESISED, edits=(),
                        repaired_cloud_policy=cloud_pol,   # unchanged policy
                        solver_seconds=0.0, deny_rule=None,
                        cloud_policy_name=cloud_pol.name)
    outcome = reverify(onprem, cloud, noop, finding, verdict, "RG")
    assert outcome.resolved is False
    assert outcome.target_conflict_gone is False
    assert outcome.failure_tag == TAG_REGRESSION


# ================================================== guards / seal ==========
def test_synthesis_rejects_non_b_findings(tmp_path):
    onprem, cloud = _policies(
        ["permit tcp 10.0.0.0 0.0.255.255 172.16.1.0 0.0.0.255 eq 443",
         "permit tcp 10.0.5.0 0.0.0.255 172.16.1.0 0.0.0.255 eq 443"],
        [("tcp", 443, 443, "10.0.0.0/16", "https")])
    verdict = verify_policies(onprem, cloud, "C")
    shadow = next(f for f in verdict.conflicts if f.category == "C")
    with pytest.raises(ValueError):
        synthesise_b_repair(onprem, cloud, shadow)


def test_synth_package_and_runners_are_dev_sealed():
    """The synth package and every spike runner must never name the sealed
    held-out partition (CLAUDE.md constraint 7); they operate on the dev
    corpus and on in-memory policies only."""
    root = Path(__file__).resolve().parents[1]
    for py in (root / "src" / "cdpi" / "synth").glob("*.py"):
        assert "heldout" not in py.read_text(encoding="utf-8").lower(), py.name
    for name in ("synth_spike_b.py", "synth_spike_d.py", "synth_spike_c.py"):
        runner = root / "scripts" / name
        assert runner.exists(), name
        assert "heldout" not in runner.read_text(encoding="utf-8").lower(), name


# ============================================== Category D (drift) =========
DRIFT_REMOVE_ACL = ["permit tcp 10.0.0.0 0.0.0.255 172.16.1.0 0.0.0.255 eq 443"]
DRIFT_REMOVE_SG = [("tcp", 443, 443, "10.0.0.0/24", "https"),
                   ("tcp", 22, 22, "10.0.0.0/24", "ssh drift, no on-prem permit")]

# on-prem permits tcp/443 from a /25; cloud permits it from the wider /24.
DRIFT_CIDR_ACL = ["permit tcp 10.0.0.0 0.0.0.127 172.16.1.0 0.0.0.255 eq 443"]
DRIFT_CIDR_SG = [("tcp", 443, 443, "10.0.0.0/24", "https, source too wide")]


def _d_finding(verdict):
    ds = [f for f in verdict.conflicts if f.category == "D"]
    assert ds, "fixture did not produce a Category D finding"
    return ds[0]


def test_drift_service_removal_resolves(tmp_path):
    """A cloud permit for a service the ACL does not permit at all has no
    on-prem counterpart, so the minimal tightening is removal."""
    onprem, cloud = _policies(DRIFT_REMOVE_ACL, DRIFT_REMOVE_SG)
    verdict = verify_policies(onprem, cloud, "DREM")
    finding = _d_finding(verdict)

    repair = synthesise_d_repair(onprem, cloud, finding)
    assert repair.status == STATUS_SYNTHESISED
    assert len(repair.removed) == 1 and len(repair.narrowed) == 0

    outcome = reverify(onprem, cloud, repair, finding, verdict, "DREM")
    assert outcome.resolved is True and outcome.new_conflicts == ()


def test_drift_cidr_source_narrowing_resolves_and_tightens(tmp_path):
    """The cloud permits the service from a wider source than the ACL; the
    minimal repair narrows the cloud source to the ACL's CIDR (tightening,
    never loosening) rather than removing the rule."""
    onprem, cloud = _policies(DRIFT_CIDR_ACL, DRIFT_CIDR_SG)
    verdict = verify_policies(onprem, cloud, "DCIDR")
    finding = _d_finding(verdict)
    witness = finding.witness                  # a source in the /24 excess

    repair = synthesise_d_repair(onprem, cloud, finding)
    assert repair.status == STATUS_SYNTHESISED
    assert len(repair.narrowed) == 1 and len(repair.removed) == 0

    edit = repair.edits[0]
    repaired = edit.repaired_rule()
    assert edit.source_restricted is True
    assert _subset_space(repaired, edit.original)          # tightens
    # the drift witness source is no longer permitted by the repaired rule
    wsrc = ipaddress.ip_address(witness.src_ip)
    assert not any(wsrc in n for n in repaired.src)

    outcome = reverify(onprem, cloud, repair, finding, verdict, "DCIDR")
    assert outcome.resolved is True and outcome.new_conflicts == ()


def test_d_repair_only_tightens_cloud_side(tmp_path):
    onprem, cloud = _policies(DRIFT_CIDR_ACL, DRIFT_CIDR_SG)
    verdict = verify_policies(onprem, cloud, "DDIR")
    finding = _d_finding(verdict)
    onprem_before = tuple(onprem[0].rules)

    repair = synthesise_d_repair(onprem, cloud, finding)
    for edit in repair.edits:
        assert edit.original.domain is Domain.CLOUD
        rep = edit.repaired_rule()
        if rep is not None:
            assert _subset_space(rep, edit.original)
    assert tuple(onprem[0].rules) == onprem_before          # on-prem untouched


def test_drift_timeout_is_tagged_timeout(tmp_path, monkeypatch):
    monkeypatch.setattr(synth_pass, "_opt_check", lambda opt: z3.unknown)
    onprem, cloud = _policies(DRIFT_REMOVE_ACL, DRIFT_REMOVE_SG)
    verdict = verify_policies(onprem, cloud, "DTO")
    finding = _d_finding(verdict)
    repair = synthesise_d_repair(onprem, cloud, finding)
    assert repair.status == STATUS_TIMEOUT
    outcome = reverify(onprem, cloud, repair, finding, verdict, "DTO")
    assert outcome.failure_tag == TAG_TIMEOUT


# ============================================== Category C (shadow) ========
# A deny masked by an earlier broad permit. With the cloud NOT permitting the
# shadowed port, reordering resolves cleanly and reveals nothing.
SHADOW_DENY_ACL = ["permit tcp 10.0.0.0 0.0.0.255 172.16.1.0 0.0.0.255 range 1 1024",
                   "deny tcp 10.0.0.0 0.0.0.255 172.16.1.0 0.0.0.255 eq 143"]
SHADOW_CLOUD_CLEAN = [("tcp", 443, 443, "10.0.0.0/24", "https only")]
SHADOW_CLOUD_PERMITS_143 = [("tcp", 143, 143, "10.0.0.0/24", "imap also in cloud")]

# A permit masked by an earlier deny: reordering would grow permits, so the
# security-preserving repair is removal.
SHADOW_PERMIT_ACL = ["deny tcp 10.0.0.0 0.0.0.255 172.16.1.0 0.0.0.255 eq 80",
                     "permit tcp 10.0.0.0 0.0.0.255 172.16.1.0 0.0.0.255 eq 80"]
# A redundant deny masked by an earlier broad deny: removal.
REDUNDANT_DENY_ACL = ["deny tcp 10.0.0.0 0.0.0.255 172.16.1.0 0.0.0.255 range 1 1024",
                      "deny tcp 10.0.0.0 0.0.0.255 172.16.1.0 0.0.0.255 eq 143"]
BENIGN_CLOUD = [("tcp", 443, 443, "10.0.0.0/24", "https")]


def _c_finding(verdict):
    cs = [f for f in verdict.conflicts if f.category == "C"]
    assert cs, "fixture did not produce a Category C finding"
    return cs[0]


def _onprem_permits(policy, proto, port, src_ip, dst_ip):
    """Concrete first-match evaluation of the on-prem ACL for one packet."""
    s = ipaddress.ip_address(src_ip)
    d = ipaddress.ip_address(dst_ip)
    for r in policy.rules:
        if (r.protocol.value in ("ip", proto)
                and r.port_start <= port <= r.port_end
                and any(s in n for n in r.src) and any(d in n for n in r.dst)):
            return r.action is Action.PERMIT
    return False


def test_shadow_masked_deny_reorder_resolves_securely(tmp_path):
    """A deny masked by an earlier permit is repaired by reordering it to
    fire; the cloud does not permit the port, so nothing is revealed."""
    onprem, cloud = _policies(SHADOW_DENY_ACL, SHADOW_CLOUD_CLEAN)
    verdict = verify_policies(onprem, cloud, "SHD")
    finding = _c_finding(verdict)

    repair = synthesise_c_repair(onprem, finding)
    assert repair.status == STATUS_SYNTHESISED
    assert repair.move == MOVE_REORDER and repair.security_ok is True

    # tightening analogue: the original effectively PERMITS tcp/143, the
    # patched ACL DENIES it (permits shrink; never the reverse).
    assert _onprem_permits(onprem[0], "tcp", 143, "10.0.0.10", "172.16.1.10")
    assert not _onprem_permits(repair.repaired_onprem_policy, "tcp", 143,
                               "10.0.0.10", "172.16.1.10")

    outcome = reverify_shadow(onprem, cloud, repair, finding, verdict, "SHD")
    assert outcome.resolved is True
    assert outcome.shadow_gone is True and outcome.new_shadows == ()
    assert outcome.revealed_conflicts == ()


def test_shadow_reorder_reveals_latent_conflict_but_resolves(tmp_path):
    """When the cloud ALSO permits the shadowed port, making the deny fire
    exposes the latent cross-domain conflict the shadow was hiding. The
    shadow is still resolved (securely); the revealed conflict is reported,
    not counted as a failure."""
    onprem, cloud = _policies(SHADOW_DENY_ACL, SHADOW_CLOUD_PERMITS_143)
    verdict = verify_policies(onprem, cloud, "SHR")
    finding = _c_finding(verdict)

    repair = synthesise_c_repair(onprem, finding)
    outcome = reverify_shadow(onprem, cloud, repair, finding, verdict, "SHR")
    assert repair.move == MOVE_REORDER and outcome.resolved is True
    assert outcome.security_ok is True
    assert any(cat == "B" for cat, _ref in outcome.revealed_conflicts)


def test_shadow_masked_permit_is_removed_not_reordered(tmp_path):
    """A permit masked by an earlier deny cannot be reordered to fire
    (that would permit denied traffic); the security-preserving repair is
    removal, leaving the masking deny's effect intact."""
    onprem, cloud = _policies(SHADOW_PERMIT_ACL, BENIGN_CLOUD)
    verdict = verify_policies(onprem, cloud, "SHP")
    finding = _c_finding(verdict)

    repair = synthesise_c_repair(onprem, finding)
    assert repair.status == STATUS_SYNTHESISED
    assert repair.move == MOVE_REMOVE and repair.security_ok is True
    # tcp/80 stays denied (the repair never permits what was denied)
    assert not _onprem_permits(repair.repaired_onprem_policy, "tcp", 80,
                               "10.0.0.10", "172.16.1.10")

    outcome = reverify_shadow(onprem, cloud, repair, finding, verdict, "SHP")
    assert outcome.resolved is True and outcome.shadow_gone is True


def test_shadow_redundant_deny_is_removed(tmp_path):
    onprem, cloud = _policies(REDUNDANT_DENY_ACL, BENIGN_CLOUD)
    verdict = verify_policies(onprem, cloud, "SHRD")
    finding = _c_finding(verdict)

    repair = synthesise_c_repair(onprem, finding)
    assert repair.status == STATUS_SYNTHESISED and repair.move == MOVE_REMOVE
    outcome = reverify_shadow(onprem, cloud, repair, finding, verdict, "SHRD")
    assert outcome.resolved is True


def test_shadow_security_check_timeout_is_tagged_timeout(tmp_path, monkeypatch):
    monkeypatch.setattr(shadow_pass, "_sec_check", lambda solver: z3.unknown)
    onprem, cloud = _policies(SHADOW_DENY_ACL, SHADOW_CLOUD_CLEAN)
    verdict = verify_policies(onprem, cloud, "SHTO")
    finding = _c_finding(verdict)

    repair = synthesise_c_repair(onprem, finding)
    assert repair.status == shadow_pass.STATUS_TIMEOUT
    outcome = reverify_shadow(onprem, cloud, repair, finding, verdict, "SHTO")
    assert outcome.failure_tag == TAG_TIMEOUT
