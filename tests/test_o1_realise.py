"""O1.4 tests: the AWS realisation script (scripts/realise_corpus.py).

These tests never touch AWS. The pure planning helpers are tested
directly, and the create/export/teardown orchestration is driven through
a fake EC2 client that records calls and returns canned responses. The
real boto3 SDK is imported lazily by the script, so none of this needs
boto3 installed.
"""

import importlib.util
import json
from pathlib import Path

import pytest

_SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "realise_corpus.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("realise_corpus", _SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


rc = _load_module()


# ------------------------------------------------------------- fixtures --
def _spec(group_name, ingress, egress=None, vpc=rc.VPC_NAME, region=rc.REGION):
    return {
        "group_name": group_name,
        "description": f"test group {group_name}",
        "vpc_name": vpc,
        "region": region,
        "protected_cidr": "172.16.0.0/24",
        "ingress": ingress,
        "egress": egress if egress is not None else [
            {"direction": "egress", "protocol": "-1", "from_port": None,
             "to_port": None, "cidr": "0.0.0.0/0", "description": "default"}],
    }


def _write_pair(corpus_root, partition, pair_id, spec, *, realised=False):
    d = corpus_root / partition / f"pair_{pair_id}"
    d.mkdir(parents=True, exist_ok=True)
    (d / "aws_spec.json").write_text(json.dumps(spec), encoding="utf-8")
    if realised:
        (d / "aws_export.json").write_text("{}", encoding="utf-8")
    return d


@pytest.fixture
def corpus(tmp_path):
    root = tmp_path / "corpus"
    _write_pair(root, "dev", "A01", _spec("cdpi-A01", [
        {"direction": "ingress", "protocol": "tcp", "from_port": 443,
         "to_port": 443, "cidr": "10.0.0.0/24", "description": "https"}]))
    _write_pair(root, "dev", "B01", _spec("cdpi-B01", [
        {"direction": "ingress", "protocol": "tcp", "from_port": 22,
         "to_port": 22, "cidr": "0.0.0.0/0", "description": "ssh leak"}]))
    _write_pair(root, "heldout", "C11", _spec("cdpi-C11", [
        {"direction": "ingress", "protocol": "udp", "from_port": 53,
         "to_port": 53, "cidr": "10.1.0.0/24", "description": "dns"}]))
    return root


class FakeEc2:
    """Minimal in-memory EC2 stand-in for the calls the script makes."""

    def __init__(self, vpc_id="vpc-sandbox", vpcs=1):
        self.vpc_id = vpc_id
        self._vpcs = vpcs
        self._live = {}        # sg_id -> group dict
        self._n = 0
        self.deleted = []
        self.fail_on_group_name = None     # inject an authorize failure

    # -- resolution --
    def describe_vpcs(self, Filters):
        return {"Vpcs": [{"VpcId": self.vpc_id} for _ in range(self._vpcs)]}

    # -- create / authorize --
    def create_security_group(self, GroupName, Description, VpcId,
                              TagSpecifications):
        self._n += 1
        sg_id = f"sg-fake-{self._n:03d}"
        tags = {t["Key"]: t["Value"]
                for t in TagSpecifications[0]["Tags"]}
        self._live[sg_id] = {
            "GroupId": sg_id, "GroupName": GroupName, "VpcId": VpcId,
            "Tags": tags, "IpPermissions": [], "IpPermissionsEgress": [],
            "OwnerId": "123456789012",      # account id AWS would return
            "SecurityGroupArn": (
                f"arn:aws:ec2:eu-north-1:123456789012:security-group/{sg_id}"),
        }
        return {"GroupId": sg_id}

    def revoke_security_group_egress(self, GroupId, IpPermissions):
        self._live[GroupId]["IpPermissionsEgress"] = []

    def authorize_security_group_ingress(self, GroupId, IpPermissions):
        name = self._live[GroupId]["GroupName"]
        if name == self.fail_on_group_name:
            raise RuntimeError("injected API error")
        self._live[GroupId]["IpPermissions"] = IpPermissions

    def authorize_security_group_egress(self, GroupId, IpPermissions):
        self._live[GroupId]["IpPermissionsEgress"] = IpPermissions

    # -- describe / delete --
    def describe_security_groups(self, GroupIds=None, Filters=None):
        if GroupIds is not None:
            return {"SecurityGroups": [self._live[g] for g in GroupIds]}
        # filter form: Project=cdpi strays in the vpc
        groups = [g for g in self._live.values()
                  if g["Tags"].get("Project") == "cdpi"]
        return {"SecurityGroups": groups}

    def delete_security_group(self, GroupId):
        self.deleted.append(GroupId)
        self._live.pop(GroupId, None)


# ------------------------------------------------- pure-helper tests -----
def test_ip_permissions_tcp_and_all_traffic():
    perms = rc.ip_permissions([
        {"protocol": "tcp", "from_port": 443, "to_port": 443,
         "cidr": "10.0.0.0/24", "description": "https"},
        {"protocol": "-1", "from_port": None, "to_port": None,
         "cidr": "0.0.0.0/0", "description": "all"}])
    assert perms[0]["FromPort"] == 443 and perms[0]["ToPort"] == 443
    assert perms[0]["IpRanges"][0]["Description"] == "https"
    assert "FromPort" not in perms[1] and perms[1]["IpProtocol"] == "-1"


def test_find_and_pending_pairs(corpus):
    pairs = rc.find_pairs(corpus)
    assert [p.name for p in pairs] == ["pair_A01", "pair_B01", "pair_C11"]
    # both partitions are included (heldout realisation is construction)
    assert any(p.parent.name == "heldout" for p in pairs)
    assert len(rc.pending_pairs(corpus)) == 3


def test_idempotent_skips_realised(corpus):
    (corpus / "dev" / "pair_A01" / "aws_export.json").write_text("{}", "utf-8")
    pending = rc.pending_pairs(corpus)
    assert [p.name for p in pending] == ["pair_B01", "pair_C11"]


def test_validate_spec_rejects_foreign_vpc(corpus, tmp_path):
    bad = _write_pair(tmp_path / "c2", "dev", "X01",
                      _spec("cdpi-X01", [], vpc="prod-vpc"))
    with pytest.raises(ValueError):
        rc.validate_spec(bad, rc.load_spec(bad))


def test_chunk_waves():
    assert rc.chunk([1, 2, 3, 4, 5], 2) == [[1, 2], [3, 4], [5]]


# ------------------------------------------------- dry-run (no AWS) ------
def test_dry_run_makes_no_aws_calls(corpus, capsys, monkeypatch):
    monkeypatch.setattr(rc, "_client",
                        lambda: (_ for _ in ()).throw(
                            AssertionError("AWS must not be called in dry-run")))
    rc.main(["--dry-run", "--corpus-root", str(corpus), "--wave-size", "2"])
    out = capsys.readouterr().out
    assert "[dry-run]" in out and "cdpi-A01" in out and "cdpi-C11" in out
    assert "no AWS calls" in out


# --------------------------------------- orchestration via fake EC2 ------
def test_realise_writes_exports_and_tears_down(corpus):
    ec2 = FakeEc2()
    pending = rc.pending_pairs(corpus)
    n = rc.realise(ec2, "vpc-sandbox", pending, wave_size=2)
    assert n == 3
    # every pair now has a verbatim export, and the SG is gone
    for p in pending:
        data = json.loads((p / "aws_export.json").read_text("utf-8"))
        assert data["SecurityGroups"][0]["VpcId"] == "vpc-sandbox"
    assert len(ec2.deleted) == 3
    assert ec2._live == {}            # nothing left running
    rc.verify_no_strays(ec2, "vpc-sandbox")    # must not raise


def test_export_masks_account_id(corpus):
    ec2 = FakeEc2()
    rc.realise(ec2, "vpc-sandbox", rc.pending_pairs(corpus), wave_size=3)
    for p in rc.find_pairs(corpus):
        raw = (p / "aws_export.json").read_text("utf-8")
        assert "123456789012" not in raw          # real account id masked
        g = json.loads(raw)["SecurityGroups"][0]
        assert g["OwnerId"] == "000000000000"
        assert ":000000000000:security-group/" in g["SecurityGroupArn"]
        # policy-bearing fields and VpcId are untouched
        assert g["VpcId"] == "vpc-sandbox"


def test_mask_account_id_leaves_rules_untouched():
    groups = [{
        "OwnerId": "123456789012",
        "SecurityGroupArn":
            "arn:aws:ec2:eu-north-1:123456789012:security-group/sg-1",
        "VpcId": "vpc-sandbox",
        "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22}],
    }]
    out = rc.mask_account_id(groups)
    assert out[0]["OwnerId"] == "000000000000"
    assert out[0]["SecurityGroupArn"].endswith(
        ":000000000000:security-group/sg-1")
    assert out[0]["IpPermissions"][0]["FromPort"] == 22   # unchanged
    assert out[0]["VpcId"] == "vpc-sandbox"


def test_realise_fails_loudly_and_emergency_tears_down(corpus):
    ec2 = FakeEc2()
    ec2.fail_on_group_name = "cdpi-B01"        # second pair errors
    with pytest.raises(RuntimeError, match="injected API error"):
        rc.realise(ec2, "vpc-sandbox", rc.pending_pairs(corpus), wave_size=3)
    # the wave's already-created groups were emergency-deleted: no strays
    assert ec2._live == {}
    rc.verify_no_strays(ec2, "vpc-sandbox")


def test_verify_detects_strays():
    ec2 = FakeEc2()
    ec2.create_security_group(
        GroupName="cdpi-stray", Description="d", VpcId="vpc-sandbox",
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "Project", "Value": "cdpi"}]}])
    with pytest.raises(RuntimeError, match="verification FAILED"):
        rc.verify_no_strays(ec2, "vpc-sandbox")


def test_sweep_strays_removes_tagged_groups():
    ec2 = FakeEc2()
    ec2.create_security_group(
        GroupName="cdpi-stray", Description="d", VpcId="vpc-sandbox",
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "Project", "Value": "cdpi"}]}])
    assert rc.sweep_strays(ec2, "vpc-sandbox") == 1
    assert ec2._live == {}


def test_export_rejects_foreign_vpc(corpus):
    ec2 = FakeEc2(vpc_id="vpc-other")
    spec = rc.load_spec(corpus / "dev" / "pair_A01")
    sg_id = rc.create_group(ec2, spec, corpus / "dev" / "pair_A01",
                            "vpc-other")
    # asking to export against a different vpc_id must refuse
    with pytest.raises(RuntimeError, match="not the sandbox"):
        rc.export_group(ec2, sg_id, corpus / "dev" / "pair_A01",
                        "vpc-sandbox")


def test_resolve_vpc_aborts_when_absent():
    with pytest.raises(RuntimeError, match="exactly one VPC"):
        rc.resolve_sandbox_vpc(FakeEc2(vpcs=0))
    with pytest.raises(RuntimeError, match="exactly one VPC"):
        rc.resolve_sandbox_vpc(FakeEc2(vpcs=2))
