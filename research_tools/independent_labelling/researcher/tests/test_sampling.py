"""Unit tests for researcher/sampling/sample_cases.py.

All tests run against a SYNTHETIC corpus built in a temp directory; they
never touch the real CDPI repository. Run from the project root:

    python3 -m unittest discover -s researcher/tests -v
"""

from __future__ import annotations

import builtins
import io
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve()
sys.path.insert(0, str(HERE.parents[1] / "sampling"))

import sample_cases as sc  # noqa: E402

LEAKY_CISCO = """hostname edge-{lpid}
!
ip access-list extended HYBRID-{pid}
 deny tcp any 172.16.9.0 0.0.0.255 eq 5432
 permit tcp 10.1.2.0 0.0.0.255 172.16.9.0 0.0.0.255 range 1 1024
 permit udp 10.1.2.0 0.0.0.255 172.16.9.0 0.0.0.255 eq 53
!
interface GigabitEthernet0/1
 description hybrid-cloud boundary uplink
 ip access-group HYBRID-{pid} in
!
"""


def leaky_export(pid: str) -> dict:
    return {"SecurityGroups": [{
        "GroupId": "sg-0123456789abcdef0",
        "IpPermissionsEgress": [{
            "IpProtocol": "-1", "UserIdGroupPairs": [],
            "IpRanges": [{"Description": "default egress allow-all",
                          "CidrIp": "0.0.0.0/0"}],
            "Ipv6Ranges": [], "PrefixListIds": []}],
        "Tags": [{"Key": "CdpiPair", "Value": f"pair_{pid}"},
                 {"Key": "CdpiPartition", "Value": "dev"}],
        "VpcId": "vpc-0123456789abcdef0",
        "SecurityGroupArn": "arn:aws:ec2:eu-north-1:000000000000:"
                            "security-group/sg-0123456789abcdef0",
        "OwnerId": "000000000000",
        "GroupName": f"cdpi-{pid}",
        "Description": f"CDPI corpus pair {pid} (permit/deny boundary "
                       "conflict); sandbox ingress filter for 172.16.9.0/24",
        "IpPermissions": [
            {"IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432,
             "UserIdGroupPairs": [],
             "IpRanges": [{"Description": "CONFLICT allow postgresql",
                           "CidrIp": "0.0.0.0/0"},
                          {"Description": "DRIFT allow mysql on full /24",
                           "CidrIp": "10.1.2.0/24"}],
             "Ipv6Ranges": [], "PrefixListIds": []},
            {"IpProtocol": "tcp", "FromPort": 1, "ToPort": 1024,
             "UserIdGroupPairs": [],
             "IpRanges": [{"Description": "mirror of broad permit (shadow "
                                          "context)",
                           "CidrIp": "10.1.2.0/24"}],
             "Ipv6Ranges": [], "PrefixListIds": []},
        ]}]}


def build_fake_corpus(root: Path, heldout=None, dev_per_cat=8) -> dict:
    heldout = heldout or {"A": ["A02", "A03"], "B": ["B04", "B22"],
                          "C": ["C11", "C15", "C23"],
                          "D": ["D07", "D08", "D12"]}
    held = set(sum(heldout.values(), []))
    dev = {}
    for cat in sc.CATEGORIES:
        ids = []
        n = 1
        while len(ids) < dev_per_cat:
            pid = f"{cat}{n:02d}"
            n += 1
            if pid in held:
                continue
            ids.append(pid)
        dev[cat] = ids
    if "C25" not in dev["C"]:
        dev["C"].append("C25")
    corpus = root / "corpus"
    for cat, ids in dev.items():
        for pid in ids:
            d = corpus / "dev" / f"pair_{pid}"
            d.mkdir(parents=True)
            (d / "cisco.cfg").write_text(
                LEAKY_CISCO.format(pid=pid, lpid=pid.lower()))
            (d / "aws_export.json").write_text(json.dumps(leaky_export(pid)))
            # Answer-bearing files that must never be read.
            for name in ("intended.json", "label_final.json",
                         "label_step1.json", "aws_spec.json"):
                (d / name).write_text('{"category": "SECRET-ANSWER"}')
    for pid in held:
        d = corpus / "heldout" / f"pair_{pid}"
        d.mkdir(parents=True)
        (d / "cisco.cfg").write_text("SEALED")
    (corpus / "partition.json").write_text(json.dumps(
        {"seed": 1, "dev": dev, "heldout": heldout}))
    return dev


class FakeCorpusCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.root = self.tmp / "cdpi"
        self.dev = build_fake_corpus(self.root)

    def tearDown(self):
        shutil.rmtree(self.tmp)


class TestPartitionRestrictions(FakeCorpusCase):
    def test_exactly_five_per_stratum(self):
        _pub, mapping, _red = sc.build_dataset(self.root, seed=7)
        strata = [c["stratum"] for c in mapping["cases"]]
        self.assertEqual(len(strata), 20)
        for cat in sc.CATEGORIES:
            self.assertEqual(strata.count(cat), 5, cat)

    def test_no_forbidden_or_unblinded_pairs_selected(self):
        for seed in range(25):
            order = sc.select_pairs(sc.load_dev_frame(self.root), seed,
                                    sc.UNBLINDED_DEV_PAIRS)
            self.assertFalse(set(order) & sc.FORBIDDEN_HELDOUT)
            self.assertNotIn("C25", order)
            self.assertEqual(len(set(order)), 20)

    def test_unblinded_pair_can_be_included_explicitly(self):
        frame = sc.load_dev_frame(self.root)
        seen = set()
        for seed in range(60):
            seen.update(sc.select_pairs(frame, seed, exclude=()))
        self.assertIn("C25", seen)

    def test_heldout_in_dev_frame_is_refused(self):
        part = json.loads((self.root / "corpus/partition.json").read_text())
        part["dev"]["B"].append("B04")
        (self.root / "corpus/partition.json").write_text(json.dumps(part))
        with self.assertRaises(sc.SealViolation):
            sc.load_dev_frame(self.root)

    def test_changed_heldout_list_is_refused(self):
        part = json.loads((self.root / "corpus/partition.json").read_text())
        part["heldout"]["A"] = ["A02"]
        (self.root / "corpus/partition.json").write_text(json.dumps(part))
        with self.assertRaises(sc.SealViolation):
            sc.load_dev_frame(self.root)

    def test_dev_file_refuses_heldout_and_answer_files(self):
        with self.assertRaises(sc.SealViolation):
            sc.dev_file(self.root, "C11", "cisco.cfg")
        for name in ("intended.json", "label_final.json", "label_step1.json",
                     "aws_spec.json", "../partition.json"):
            with self.assertRaises(sc.SealViolation):
                sc.dev_file(self.root, "A01", name)
        with self.assertRaises(sc.SealViolation):
            sc.dev_file(self.root, "../heldout/pair_C11", "cisco.cfg")

    def test_never_opens_heldout_or_answer_files(self):
        opened = []
        real_open = builtins.open
        real_read_bytes = Path.read_bytes
        real_read_text = Path.read_text

        def spy_open(file, *a, **k):
            opened.append(str(file))
            return real_open(file, *a, **k)

        def spy_bytes(self_):
            opened.append(str(self_))
            return real_read_bytes(self_)

        def spy_text(self_, *a, **k):
            opened.append(str(self_))
            return real_read_text(self_, *a, **k)

        with mock.patch("builtins.open", spy_open), \
                mock.patch.object(Path, "read_bytes", spy_bytes), \
                mock.patch.object(Path, "read_text", spy_text):
            sc.build_dataset(self.root, seed=3)
        self.assertTrue(opened)
        for p in opened:
            self.assertNotIn("heldout", p)
            self.assertFalse(p.endswith(("intended.json", "label_final.json",
                                         "label_step1.json", "aws_spec.json")),
                             p)

    def test_deterministic_for_seed(self):
        a = sc.build_dataset(self.root, seed=11)
        b = sc.build_dataset(self.root, seed=11)
        self.assertEqual(a[0], b[0])
        self.assertEqual([c["pair_id"] for c in a[1]["cases"]],
                         [c["pair_id"] for c in b[1]["cases"]])
        c = sc.build_dataset(self.root, seed=12)
        self.assertNotEqual([x["pair_id"] for x in a[1]["cases"]],
                            [x["pair_id"] for x in c[1]["cases"]])

    def test_presentation_order_is_shuffled_not_blocked(self):
        frame = sc.load_dev_frame(self.root)
        blocked = 0
        for seed in range(20):
            strata = [p[0] for p in sc.select_pairs(frame, seed)]
            if strata == sorted(strata):
                blocked += 1
        self.assertEqual(blocked, 0)

    def test_refuses_to_write_into_cdpi_repo(self):
        with self.assertRaises(sc.SealViolation):
            sc.main(["--cdpi-root", str(self.root),
                     "--public-out", str(self.root / "x.json"),
                     "--private-dir", str(self.tmp / "priv")])


class TestAnonymisation(FakeCorpusCase):
    def setUp(self):
        super().setUp()
        self.pub, self.mapping, self.red = sc.build_dataset(self.root, seed=5)
        self.text = sc.canonical_json(self.pub)

    def test_anonymous_ids_are_sequential(self):
        ids = [c["case_id"] for c in self.pub["cases"]]
        self.assertEqual(ids, [f"CASE-{i:03d}" for i in range(1, 21)])

    def test_no_pair_ids_or_intent_in_public_output(self):
        self.assertEqual(sc.scan_public_leaks(
            self.text, [c["pair_id"] for c in self.mapping["cases"]]), [])
        for bad in ("CONFLICT", "DRIFT", "mirror", "cdpi-", "pair_",
                    "SECRET-ANSWER", "eu-north-1", "arn:", "sg-0123",
                    "vpc-0123", "000000000000", "permit/deny", "Tags",
                    "stratum", "pair_id"):
            self.assertNotIn(bad, self.text)

    def test_policy_semantics_preserved_verbatim(self):
        case = self.pub["cases"][0]
        pid = self.mapping["cases"][0]["pair_id"]
        src = LEAKY_CISCO.format(pid=pid, lpid=pid.lower()).rstrip("\n")
        src_lines = src.split("\n")
        out = case["cisco"]["lines"]
        self.assertEqual(len(out), len(src_lines))
        aces = [l for l in out if l["rule"]]
        self.assertEqual([l["rule"] for l in aces], ["R1", "R2", "R3"])
        for l in aces:  # every ACE identical, same position
            self.assertEqual(l["text"], src_lines[l["n"] - 1])
        self.assertEqual(out[0]["text"], "hostname edge-router")
        self.assertIn("HYBRID-BOUNDARY", out[2]["text"])

        perms = case["aws"]["export"]["SecurityGroups"][0]["IpPermissions"]
        orig = leaky_export(pid)["SecurityGroups"][0]["IpPermissions"]
        self.assertEqual(len(perms), len(orig))
        for p, o in zip(perms, orig):
            for k in ("IpProtocol", "FromPort", "ToPort"):
                self.assertEqual(p[k], o[k])
            self.assertEqual([r["CidrIp"] for r in p["IpRanges"]],
                             [r["CidrIp"] for r in o["IpRanges"]])
        rows = case["aws"]["ingress_rules"]
        self.assertEqual([r["ref"] for r in rows], ["S1", "S2", "S3"])
        self.assertEqual(rows[0]["source"], "0.0.0.0/0")
        self.assertEqual(case["context"]["protected_cidr"], "172.16.9.0/24")
        self.assertEqual(case["context"]["acl_direction"], "in")

    def test_every_redaction_is_logged(self):
        entry = self.red["cases"][0]
        fields = {r.get("field") for r in entry["redactions"]}
        for f in ("GroupId", "GroupName", "Description", "OwnerId", "VpcId",
                  "Tags", "SecurityGroupArn",
                  "IpPermissions[0].IpRanges[0].Description",
                  "IpPermissionsEgress[0].IpRanges[0].Description"):
            self.assertIn(f, fields)
        cisco_lines = [r["line"] for r in entry["redactions"]
                       if r["file"] == "cisco.cfg" and "line" in r]
        self.assertEqual(cisco_lines, [1, 3, 10])

    def test_hash_is_reproducible_and_content_bound(self):
        h = sc.dataset_hash(self.pub["dataset_version"], self.pub["cases"])
        self.assertEqual(h, self.pub["dataset_sha256"])
        mutated = json.loads(json.dumps(self.pub["cases"]))
        mutated[0]["cisco"]["lines"][3]["text"] += " log"
        self.assertNotEqual(
            sc.dataset_hash(self.pub["dataset_version"], mutated), h)

    def test_mapping_records_provenance(self):
        self.assertEqual(self.mapping["seed"], 5)
        self.assertEqual(self.mapping["files_read_per_pair"],
                         ["cisco.cfg", "aws_export.json"])
        for c in self.mapping["cases"]:
            self.assertEqual(set(c["source_sha256"]),
                             {"cisco.cfg", "aws_export.json"})


class TestSanitiserFailsClosed(unittest.TestCase):
    def test_unknown_cisco_line_rejected(self):
        cfg = LEAKY_CISCO.format(pid="A01", lpid="a01").replace(
            " deny tcp", " remark CONFLICT here\n deny tcp")
        with self.assertRaises(sc.SanitisationError):
            sc.sanitise_cisco(cfg, "A01")

    def test_unknown_sg_key_rejected(self):
        exp = leaky_export("A01")
        exp["SecurityGroups"][0]["SomethingNew"] = "x"
        with self.assertRaises(sc.SanitisationError):
            sc.sanitise_aws(exp, "172.16.9.0/24")

    def test_group_reference_rejected(self):
        exp = leaky_export("A01")
        exp["SecurityGroups"][0]["IpPermissions"][0]["UserIdGroupPairs"] = [
            {"GroupId": "sg-1"}]
        with self.assertRaises(sc.SanitisationError):
            sc.sanitise_aws(exp, "172.16.9.0/24")

    def test_mismatched_protected_subnet_rejected(self):
        with self.assertRaises(sc.SanitisationError):
            sc.sanitise_aws(leaky_export("A01"), "172.16.10.0/24")

    def test_leak_scan_detects_terms_and_ids(self):
        self.assertTrue(sc.scan_public_leaks("hostname edge-b07", ["B07"]))
        self.assertTrue(sc.scan_public_leaks("x DRIFT y", []))
        self.assertTrue(sc.scan_public_leaks("AKIAABCDEFGHIJKLMNOP", []))
        self.assertTrue(sc.scan_public_leaks("acct 123456789012", []))
        self.assertTrue(sc.scan_public_leaks("pair C11 shown", []))
        self.assertEqual(sc.scan_public_leaks(
            "permit tcp 10.1.2.0 0.0.0.255 172.16.9.0 0.0.0.255 eq 443",
            ["A01"]), [])


class TestRealOutputIfPresent(unittest.TestCase):
    """Audits the generated real dataset (if present) without opening the
    CDPI repository: public file + private mapping only."""

    def setUp(self):
        project = HERE.parents[2]
        self.pub_path = project / "app/src/data/cases.json"
        self.map_path = project / "researcher/private/case_mapping.json"
        if not (self.pub_path.exists() and self.map_path.exists()):
            self.skipTest("generated dataset not present")
        self.pub = json.loads(self.pub_path.read_text())
        self.mapping = json.loads(self.map_path.read_text())

    def test_real_dataset_audit(self):
        pids = [c["pair_id"] for c in self.mapping["cases"]]
        self.assertEqual(len(pids), 20)
        self.assertFalse(set(pids) & sc.FORBIDDEN_HELDOUT)
        for cat in sc.CATEGORIES:
            self.assertEqual(sum(p[0] == cat for p in pids), 5)
        self.assertEqual(self.mapping["dataset_sha256"],
                         self.pub["dataset_sha256"])
        self.assertEqual(sc.dataset_hash(self.pub["dataset_version"],
                                         self.pub["cases"]),
                         self.pub["dataset_sha256"])
        self.assertEqual(sc.scan_public_leaks(sc.canonical_json(self.pub),
                                              pids), [])


if __name__ == "__main__":
    unittest.main()
