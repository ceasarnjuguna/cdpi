#!/usr/bin/env python3
"""Reproducible sampler for the CDPI independent-labelling study.

RESEARCHER-ONLY. Never copy this file into app/ or any public repository.

What it does
------------
1. Reads ``corpus/partition.json`` from the (read-only) CDPI repository to
   obtain the development sampling frame. The held-out IDs listed there are
   used only to *exclude* them; no held-out directory is ever opened.
2. Selects exactly ``PER_CATEGORY`` (5) development pairs from each
   stratum A, B, C, D with ``random.Random(seed)``, then shuffles the 20
   selected pairs with the same generator and assigns anonymous IDs
   CASE-001 .. CASE-020 in shuffled order (so case position does not
   encode the stratum).
3. For each selected pair it reads ONLY ``cisco.cfg`` and
   ``aws_export.json``. It never reads ``intended.json``, ``aws_spec.json``
   or any ``label_*.json`` file (enforced by ``dev_file``).
4. Builds a public, anonymised case by WHITELIST: policy-bearing fields
   (rule order, actions, protocols, ports, CIDRs) are preserved verbatim;
   identifiers and free-text annotations are replaced or removed and every
   such change is written to the private redaction log.
5. Writes:
     * ``app/src/data/cases.json``           (public, anonymised)
     * ``researcher/private/case_mapping.json``  (PRIVATE)
     * ``researcher/private/redaction_log.json`` (PRIVATE)
   and refuses to write if the public output contains any leak term,
   pair identifier or sensitive-looking identifier.

The CDPI repository is never written to.

Usage
-----
    python3 researcher/sampling/sample_cases.py \
        --cdpi-root /path/to/cdpi
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import random
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

SAMPLER_VERSION = "1.0.0"

# Recorded seed for this study (distinct from the corpus seed 6892).
DEFAULT_SEED = 20261019
DATASET_VERSION = "dev20-2026-10-19"

CATEGORIES = ("A", "B", "C", "D")
PER_CATEGORY = 5

# Sealed held-out pairs. Hard-coded as a second line of defence: even if
# partition.json were altered, these IDs can never be selected or opened.
FORBIDDEN_HELDOUT = frozenset(
    {"A02", "A03", "B04", "B22", "C11", "C15", "C23", "D07", "D08", "D12"}
)

# Development pairs the researcher saw unblinded during their own blind
# labelling pass (scripts/label_corpus.py, UNBLINDED_PAIRS). Excluded from
# the frame by default so every sampled pair also has a genuinely blind
# researcher step-1 label to compare against.
UNBLINDED_DEV_PAIRS = frozenset({"C25"})

# The only per-pair files this sampler may read.
ALLOWED_FILES = ("cisco.cfg", "aws_export.json")

PAIR_ID_RE = re.compile(r"^[A-D]\d{2}$")

NEUTRAL_HOSTNAME = "edge-router"
NEUTRAL_ACL_NAME = "HYBRID-BOUNDARY"
NEUTRAL_GROUP_NAME = "boundary-sg"
REDACTED_GROUP_ID = "sg-REDACTED"
REDACTED_VPC_ID = "vpc-REDACTED"
REDACTED_OWNER_ID = "REDACTED"

# Terms that must never appear in public output (case-insensitive).
LEAK_TERMS = (
    "cdpi-", "cdpipair", "cdpipartition", "pair_", "conflict", "drift",
    "shadow", "mirror", "intended", "heldout", "held-out", "sandbox",
    "eu-north-1", "base permit", "permit/deny", "category", "arn:",
    "rationale", "ground_truth", "label",
)

# Patterns that look like secrets or real cloud identifiers.
SENSITIVE_PATTERNS = {
    "aws_access_key": re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
    "aws_account_id": re.compile(r"(?<!\d)(?!0{12})\d{12}(?!\d)"),
    "masked_account_id": re.compile(r"(?<!\d)0{12}(?!\d)"),
    "arn": re.compile(r"arn:aws[a-z-]*:"),
    "resource_id": re.compile(
        r"\b(sg|vpc|subnet|eni|igw|rtb|acl|i|vol|snap|pl)-[0-9a-f]{8,17}\b"),
    "email": re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
    "secret_word": re.compile(r"(?i)\b(secret|password|token|credential)s?\b"),
    "aws_region": re.compile(
        r"\b(us|eu|ap|sa|ca|me|af|il|mx)-(north|south|east|west|central|"
        r"northeast|southeast|northwest|southwest)-\d\b"),
}


class SealViolation(RuntimeError):
    """Raised when an operation would touch sealed or forbidden data."""


class SanitisationError(RuntimeError):
    """Raised when a source file has a shape the whitelist does not cover."""


# ===========================================================================
# Sampling frame and file access (development partition only)
# ===========================================================================
def load_dev_frame(cdpi_root: Path) -> Dict[str, List[str]]:
    """Return {category: sorted dev pair IDs} from partition.json, with
    every safety check applied. Held-out IDs are only compared, never
    opened."""
    partition_path = Path(cdpi_root) / "corpus" / "partition.json"
    partition = json.loads(partition_path.read_text(encoding="utf-8"))
    dev = partition["dev"]

    listed_heldout = set()
    for ids in partition.get("heldout", {}).values():
        listed_heldout.update(ids)
    if listed_heldout and listed_heldout != FORBIDDEN_HELDOUT:
        raise SealViolation(
            "partition.json held-out list differs from the recorded "
            "forbidden list; stop and consult the researcher.")

    frame: Dict[str, List[str]] = {}
    for cat in CATEGORIES:
        ids = list(dev.get(cat, []))
        for pid in ids:
            if not PAIR_ID_RE.match(pid):
                raise SanitisationError(f"unexpected pair id {pid!r}")
            if pid[0] != cat:
                raise SanitisationError(
                    f"pair {pid} listed under stratum {cat}")
            if pid in FORBIDDEN_HELDOUT or pid in listed_heldout:
                raise SealViolation(
                    f"held-out pair {pid} appears in the dev frame")
        frame[cat] = sorted(ids)
    return frame


def dev_file(cdpi_root: Path, pid: str, name: str) -> Path:
    """Resolve a per-pair file path, refusing anything but the two allowed
    configuration files of a non-forbidden development pair."""
    if pid in FORBIDDEN_HELDOUT:
        raise SealViolation(f"refusing to access held-out pair {pid}")
    if not PAIR_ID_RE.match(pid):
        raise SealViolation(f"malformed pair id {pid!r}")
    if name not in ALLOWED_FILES:
        raise SealViolation(f"refusing to read {name!r} (not an allowed file)")
    base = (Path(cdpi_root) / "corpus" / "dev").resolve()
    path = (base / f"pair_{pid}" / name).resolve()
    if base not in path.parents:
        raise SealViolation(f"path escapes corpus/dev: {path}")
    return path


def select_pairs(frame: Dict[str, List[str]], seed: int,
                 exclude: Iterable[str] = ()) -> List[str]:
    """Stratified selection then a shuffled presentation order.

    Returns the 20 pair IDs in presentation order; position i becomes
    CASE-{i+1:03d}."""
    excluded = set(exclude) | FORBIDDEN_HELDOUT
    rng = random.Random(seed)
    chosen: List[str] = []
    for cat in CATEGORIES:
        pool = [p for p in sorted(frame[cat]) if p not in excluded]
        if len(pool) < PER_CATEGORY:
            raise SanitisationError(f"stratum {cat} has only {len(pool)} pairs")
        chosen.extend(sorted(rng.sample(pool, PER_CATEGORY)))
    order = list(chosen)
    rng.shuffle(order)
    return order


def case_id(position: int) -> str:
    return f"CASE-{position + 1:03d}"


# ===========================================================================
# Cisco sanitisation
# ===========================================================================
_ACE_RE = re.compile(r"^\s+(permit|deny)\s+(\S+)\s+(.*)$")


def _parse_addr(tokens: List[str]) -> Tuple[ipaddress.IPv4Network, List[str]]:
    if not tokens:
        raise SanitisationError("ACE ended before an address")
    if tokens[0] == "any":
        return ipaddress.IPv4Network("0.0.0.0/0"), tokens[1:]
    if tokens[0] == "host":
        return ipaddress.IPv4Network(f"{tokens[1]}/32"), tokens[2:]
    if len(tokens) < 2:
        raise SanitisationError(f"bad address {tokens!r}")
    return ipaddress.IPv4Network(f"{tokens[0]}/{tokens[1]}"), tokens[2:]


def _skip_port(tokens: List[str]) -> List[str]:
    if tokens and tokens[0] in ("eq", "neq", "gt", "lt"):
        return tokens[2:]
    if tokens and tokens[0] == "range":
        return tokens[3:]
    return tokens


def ace_destination(ace_line: str) -> ipaddress.IPv4Network:
    """Destination network of an extended ACE (used only to derive the
    neutral 'protected subnet' context and to cross-check it)."""
    m = _ACE_RE.match(ace_line)
    if not m:
        raise SanitisationError(f"not an ACE: {ace_line!r}")
    tokens = m.group(3).split()
    _src, rest = _parse_addr(tokens)
    rest = _skip_port(rest)
    dst, _rest = _parse_addr(rest)
    return dst


def sanitise_cisco(text: str, pid: str) -> Tuple[dict, List[dict]]:
    """Return (public cisco object, redactions). Only identifiers that
    embed the pair id are changed; every ACE is preserved verbatim and in
    order."""
    redactions: List[dict] = []
    lines_in = text.rstrip("\n").split("\n")

    acl_name: Optional[str] = None
    for line in lines_in:
        m = re.match(r"^ip access-list extended (\S+)\s*$", line)
        if m:
            if acl_name is not None:
                raise SanitisationError("more than one ACL in cisco.cfg")
            acl_name = m.group(1)
    if acl_name is None:
        raise SanitisationError("no extended ACL found")

    out_lines: List[dict] = []
    in_acl = False
    rule_no = 0
    interface = None
    direction = None
    destinations = set()
    for n, line in enumerate(lines_in, start=1):
        new = line
        rule = None
        if line.strip() == "!":
            in_acl = False
        elif re.match(r"^hostname \S+$", line):
            new = f"hostname {NEUTRAL_HOSTNAME}"
        elif re.match(r"^ip access-list extended \S+$", line):
            in_acl = True
            new = f"ip access-list extended {NEUTRAL_ACL_NAME}"
        elif in_acl and _ACE_RE.match(line):
            rule_no += 1
            rule = f"R{rule_no}"
            destinations.add(ace_destination(line))
        elif re.match(r"^interface \S+$", line):
            in_acl = False
            interface = line.split()[1]
        elif re.match(r"^ description .+$", line):
            pass  # interface description; checked by the leak scan below
        elif re.match(r"^ ip access-group \S+ (in|out)$", line):
            parts = line.split()
            if parts[2] != acl_name:
                raise SanitisationError("access-group references another ACL")
            direction = parts[3]
            new = f" ip access-group {NEUTRAL_ACL_NAME} {direction}"
        else:
            # Unknown line types (e.g. 'remark') could carry intent text;
            # fail loudly rather than pass them through.
            raise SanitisationError(f"unsupported cisco line {n}: {line!r}")
        if new != line:
            redactions.append({"file": "cisco.cfg", "line": n,
                               "action": "replaced", "original": line,
                               "replacement": new})
        out_lines.append({"n": n, "text": new, "rule": rule})

    if rule_no == 0:
        raise SanitisationError("ACL has no entries")
    if len(destinations) != 1:
        raise SanitisationError(
            f"ACEs target {len(destinations)} destinations; expected one")
    protected = str(next(iter(destinations)))
    public = {
        "filename": "cisco.cfg",
        "lines": out_lines,
        "rule_count": rule_no,
        "interface": interface,
        "direction": direction,
    }
    return public, redactions_with_pid_check(redactions, out_lines, pid,
                                             protected)


def redactions_with_pid_check(redactions, out_lines, pid, protected):
    joined = "\n".join(l["text"] for l in out_lines)
    if re.search(rf"(?i)\b{re.escape(pid)}\b", joined):
        raise SanitisationError(f"pair id {pid} survived cisco sanitisation")
    redactions.append({"file": "cisco.cfg", "action": "derived",
                       "field": "context.protected_cidr", "value": protected,
                       "note": "single common ACE destination"})
    return redactions


# ===========================================================================
# AWS sanitisation (whitelist)
# ===========================================================================
_SG_KEEP = ("IpPermissions", "IpPermissionsEgress")
_SG_REPLACE = {
    "GroupId": REDACTED_GROUP_ID,
    "VpcId": REDACTED_VPC_ID,
    "OwnerId": REDACTED_OWNER_ID,
    "GroupName": NEUTRAL_GROUP_NAME,
}
_SG_DROP = ("Tags", "SecurityGroupArn")
_PERM_KEYS = {"IpProtocol", "FromPort", "ToPort", "IpRanges", "Ipv6Ranges",
              "PrefixListIds", "UserIdGroupPairs"}


def _sanitise_permissions(perms: list, where: str,
                          redactions: List[dict]) -> list:
    out = []
    for i, perm in enumerate(perms):
        unknown = set(perm) - _PERM_KEYS
        if unknown:
            raise SanitisationError(f"{where}[{i}] unknown keys {unknown}")
        if perm.get("UserIdGroupPairs") or perm.get("PrefixListIds"):
            raise SanitisationError(
                f"{where}[{i}] references groups/prefix lists; needs a "
                "researcher decision before it can be shown")
        new = {"IpProtocol": perm["IpProtocol"]}
        if "FromPort" in perm:
            new["FromPort"] = perm["FromPort"]
        if "ToPort" in perm:
            new["ToPort"] = perm["ToPort"]
        ranges = []
        for j, r in enumerate(perm.get("IpRanges", [])):
            extra = set(r) - {"CidrIp", "Description"}
            if extra:
                raise SanitisationError(f"{where}[{i}].IpRanges[{j}] {extra}")
            if "Description" in r:
                redactions.append({
                    "file": "aws_export.json", "action": "removed",
                    "field": f"{where}[{i}].IpRanges[{j}].Description",
                    "original": r["Description"]})
            ranges.append({"CidrIp": r["CidrIp"]})
        v6 = []
        for j, r in enumerate(perm.get("Ipv6Ranges", [])):
            if "Description" in r:
                redactions.append({
                    "file": "aws_export.json", "action": "removed",
                    "field": f"{where}[{i}].Ipv6Ranges[{j}].Description",
                    "original": r["Description"]})
            v6.append({"CidrIpv6": r["CidrIpv6"]})
        new["IpRanges"] = ranges
        new["Ipv6Ranges"] = v6
        new["PrefixListIds"] = []
        new["UserIdGroupPairs"] = []
        out.append(new)
    return out


def _rule_rows(perms: list) -> List[dict]:
    rows = []
    for perm in perms:
        sources = ([r["CidrIp"] for r in perm["IpRanges"]]
                   + [r["CidrIpv6"] for r in perm["Ipv6Ranges"]])
        for src in sources:
            rows.append({
                "ref": f"S{len(rows) + 1}",
                "protocol": perm["IpProtocol"],
                "from_port": perm.get("FromPort"),
                "to_port": perm.get("ToPort"),
                "source": src,
            })
    return rows


def sanitise_aws(export: dict, protected_cidr: str) -> Tuple[dict, List[dict]]:
    redactions: List[dict] = []
    if set(export) != {"SecurityGroups"}:
        raise SanitisationError(f"unexpected top-level keys {set(export)}")
    groups = export["SecurityGroups"]
    if len(groups) != 1:
        raise SanitisationError(f"expected one security group, got {len(groups)}")
    sg = groups[0]
    known = set(_SG_KEEP) | set(_SG_REPLACE) | set(_SG_DROP) | {"Description"}
    unknown = set(sg) - known
    if unknown:
        raise SanitisationError(f"unexpected security-group keys {unknown}")

    original_desc = sg.get("Description", "")
    m = re.search(r"ingress filter for (\d+\.\d+\.\d+\.\d+/\d+)", original_desc)
    if m and m.group(1) != protected_cidr:
        raise SanitisationError(
            "SG description subnet disagrees with the ACL destination")

    public_sg: dict = {}
    for key in ("GroupId", "GroupName", "Description", "OwnerId", "VpcId"):
        if key not in sg:
            continue
        if key == "Description":
            replacement = f"Ingress filter for workloads in {protected_cidr}"
        else:
            replacement = _SG_REPLACE[key]
        redactions.append({"file": "aws_export.json", "action": "replaced",
                           "field": key, "original": sg[key],
                           "replacement": replacement})
        public_sg[key] = replacement
    for key in _SG_DROP:
        if key in sg:
            redactions.append({"file": "aws_export.json", "action": "removed",
                               "field": key, "original": sg[key]})
    public_sg["IpPermissions"] = _sanitise_permissions(
        sg.get("IpPermissions", []), "IpPermissions", redactions)
    public_sg["IpPermissionsEgress"] = _sanitise_permissions(
        sg.get("IpPermissionsEgress", []), "IpPermissionsEgress", redactions)

    public = {
        "filename": "aws_export.json",
        "export": {"SecurityGroups": [public_sg]},
        "ingress_rules": _rule_rows(public_sg["IpPermissions"]),
        "egress_rules": _rule_rows(public_sg["IpPermissionsEgress"]),
    }
    return public, redactions


# ===========================================================================
# Scans
# ===========================================================================
def scan_sensitive(text: str) -> Dict[str, List[str]]:
    hits: Dict[str, List[str]] = {}
    for name, pat in SENSITIVE_PATTERNS.items():
        found = sorted(set(m.group(0) for m in pat.finditer(text)))
        if found:
            hits[name] = found
    return hits


def scan_public_leaks(text: str, pair_ids: Iterable[str]) -> List[str]:
    """Problems found in public output; empty list means clean."""
    problems = []
    low = text.lower()
    for term in LEAK_TERMS:
        if term in low:
            problems.append(f"leak term {term!r}")
    for pid in set(pair_ids) | FORBIDDEN_HELDOUT:
        if re.search(rf"(?i)(?<![A-Za-z0-9]){re.escape(pid)}(?![0-9])", text):
            problems.append(f"pair id {pid}")
    for name, found in scan_sensitive(text).items():
        if name == "secret_word":
            continue  # policy text cannot contain these; reported separately
        problems.append(f"sensitive {name}: {found}")
    return problems


# ===========================================================================
# Hashing
# ===========================================================================
def canonical_json(obj) -> str:
    """Must match app/src/lib/canonical.ts exactly."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def dataset_hash(dataset_version: str, cases: list) -> str:
    payload = canonical_json({"dataset_version": dataset_version,
                              "cases": cases})
    return sha256_hex(payload.encode("utf-8"))


# ===========================================================================
# Build
# ===========================================================================
def build_dataset(cdpi_root: Path, seed: int = DEFAULT_SEED,
                  include_unblinded: bool = False,
                  dataset_version: str = DATASET_VERSION):
    """Return (public_dataset, private_mapping, redaction_log)."""
    frame = load_dev_frame(cdpi_root)
    exclude = set() if include_unblinded else set(UNBLINDED_DEV_PAIRS)
    order = select_pairs(frame, seed, exclude)

    cases = []
    mapping_cases = []
    redaction_cases = []
    for pos, pid in enumerate(order):
        cid = case_id(pos)
        cisco_path = dev_file(cdpi_root, pid, "cisco.cfg")
        aws_path = dev_file(cdpi_root, pid, "aws_export.json")
        cisco_bytes = cisco_path.read_bytes()
        aws_bytes = aws_path.read_bytes()

        source_sensitive = scan_sensitive(aws_bytes.decode("utf-8"))

        cisco_pub, cisco_red = sanitise_cisco(cisco_bytes.decode("utf-8"), pid)
        protected = next(r["value"] for r in cisco_red
                         if r.get("field") == "context.protected_cidr")
        aws_pub, aws_red = sanitise_aws(json.loads(aws_bytes), protected)

        case = {
            "case_id": cid,
            "context": {
                "protected_cidr": protected,
                "acl_interface": cisco_pub.pop("interface"),
                "acl_direction": cisco_pub.pop("direction"),
            },
            "cisco": cisco_pub,
            "aws": aws_pub,
        }
        cases.append(case)
        mapping_cases.append({
            "case_id": cid,
            "pair_id": pid,
            "stratum": pid[0],
            "source_sha256": {
                "cisco.cfg": sha256_hex(cisco_bytes),
                "aws_export.json": sha256_hex(aws_bytes),
            },
        })
        redaction_cases.append({
            "case_id": cid,
            "pair_id": pid,
            "source_sensitive_scan": source_sensitive,
            "redactions": cisco_red + aws_red,
        })

    digest = dataset_hash(dataset_version, cases)
    public = {
        "dataset_version": dataset_version,
        "dataset_sha256": digest,
        "case_count": len(cases),
        "cases": cases,
    }

    leaks = scan_public_leaks(canonical_json(public), order)
    if leaks:
        raise SanitisationError("public dataset failed leak scan: "
                                + "; ".join(leaks))

    generated_at = datetime.now(timezone.utc).isoformat()
    mapping = {
        "WARNING": "PRIVATE. Never place in app/, a public repository or "
                   "any deployment. Reveals the stratum of every case.",
        "generated_at": generated_at,
        "sampler_version": SAMPLER_VERSION,
        "seed": seed,
        "per_category": PER_CATEGORY,
        "dataset_version": dataset_version,
        "dataset_sha256": digest,
        "cdpi_source": _repo_provenance(cdpi_root),
        "frame_sizes": {c: len(frame[c]) for c in CATEGORIES},
        "excluded": {
            "forbidden_heldout": sorted(FORBIDDEN_HELDOUT),
            "unblinded_dev_pairs": sorted(exclude & set(UNBLINDED_DEV_PAIRS)),
        },
        "files_read_per_pair": list(ALLOWED_FILES),
        "cases": mapping_cases,
    }
    redaction_log = {
        "WARNING": "PRIVATE. Contains original identifiers and annotations.",
        "generated_at": generated_at,
        "dataset_version": dataset_version,
        "dataset_sha256": digest,
        "cases": redaction_cases,
    }
    return public, mapping, redaction_log


def _repo_provenance(cdpi_root: Path) -> dict:
    """Read-only git provenance (rev-parse / status never write)."""
    info = {"path": str(Path(cdpi_root).resolve())}
    try:
        info["git_head"] = subprocess.run(
            ["git", "-C", str(cdpi_root), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=True).stdout.strip()
        info["corpus_dev_dirty"] = bool(subprocess.run(
            ["git", "-C", str(cdpi_root), "status", "--porcelain", "--",
             "corpus/dev", "corpus/partition.json"],
            capture_output=True, text=True, check=True).stdout.strip())
    except (OSError, subprocess.CalledProcessError):
        info["git_head"] = None
    return info


def _write_json(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n",
                    encoding="utf-8")


def main(argv: Optional[List[str]] = None) -> int:
    here = Path(__file__).resolve()
    project = here.parents[2]
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--cdpi-root", required=True, type=Path)
    ap.add_argument("--seed", type=int, default=DEFAULT_SEED)
    ap.add_argument("--dataset-version", default=DATASET_VERSION)
    ap.add_argument("--include-unblinded", action="store_true",
                    help="do not exclude researcher-unblinded dev pairs")
    ap.add_argument("--public-out", type=Path,
                    default=project / "app" / "src" / "data" / "cases.json")
    ap.add_argument("--private-dir", type=Path,
                    default=project / "researcher" / "private")
    args = ap.parse_args(argv)

    cdpi_root = args.cdpi_root.resolve()
    for out in (args.public_out.resolve(), args.private_dir.resolve()):
        if cdpi_root == out or cdpi_root in out.parents:
            raise SealViolation("refusing to write inside the CDPI repository")
    app_dir = (project / "app").resolve()
    priv = args.private_dir.resolve()
    if priv == app_dir or app_dir in priv.parents:
        raise SealViolation("private outputs must stay outside app/")

    public, mapping, redaction_log = build_dataset(
        cdpi_root, args.seed, args.include_unblinded, args.dataset_version)
    _write_json(args.public_out, public)
    _write_json(args.private_dir / "case_mapping.json", mapping)
    _write_json(args.private_dir / "redaction_log.json", redaction_log)
    print(f"wrote {public['case_count']} cases to {args.public_out}")
    print(f"dataset_sha256 {public['dataset_sha256']}")
    print(f"private mapping -> {args.private_dir / 'case_mapping.json'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
