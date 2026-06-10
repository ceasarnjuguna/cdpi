"""Realise the corpus cloud halves in the AWS sandbox (work-plan O1.4).

For every pair under both `corpus/dev/` and `corpus/heldout/`, this
script reads `aws_spec.json` (the declarative recipe emitted by
`cdpi.corpus.generator`), creates the corresponding Security Group in the
`cdpi-sandbox` VPC (eu-north-1) via boto3, calls
`describe-security-groups` for that group, saves the verbatim export as
`aws_export.json` in the pair folder, and then deletes the group. The
export is the genuine cloud half required by CLAUDE.md constraint 7
(cloud halves must be real describe-security-groups exports, never
hand-written JSON).

Saved exports are verbatim from describe-security-groups except for two
adjustments that touch no policy-bearing field: the HTTP transport
envelope (ResponseMetadata) is dropped, and the AWS account ID is masked
to 000000000000 in OwnerId and SecurityGroupArn for repository hygiene
(CLAUDE.md safety rail: never commit account IDs). The masking is applied
automatically on every run so re-realisation stays byte-consistent.

Held-out note (the seal is NOT broken)
--------------------------------------
This script processes held-out pair specs as well as development ones.
That does NOT break the M5 seal. The seal (CLAUDE.md constraint 7)
forbids *evaluating* or *tuning* against the held-out pairs before the
code-freeze milestone; it does not forbid *constructing* them.
Realisation is corpus construction: it turns a spec into its genuine
cloud export and never reads a conflict label, runs an engine, or feeds
results back into development. No engine module imports this script, and
nothing here inspects `intended.json`.

Safety discipline (CLAUDE.md safety rails)
------------------------------------------
* Targets ONLY the `cdpi-sandbox` VPC, resolved by its Name tag; aborts
  if that VPC is absent or ambiguous. Every create is pinned to that
  VpcId and every export is asserted to belong to it.
* Security Groups are free; no billable resources are ever created.
* Teardown discipline: groups are created in small waves (default 20)
  and torn down before the next wave, so at most a wave's worth are ever
  live. Every group is tagged `Project=cdpi`; an emergency teardown runs
  on any failure, and `--cleanup` sweeps strays by that tag.
* Fails loudly: any AWS API error stops the run; the script never
  silently continues past an error.
* Idempotent: pairs that already have `aws_export.json` are skipped.
* No credentials in code: uses the default boto3 profile/session.

Usage
-----
    python scripts/realise_corpus.py --dry-run      # plan only, no AWS
    python scripts/realise_corpus.py                # realise pending pairs
    python scripts/realise_corpus.py --cleanup      # sweep Project=cdpi strays
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Dict, List, Optional, Sequence

# --- fixed sandbox parameters (CLAUDE.md safety rails) ---------------------
REGION = "eu-north-1"
VPC_NAME = "cdpi-sandbox"
PROJECT_TAG_KEY = "Project"
PROJECT_TAG_VALUE = "cdpi"
DEFAULT_WAVE_SIZE = 20          # stay far below the per-VPC SG quota
ALL_TRAFFIC = "-1"
# The AWS account ID is masked in saved exports for repository hygiene
# (CLAUDE.md safety rail: never commit account IDs). Only account-id
# metadata (OwnerId, SecurityGroupArn) is masked; no policy-bearing field
# (rules, CIDRs, ports, protocols, VpcId) is altered.
MASKED_ACCOUNT_ID = "000000000000"


# ===========================================================================
# Pure helpers (no AWS) -- safe to import and unit-test without boto3
# ===========================================================================
def default_corpus_root() -> Path:
    return Path(__file__).resolve().parents[1] / "corpus"


def find_pairs(corpus_root: Path) -> List[Path]:
    """All pair directories under dev/ and heldout/ that carry a spec,
    in a deterministic (sorted) order so waves are reproducible."""
    pairs: List[Path] = []
    for partition in ("dev", "heldout"):
        base = corpus_root / partition
        if not base.exists():
            continue
        for d in sorted(base.iterdir()):
            if (d.is_dir() and d.name.startswith("pair_")
                    and (d / "aws_spec.json").is_file()):
                pairs.append(d)
    return pairs


def is_realised(pair_dir: Path) -> bool:
    return (pair_dir / "aws_export.json").is_file()


def pending_pairs(corpus_root: Path) -> List[Path]:
    return [p for p in find_pairs(corpus_root) if not is_realised(p)]


def load_spec(pair_dir: Path) -> dict:
    return json.loads((pair_dir / "aws_spec.json").read_text(encoding="utf-8"))


def validate_spec(pair_dir: Path, spec: dict) -> None:
    """Refuse to act on a spec that names anything other than the sandbox."""
    if spec.get("vpc_name") != VPC_NAME:
        raise ValueError(
            f"{pair_dir.name}: spec vpc_name={spec.get('vpc_name')!r} is not "
            f"the sandbox {VPC_NAME!r}; refusing to realise")
    if spec.get("region") != REGION:
        raise ValueError(
            f"{pair_dir.name}: spec region={spec.get('region')!r} is not "
            f"{REGION!r}; refusing to realise")


def ip_permissions(rules: Sequence[dict]) -> List[dict]:
    """Translate spec rules into boto3 IpPermissions. The rule description
    is preserved on the CIDR range for provenance."""
    perms: List[dict] = []
    for r in rules:
        proto = str(r["protocol"])
        entry: Dict = {
            "IpProtocol": proto,
            "IpRanges": [{
                "CidrIp": r["cidr"],
                "Description": (r.get("description") or "")[:255],
            }],
        }
        if proto != ALL_TRAFFIC:
            entry["FromPort"] = int(r["from_port"])
            entry["ToPort"] = int(r["to_port"])
        perms.append(entry)
    return perms


def chunk(seq: Sequence, size: int) -> List[List]:
    return [list(seq[i:i + size]) for i in range(0, len(seq), size)]


def plan_summary(pair_dir: Path) -> dict:
    spec = load_spec(pair_dir)
    return {
        "pair": pair_dir.name,
        "partition": pair_dir.parent.name,
        "group_name": spec.get("group_name"),
        "vpc_name": spec.get("vpc_name"),
        "ingress": len(spec.get("ingress", [])),
        "egress": len(spec.get("egress", [])),
        "export_path": str(pair_dir / "aws_export.json"),
    }


def print_dry_run(corpus_root: Path, wave_size: int) -> int:
    all_pairs = find_pairs(corpus_root)
    pending = [p for p in all_pairs if not is_realised(p)]
    skipped = len(all_pairs) - len(pending)
    print(f"[dry-run] corpus root : {corpus_root}")
    print(f"[dry-run] target VPC  : {VPC_NAME} ({REGION})")
    print(f"[dry-run] pairs total : {len(all_pairs)} "
          f"({skipped} already realised, {len(pending)} pending)")
    waves = chunk(pending, wave_size)
    print(f"[dry-run] {len(waves)} wave(s) of up to {wave_size} creates, "
          f"each torn down before the next")
    for w, wave in enumerate(waves, 1):
        print(f"  wave {w} ({len(wave)} groups):")
        for pair in wave:
            s = plan_summary(pair)
            print(f"    + {s['group_name']:>10s} [{s['partition']}] "
                  f"ingress={s['ingress']} egress={s['egress']} "
                  f"-> {Path(s['export_path']).name}")
    print("[dry-run] no AWS calls were made.")
    return 0


# ===========================================================================
# AWS-facing operations (boto3 imported lazily so dry-run needs no SDK/creds)
# ===========================================================================
def _client():
    import boto3   # lazy: dry-run and unit tests do not need boto3
    return boto3.Session().client("ec2", region_name=REGION)


def resolve_sandbox_vpc(ec2) -> str:
    """Resolve the sandbox VpcId by Name tag; abort if absent/ambiguous."""
    resp = ec2.describe_vpcs(
        Filters=[{"Name": "tag:Name", "Values": [VPC_NAME]}])
    vpcs = resp.get("Vpcs", [])
    if len(vpcs) != 1:
        raise RuntimeError(
            f"expected exactly one VPC named {VPC_NAME!r} in {REGION}, "
            f"found {len(vpcs)}; aborting (never touch another VPC)")
    return vpcs[0]["VpcId"]


def _tag_spec(spec: dict, pair_dir: Path) -> List[dict]:
    return [{
        "ResourceType": "security-group",
        "Tags": [
            {"Key": PROJECT_TAG_KEY, "Value": PROJECT_TAG_VALUE},
            {"Key": "Name", "Value": spec["group_name"]},
            {"Key": "CdpiPair", "Value": pair_dir.name},
            {"Key": "CdpiPartition", "Value": pair_dir.parent.name},
        ],
    }]


def create_group(ec2, spec: dict, pair_dir: Path, vpc_id: str) -> str:
    """Create the bare SG (tagged Project=cdpi) and return its id.

    Kept deliberately minimal: the id is returned the instant the group
    exists so the caller can register it for teardown BEFORE any rule
    authorisation (which may fail) runs. Rule configuration is done
    separately by `configure_group`."""
    created = ec2.create_security_group(
        GroupName=spec["group_name"],
        Description=spec["description"],
        VpcId=vpc_id,
        TagSpecifications=_tag_spec(spec, pair_dir),
    )
    return created["GroupId"]


def configure_group(ec2, sg_id: str, spec: dict) -> None:
    """Replace the default allow-all egress with the spec's egress and
    authorise the spec's ingress."""
    # AWS auto-adds a default egress allow-all; remove it so the export
    # reflects exactly the spec (then re-add whatever the spec declares).
    ec2.revoke_security_group_egress(
        GroupId=sg_id,
        IpPermissions=[{"IpProtocol": ALL_TRAFFIC,
                        "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])

    ingress = ip_permissions(spec.get("ingress", []))
    if ingress:
        ec2.authorize_security_group_ingress(
            GroupId=sg_id, IpPermissions=ingress)
    egress = ip_permissions(spec.get("egress", []))
    if egress:
        ec2.authorize_security_group_egress(
            GroupId=sg_id, IpPermissions=egress)


def mask_account_id(groups: List[dict]) -> List[dict]:
    """Mask the AWS account ID in account-metadata fields (OwnerId and the
    account segment of SecurityGroupArn) for repository hygiene. Mutates
    and returns the groups. No policy-bearing field (rules, CIDRs, ports,
    protocols, VpcId) is touched (CLAUDE.md safety rail: no account IDs)."""
    for g in groups:
        if "OwnerId" in g:
            g["OwnerId"] = MASKED_ACCOUNT_ID
        arn = g.get("SecurityGroupArn")
        if arn:
            # arn:aws:ec2:<region>:<account-id>:security-group/<sg-id>
            parts = arn.split(":")
            if len(parts) >= 5:
                parts[4] = MASKED_ACCOUNT_ID
                g["SecurityGroupArn"] = ":".join(parts)
    return groups


def export_group(ec2, sg_id: str, pair_dir: Path, vpc_id: str) -> None:
    """Describe the group and persist the SecurityGroups payload."""
    resp = ec2.describe_security_groups(GroupIds=[sg_id])
    groups = resp.get("SecurityGroups", [])
    if not groups:
        raise RuntimeError(f"describe returned no group for {sg_id}")
    for g in groups:
        if g.get("VpcId") != vpc_id:
            raise RuntimeError(
                f"refusing to export {sg_id}: VpcId {g.get('VpcId')} is not "
                f"the sandbox {vpc_id}")
    # Verbatim describe-security-groups data, with two adjustments:
    #  * the HTTP transport envelope (ResponseMetadata, a per-call
    #    RequestId) is dropped as non-reproducible noise;
    #  * the AWS account ID is masked (see mask_account_id).
    # No policy-bearing field is altered, so the export stays genuine.
    export = {"SecurityGroups": mask_account_id(groups)}
    (pair_dir / "aws_export.json").write_text(
        json.dumps(export, indent=2, default=str) + "\n", encoding="utf-8")


def delete_group(ec2, sg_id: str) -> None:
    ec2.delete_security_group(GroupId=sg_id)


def find_strays(ec2, vpc_id: str) -> List[dict]:
    resp = ec2.describe_security_groups(Filters=[
        {"Name": "vpc-id", "Values": [vpc_id]},
        {"Name": f"tag:{PROJECT_TAG_KEY}", "Values": [PROJECT_TAG_VALUE]}])
    return resp.get("SecurityGroups", [])


def verify_no_strays(ec2, vpc_id: str) -> None:
    strays = find_strays(ec2, vpc_id)
    if strays:
        ids = ", ".join(g["GroupId"] for g in strays)
        raise RuntimeError(
            f"verification FAILED: {len(strays)} Project={PROJECT_TAG_VALUE} "
            f"group(s) still present in {VPC_NAME}: {ids}. "
            f"Run with --cleanup to sweep them.")
    print(f"verification OK: zero Project={PROJECT_TAG_VALUE} groups remain "
          f"in {VPC_NAME}.")


def sweep_strays(ec2, vpc_id: str) -> int:
    strays = find_strays(ec2, vpc_id)
    for g in strays:
        print(f"  sweeping stray {g['GroupId']} ({g.get('GroupName')})")
        delete_group(ec2, g["GroupId"])
    print(f"cleanup: deleted {len(strays)} stray group(s).")
    verify_no_strays(ec2, vpc_id)
    return len(strays)


def realise(ec2, vpc_id: str, pending: List[Path], wave_size: int) -> int:
    """Realise the pending pairs in teardown-bounded waves. On any error,
    emergency-tear-down this wave's groups (best effort) then re-raise."""
    realised = 0
    for w, wave in enumerate(chunk(pending, wave_size), 1):
        print(f"wave {w}: creating {len(wave)} group(s)...")
        created: List[str] = []         # sg_ids live in this wave
        try:
            for pair in wave:
                spec = load_spec(pair)
                validate_spec(pair, spec)
                sg_id = create_group(ec2, spec, pair, vpc_id)
                created.append(sg_id)       # register before configuring
                configure_group(ec2, sg_id, spec)
                export_group(ec2, sg_id, pair, vpc_id)
                realised += 1
                print(f"    realised {pair.name} ({sg_id}) "
                      f"-> {pair.name}/aws_export.json")
            # teardown the whole wave before the next one
            for sg_id in created:
                delete_group(ec2, sg_id)
            print(f"wave {w}: torn down {len(created)} group(s).")
        except Exception as exc:    # fail loudly; do not leave strays
            sys.stderr.write(
                f"\nERROR during wave {w}: {exc!r}\n"
                f"attempting emergency teardown of {len(created)} group(s)...\n")
            for sg_id in created:
                try:
                    delete_group(ec2, sg_id)
                except Exception as te:     # best effort; tag-sweep is backstop
                    sys.stderr.write(
                        f"  emergency teardown failed for {sg_id}: {te!r} "
                        f"(left for --cleanup tag sweep)\n")
            raise
    return realised


# ===========================================================================
# CLI
# ===========================================================================
def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Realise corpus cloud halves in the cdpi-sandbox VPC.")
    p.add_argument("--dry-run", action="store_true",
                   help="print the plan without calling AWS")
    p.add_argument("--cleanup", action="store_true",
                   help=f"sweep all {PROJECT_TAG_KEY}={PROJECT_TAG_VALUE} "
                        f"groups from {VPC_NAME} and exit")
    p.add_argument("--corpus-root", type=Path, default=None,
                   help="corpus directory (default: <repo>/corpus)")
    p.add_argument("--wave-size", type=int, default=DEFAULT_WAVE_SIZE,
                   help=f"creates per wave (default {DEFAULT_WAVE_SIZE})")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_arg_parser().parse_args(argv)
    corpus_root = args.corpus_root or default_corpus_root()
    if args.wave_size < 1:
        raise SystemExit("--wave-size must be >= 1")

    if args.dry_run:
        return print_dry_run(corpus_root, args.wave_size)

    ec2 = _client()
    vpc_id = resolve_sandbox_vpc(ec2)
    print(f"resolved {VPC_NAME} -> {vpc_id} ({REGION})")

    if args.cleanup:
        sweep_strays(ec2, vpc_id)
        return 0

    pending = pending_pairs(corpus_root)
    total = len(find_pairs(corpus_root))
    print(f"{len(pending)} pending of {total} pair(s) "
          f"({total - len(pending)} already realised)")
    if pending:
        n = realise(ec2, vpc_id, pending, args.wave_size)
        print(f"realised {n} pair(s).")
    # invariant: nothing of ours must be left running
    verify_no_strays(ec2, vpc_id)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
