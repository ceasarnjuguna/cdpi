#!/usr/bin/env python3
"""Pre-deployment leak scan for the static labelling app.

RESEARCHER-ONLY. Run after `npm run build` and BEFORE any deployment:

    python3 researcher/scripts/check_deployable.py

It scans app/dist (what would be deployed) and the app/ source tree for:
  * any original identifier or annotation removed during sanitisation
    (taken from the private redaction log);
  * the sampled pair IDs and the sealed held-out IDs in configuration-like
    contexts;
  * corpus-intent strings, label/answer-key file names and mapping fields;
  * cloud identifiers and secret-like patterns;
  * private files (mapping, redaction log, analysis outputs, reviewer
    exports) accidentally copied under app/;
  * unexpected file types in dist (source maps, JSON, Python, Markdown).

It also prints every bare A00-style token in dist with context for MANUAL
review (minified code can contain such tokens by chance).

Instrument status (Report 009): the consent must have no unsupplied values
("TO BE SUPPLIED"), a final version id (consent-vN) and the rubric must be
approved before a PRODUCTION deployment. By default this is reported; with
--production it is a failure. (The server also refuses to run an unfinished
instrument as a Vercel production deployment.)

    python3 researcher/scripts/check_deployable.py --production

Exit status 0 = no automated findings. This does NOT replace the manual
inspection in researcher/DEPLOYMENT.md; it supports it.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[2]
APP = PROJECT / "app"
DIST = APP / "dist"
PRIVATE = PROJECT / "researcher" / "private"

FORBIDDEN_HELDOUT = ["A02", "A03", "B04", "B22", "C11", "C15", "C23", "D07",
                     "D08", "D12"]

INTENT_STRINGS = [
    "CONFLICT allow", "DRIFT allow", "mirror of broad permit", "conflict-free)",
    "boundary conflict)", "(shadow rule)", "(policy drift)", "CDPI corpus pair",
    "base permit", "cdpi-sandbox", "CdpiPair", "CdpiPartition", "eu-north-1",
    "arn:aws", "label_final", "label_step1", "intended.json", "ground_truth",
    "case_mapping", "redaction_log", '"pair_id"', '"stratum"', "conflict_type",
    "pair_seed", "partner_cidr", "involved_rules", "resolution_note",
    "default egress allow-all",
]
# Researcher-only methodology, history and expected-outcome vocabulary.
# Must not appear in the deployable bundle (reviewer docs are bundled).
RESEARCHER_ONLY = [
    r"proposal", r"temporal", r"\bdrift", r"reconcil(?!er)", r"generator", r"\bcorpus",
    r"held-?out", r"intended", r"ground[ _]truth", r"strat(um|a)\b",
    r"cross-domain shadow", r"RUBRIC-v0\.1", r"methodological note",
    r"expected (outcome|label|answer)", r"researcher'?s labels",
]
# Server-side secrets, credentials, test identities and server-only code that
# must never reach the browser bundle.
NEVER_IN_DIST = [
    "SESSION_SECRET", "ACCESS_PEPPER", "REVIEWER_ACCESS", "BLOB_READ_WRITE_TOKEN",
    "VERCEL_OIDC", "BLOB_STORE_ID", "TEST-ONLY-", "local-test-pepper", "local-test-session",
    "test-only-session-secret", "putIfAbsent", "hmacHex", "@vercel/blob", "@vercel/functions",
    "verifyAccessCode", "issueToken", "submissions/", "receipts/",
]
# The public sign-in bundle must contain no research data at all.
LOGIN_FORBIDDEN = re.compile(r"CASE-0\d\d|172\.16\.\d+\.\d+|10\.\d+\.\d+\.0|HYBRID-BOUNDARY|permit tcp|deny tcp|RUBRIC|Essentials", re.I)
PUBLIC_DIST = {"login/index.html", "login/login.js", "login/login.css", "robots.txt"}

SENSITIVE = {
    "aws_access_key": re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
    # bare 12-digit numbers (AWS account IDs), not digit runs inside hex hashes
    "account_id": re.compile(r"(?<![0-9A-Za-z.])\d{12}(?![0-9A-Za-z.])"),
    "resource_id": re.compile(r"\b(sg|vpc|subnet|eni|igw|rtb|i)-[0-9a-f]{8,17}\b"),
    "private_key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
}
ALLOWED_DIST_SUFFIXES = {".html", ".js", ".css", ".txt", ".ico", ".svg"}
PRIVATE_NAME_RE = re.compile(
    r"(case_mapping|redaction_log|analysis_output|label_final|label_step1|"
    r"intended|-FINAL-|-DRAFT-|\.py$)", re.I)


def load_private():
    mapping = json.loads((PRIVATE / "case_mapping.json").read_text())
    redactions = json.loads((PRIVATE / "redaction_log.json").read_text())
    pair_ids = [c["pair_id"] for c in mapping["cases"]]
    originals = set()
    for case in redactions["cases"]:
        for r in case["redactions"]:
            o = r.get("original")
            if isinstance(o, str) and len(o.strip()) >= 6:
                originals.add(o.strip())
            elif isinstance(o, list):  # Tags
                for t in o:
                    for v in (t.get("Key"), t.get("Value")):
                        if isinstance(v, str) and len(v) >= 6:
                            originals.add(v)
    # A redacted line like "hostname edge-a01" is fine to search verbatim,
    # but drop generic originals that legitimately remain in the app text.
    originals -= {"000000000000"}
    return pair_ids, originals, mapping["dataset_sha256"]


def files_under(root: Path):
    for p in sorted(root.rglob("*")):
        if p.is_file() and "node_modules" not in p.parts and ".git" not in p.parts:
            yield p


def scan_text(text: str, pair_ids, originals, intent_terms=True):
    findings = []
    for o in originals:
        if o in text:
            findings.append(f"redacted original present: {o[:60]!r}")
    for s in INTENT_STRINGS if intent_terms else []:
        if s.lower() in text.lower():
            findings.append(f"intent/answer string present: {s!r}")
    for pid in set(pair_ids) | set(FORBIDDEN_HELDOUT):
        ctx = re.compile(rf"(?i)(pair[_ ]|edge-|hybrid-|cdpi-){re.escape(pid)}\b")
        if ctx.search(text):
            findings.append(f"pair id {pid} in configuration context")
    for name, pat in SENSITIVE.items():
        m = pat.search(text)
        if m:
            findings.append(f"sensitive pattern {name}: {m.group(0)!r}")
    return findings


def instrument_problems(bundle: str, consent_src: str, config_src: str) -> list:
    """Reasons the built instrument is not final (empty list = final)."""
    out = []
    if "TO BE SUPPLIED" in bundle:
        out.append("consent text still contains values TO BE SUPPLIED by the researcher")
    m = re.search(r"CONSENT_VERSION\s*=\s*'([^']+)'", consent_src)
    if not m or not re.fullmatch(r"consent-v\d+", m.group(1)):
        out.append(f"consent version is not final ({m.group(1) if m else 'missing'})")
    m = re.search(r"RUBRIC_STATUS[^=]*=\s*'([^']+)'", config_src)
    if not m or m.group(1) != "approved":
        out.append(f"rubric status is not approved ({m.group(1) if m else 'missing'})")
    return out


def main(argv=None) -> int:
    production = "--production" in (sys.argv[1:] if argv is None else argv)
    if not DIST.exists():
        print("app/dist not found: run `npm run build` in app/ first.")
        return 2
    pair_ids, originals, dataset_sha = load_private()
    failures = []

    for p in files_under(DIST):
        rel = p.relative_to(PROJECT)
        body = p.read_text(encoding="utf-8", errors="replace")
        for pat in RESEARCHER_ONLY:
            m = re.search(pat, body, re.I)
            if m:
                s0 = max(0, m.start() - 40)
                failures.append(f"{rel}: researcher-only term {m.group(0)!r} "
                                f"…{body[s0:m.end() + 40]!r}…")
        for secret in NEVER_IN_DIST:
            if secret in body:
                failures.append(f"{rel}: server-only/secret marker present: {secret!r}")
        rel_dist = p.relative_to(DIST).as_posix()
        if rel_dist.startswith("login/") or rel_dist == "robots.txt":
            if rel_dist not in PUBLIC_DIST:
                failures.append(f"{rel}: unexpected file in the public sign-in area")
            m = LOGIN_FORBIDDEN.search(body)
            if m:
                failures.append(f"{rel}: research content in the PUBLIC sign-in bundle: {m.group(0)!r}")
        if p.suffix not in ALLOWED_DIST_SUFFIXES:
            failures.append(f"{rel}: unexpected file type in dist")
        if PRIVATE_NAME_RE.search(p.name):
            failures.append(f"{rel}: private-looking file name")
        text = p.read_text(encoding="utf-8", errors="replace")
        failures += [f"{rel}: {f}" for f in scan_text(text, pair_ids, originals)]

    for p in files_under(APP):
        if DIST in p.parents:
            continue
        rel = p.relative_to(PROJECT)
        if PRIVATE_NAME_RE.search(p.name):
            failures.append(f"{rel}: private-looking file under app/")
        if p.suffix in {".ts", ".tsx", ".json", ".md", ".html", ".css", ".txt", ".mjs", ".js"}:
            if p.name == "package-lock.json":
                continue
            text = p.read_text(encoding="utf-8", errors="replace")
            # app/src/test holds the detector term lists themselves and is
            # never bundled; it is still checked for originals, IDs, secrets.
            is_test = (APP / "src" / "test") in p.parents or (APP / "scripts") in p.parents
            failures += [f"{rel}: {f}" for f in
                         scan_text(text, pair_ids, originals, not is_test)]

    print("Note: intent-term check skipped for app/src/test/* (detector lists; "
          "not bundled). Originals, pair IDs and secrets were still checked.\n")

    # Server code must exist for the access gate, and must not be in dist.
    for needed in ("middleware.ts", "api/session.ts", "api/me.ts", "api/submit.ts", "server/gate.ts"):
        if not (APP / needed).exists():
            failures.append(f"app/{needed}: missing (access gate / submission would not be deployed)")
    for p in files_under(DIST):
        if p.suffix in {".ts", ".mjs", ".map"}:
            failures.append(f"{p.relative_to(PROJECT)}: server source or source map in dist")

    # Dataset baked into the bundle must be the audited one.
    bundle = "".join(p.read_text(errors="replace") for p in DIST.rglob("*.js"))
    if dataset_sha not in bundle:
        failures.append("dist bundle does not contain the expected dataset hash")

    print("== Instrument status ==")
    inst = instrument_problems(
        bundle,
        (APP / "src" / "content" / "consent.ts").read_text(encoding="utf-8"),
        (APP / "src" / "config.ts").read_text(encoding="utf-8"))
    if not inst:
        print("  FINAL: consent values supplied, consent version final, rubric approved.")
    else:
        for x in inst:
            print("  NOT FINAL:", x)
        if production:
            failures += [f"instrument not final for production: {x}" for x in inst]
        else:
            print("  (Acceptable for local, preview and test deployments only. "
                  "Run with --production before the study deployment.)")
    print()

    print("== Manual review: bare A00-style tokens in dist (context) ==")
    seen = 0
    for p in DIST.rglob("*.js"):
        text = p.read_text(errors="replace")
        for m in re.finditer(r"(?<![A-Za-z0-9_$])[A-D]\d{2}(?![0-9])", text):
            seen += 1
            if seen <= 40:
                s = max(0, m.start() - 30)
                print(f"  {p.name}: …{text[s:m.end() + 30]!r}…")
    print(f"  {seen} token(s) found" + (" (first 40 shown)" if seen > 40 else ""))

    print("\n== dist manifest (sha256) ==")
    for p in files_under(DIST):
        print(f"  {hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(APP)}")

    print("\n== Result ==")
    if failures:
        for f in failures:
            print("  FAIL", f)
        print(f"{len(failures)} automated finding(s). Do NOT deploy.")
        return 1
    print("  PASS: no automated findings. Complete the manual inspection "
          "checklist in researcher/DEPLOYMENT.md before deploying.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
