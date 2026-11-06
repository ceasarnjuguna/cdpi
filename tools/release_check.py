#!/usr/bin/env python3
"""Pre-publication check for the CDPI repository.

Scans Git-tracked and staged files for credentials, private research
records, unreleasable file types and broken relative Markdown links. It
reads files only: it writes nothing, uses no network and runs no CDPI code.

    python -B tools/release_check.py            # tracked + staged files
    python -B tools/release_check.py --staged   # staged changes only

The exit status is 1 if any blocking problem is found. Warnings describe
known, accepted conditions and do not fail the check. A passing result is
an aid to review, not a substitute for reading the diff before publication.
"""
import argparse
import re
import subprocess
import sys
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]

# Paths that must never be published from this project.
FORBIDDEN_PATHS = [
    (r"(^|/)\.env($|\.)(?!example$)", "environment file with possible secrets"),
    (r"(^|/)id_(rsa|ed25519|ecdsa)", "private SSH key"),
    (r"\.(pem|key|p12|pfx|kdbx)$", "key or credential store"),
    (r"(^|/)sealed/", "sealed held-out mapping directory"),
    (r"(^|/)mapping\.json$", "private case mapping"),
    (r"audit-build-packets\.jsonl$", "private reviewer packet record"),
    (r"-(FINAL|DRAFT)-[^/]*\.(json|csv)$", "reviewer submission export"),
    (r"LABELLER-ANSWERS", "held-out labelling answers"),
    (r"(^|/)labels-(final|step1)\.json$", "held-out reference labels"),
    (r"(^|/)FREEZE-(FINAL|STEP1)\.json$", "held-out label freeze receipt"),
    (r"HELDOUT-[A-Z-]*LEDGER\.json$", "held-out single-use ledger"),
    (r"(^|/)heldout-(final|labels|protocol|preparation|execution)[^/]*/", "held-out evidence package"),
    (r"(^|/)access-log\.jsonl$", "evaluation access log"),
    (r"researcher/(private|evidence|analysis_output)/", "private reviewer-study records"),
    (r"(^|/)(irb|iserc|nacosti)[^/]*$", "ethics or licensing document"),
    (r"\.(pdf|docx?|pptx?|xlsx?)$", "document file (thesis, literature, approval or third-party material)"),
    (r"\.(sqlite3?|db|bak|backup|tar|tgz|zip|7z)$", "database or archive"),
    (r"(^|/)node_modules/", "installed dependencies"),
    (r"(^|/)CLAUDE\.md$", "local working notes"),
]

# Content patterns that indicate credentials or identifying records.
SECRET_PATTERNS = [
    (r"\b(AKIA|ASIA)[0-9A-Z]{16}\b", "AWS access key ID"),
    (r"-----BEGIN [A-Z ]*PRIVATE KEY-----", "private key"),
    (r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|github_pat_[A-Za-z0-9_]{20,}", "GitHub token"),
    (r"\bxox[abprs]-[A-Za-z0-9-]{10,}", "Slack token"),
    (r"vercel_blob_rw_[A-Za-z0-9_]{10,}", "Vercel Blob token"),
    (r"\bsk-[A-Za-z0-9]{32,}\b", "API secret key"),
    (r"(?i)aws_secret_access_key\s*[=:]\s*['\"]?[A-Za-z0-9/+]{30,}", "AWS secret key"),
    # A literal value, not a placeholder such as ${pepper} or <value>.
    (r"(?i)\b(SESSION_SECRET|ACCESS_PEPPER|BLOB_READ_WRITE_TOKEN)=(?![$<{])[^\s#'\"`]{8,}",
     "populated server secret"),
    (r"arn:aws:[a-z0-9-]+:[a-z0-9-]*:(?!000000000000|123456789012)\d{12}", "unmasked AWS account ID"),
    (r"\"OwnerId\"\s*:\s*\"(?!000000000000|123456789012)\d{12}\"", "unmasked AWS account ID"),
    (r"[A-Za-z0-9._%+-]+@(?!example\.(com|org)|anthropic\.com)[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
     "email address"),
    (r"\+254[\s-]?\d{3}[\s-]?\d{3}[\s-]?\d{3}", "telephone number"),
]

# Synthetic fixtures that intentionally contain secret-shaped strings.
ALLOWED = {
    "AKIAABCDEFGHIJKLMNOP",          # fake key in leak-detector tests
    "git@github.com",                # SSH remote form in documentation
    "noreply@github.com",
}
SKIP_CONTENT = re.compile(r"(^|/)package-lock\.json$|\.(png|jpe?g|gif|ico|gz|woff2?)$")
MAX_BYTES, WARN_BYTES = 25_000_000, 5_000_000
LINK = re.compile(r"(?<!!)\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)|!\[[^\]]*\]\(([^)\s]+)\)")


def git(*args):
    return subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, text=True,
                          check=True).stdout.splitlines()


def candidate_files(staged_only):
    staged = git("diff", "--cached", "--name-only", "--diff-filter=ACMR")
    if staged_only:
        return sorted(set(staged))
    return sorted(set(git("ls-files")) | set(staged))


def check_links(rel, text, problems):
    base = PurePosixPath(rel).parent
    for match in LINK.finditer(text):
        target = match.group(1) or match.group(2)
        if re.match(r"^(https?:|mailto:|#)", target):
            continue
        local = target.split("#", 1)[0]
        if not local:
            continue
        resolved = (ROOT / base / local).resolve()
        if not resolved.exists():
            problems.append((rel, f"broken relative link: {target}"))


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--staged", action="store_true", help="check staged changes only")
    args = parser.parse_args()

    files = candidate_files(args.staged)
    blocking, warnings = [], []
    heldout = [f for f in files if f.startswith("corpus/heldout/")]
    if heldout:
        changed = set(git("diff", "--cached", "--name-only"))
        for base in ("main", "origin/main"):
            try:
                changed |= set(git("diff", "--name-only", f"{base}...HEAD"))
                break
            except subprocess.CalledProcessError:
                continue
        touched = sorted(f for f in heldout if f in changed)
        for f in touched:
            blocking.append((f, "held-out partition file added or changed"))
        if len(heldout) > len(touched):
            warnings.append(("corpus/heldout/", f"{len(heldout) - len(touched)} pre-existing "
                             "held-out files are tracked; keep the repository private or apply "
                             "the mitigation in docs/release-plan.md before any public release"))

    for rel in files:
        if rel.startswith("corpus/heldout/"):
            continue
        for pattern, reason in FORBIDDEN_PATHS:
            if re.search(pattern, rel):
                blocking.append((rel, reason))
        p = ROOT / rel
        if not p.is_file():
            continue
        size = p.stat().st_size
        if size > MAX_BYTES:
            blocking.append((rel, f"file larger than {MAX_BYTES // 1_000_000} MB"))
        elif size > WARN_BYTES:
            warnings.append((rel, f"large file ({size / 1_000_000:.1f} MB)"))
        if SKIP_CONTENT.search(rel):
            continue
        try:
            text = p.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for pattern, reason in SECRET_PATTERNS:
            for m in re.finditer(pattern, text):
                if m.group(0) not in ALLOWED:
                    line = text.count("\n", 0, m.start()) + 1
                    blocking.append((f"{rel}:{line}", reason))
        if rel.endswith(".md"):
            check_links(rel, text, blocking)

    for where, reason in warnings:
        print(f"warning  {where}: {reason}")
    for where, reason in blocking:
        print(f"BLOCKING {where}: {reason}")
    print(f"{len(files)} files checked; {len(blocking)} blocking, {len(warnings)} warnings.")
    return 1 if blocking else 0


if __name__ == "__main__":
    sys.exit(main())
