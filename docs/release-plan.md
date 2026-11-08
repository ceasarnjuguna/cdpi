# Release plan and open decisions

This page records how the evaluated code is identified, how documentation
updates are released, and the decisions that remain with the author. None
of the tags, releases or visibility changes below has been made.

## Branch and revision roles

| Revision | Role | Rule |
|---|---|---|
| `b310a2548d90157210fafd2f79aaefcf51c18910` | Evaluated core | Never move, amend, rebase or retag. Every reported RQ1–RQ3 result and the held-out pass refer to it. |
| `main` | Current line, including later documentation and the optional precise-repair module | Changes arrive by reviewed pull request. |
| `thesis-submission-release-2026` | Documentation, evidence index, verification tools and checks for submission | Merge into `main` only after the author's review. |

## Tag plan

Tags are pointers and do not change any commit. Create them only after
review, and never move or delete them afterwards.

1. **Evaluated core** (immutable pointer to the existing commit):

   ```sh
   git tag -a cdpi-evaluated-core-2026-10-25 b310a2548d90157210fafd2f79aaefcf51c18910 \
     -m "CDPI evaluated core: RQ2 primary benchmark, RQ1/RQ3 development reproduction and held-out pass"
   git push origin cdpi-evaluated-core-2026-10-25
   ```

2. **Documentation snapshot**, after this branch is merged:

   ```sh
   git tag -a cdpi-thesis-documentation-2026-11 <merge-commit> \
     -m "CDPI documentation and evidence index for thesis submission; no change to evaluated code or results"
   git push origin cdpi-thesis-documentation-2026-11
   ```

A GitHub Release can be drafted from the documentation tag. It should not
use a software version number or imply a production release. No DOI exists;
an archive service such as Zenodo would issue one only if the author
chooses to deposit a copy.

## Held-out configurations and repository visibility

`corpus/heldout/` (ten pairs, 40 files) and `corpus/partition.json` have
been tracked since 10 June 2026 and are in the history of every branch. An
earlier working-notes file (`CLAUDE.md`, removed from tracking in `eb3a4cd`)
also remains in history. A pattern scan of every committed file version on
8 November 2026 found no credentials, access tokens or unmasked AWS account
IDs. The working notes and the README up to `b310a25` contain the author's
student number. Making this repository public would publish all of these.

| Option | Effect | Assessment |
|---|---|---|
| Keep the repository private and give examiners read access | No change to history; examiners see everything, including the held-out inputs | Recommended for submission |
| Publish a separate public repository from a reviewed export of one commit, without `corpus/heldout/`, `corpus/partition.json` or other restricted paths | The private repository keeps the exact history; the public copy cites its commit IDs and hashes | Suitable for a later public release; the frozen-core check then needs the private history |
| Rewrite this repository's history to remove the files | Changes every commit ID, including `b310a25`, and breaks the dissertation's citations and the RQ2 provenance | Not recommended; needs explicit approval |

## Licensing options

No licence file exists, so default copyright applies and others may not
reuse the code. The dissertation states that the author retains copyright
subject to United States International University–Africa policies, so the
university's intellectual-property policy should be checked first. This is
a record of options, not legal advice.

- `src/cdpi/parsers/cisco.py` imports `ciscoconfparse2`, which is licensed
  GPL-3.0-only. Whatever licence CDPI's own code uses, a distributed program
  combining CDPI with that library must meet GPL-3.0 terms.
- Other runtime dependencies: `z3-solver` (MIT), `networkx` (BSD-3-Clause),
  `boto3` (Apache-2.0, used only by the cloud-realisation script).

| Option | Notes |
|---|---|
| GPL-3.0-only for the code | Matches the Cisco parser dependency; reuse must remain open source |
| MIT, BSD-3-Clause or Apache-2.0 for the code | GPL-compatible; the combined-distribution point above still applies; Apache-2.0 adds an explicit patent grant |
| CC BY 4.0 for documentation and the synthetic corpus | Common for research data; check that no restricted material is included first |
| No licence (current) | Readable by those with access; no reuse rights |

## Continuous integration

`.github/workflows/release-checks.yml` runs the pre-publication scan, the
evidence verification, the RQ2 package check and the routine test subset.
It starts only on pull requests and manual dispatch, needs no secrets and
has read-only repository permissions. GitHub Actions minutes on private
repositories count against the account's free allowance. The reviewer
application's Node tests are not part of the workflow.

## Decisions for the author

1. Repository visibility and how examiners get access.
2. Whether to release the held-out protocol, which names third parties.
3. Licence choice, after checking the university policy.
4. Whether to create the two tags and a GitHub Release.
