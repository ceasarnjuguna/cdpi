# Independent technical-review instrument

> **Status (November 2026).** The submission deadline and withdrawal
> cutoff described below have passed. This repository holds the instrument
> only; it contains no responses and cannot show their final
> administrative status. The agreement figures are those reported in the
> dissertation and are supplementary technical validation. Sections that
> describe open windows record the state when the instrument was packaged
> on 25 October 2026.

This is the separate application used for the supplementary reviewer
assessment. It is not an extension of `scripts/label_corpus.py`. The
instrument records observations, relevant rule references, primary and
secondary classifications, confidence and reasoning for 20 anonymised
development cases. App version 0.4.0 uses schema 2 and RUBRIC-v1.0.

`app/src/data/cases.json` is the sanitised policy instrument, not a response
dataset. It contains no reference classifications or private case mapping.
The practice material and test responses are synthetic. The source
provenance inventory identifies the copied instrument; only example paths
and local-server binding were changed for packaging. The original live
application and participant records were not modified.

## Installation and local validation

Use a Node.js version supported by the pinned Vite release (20.19+ or
22.12+). The lockfile fixes the application dependencies. From the repository
root:

```sh
cd research_tools/independent_labelling/app
npm ci
npm test
npm run build
npm run local-server -- --store /tmp/cdpi-synthetic-review-store
```

Use a new store directory for each demonstration. The local server binds
only to `127.0.0.1:4310`, prints two explicitly fictitious test access codes
and serves the real middleware/API over simulated filesystem storage.
Open `http://localhost:4310/login`. It is for synthetic testing only; do not
use these codes or this storage mode for a participant deployment. `vite`
and `vite preview` alone serve the client and do not supply authenticated
API routes. A production build contains no researcher utility code.

From the repository root, researcher utility tests use only temporary
synthetic fixtures and Python's standard library:

```sh
python -B -m unittest discover -s research_tools/independent_labelling/researcher/tests
```

The production build regenerates a dataset/rubric manifest, type-checks the
application and builds the static assets. The Vitest suite covers auth,
consent, sessions, submission versioning, integrity, wording, presentation
and export behaviour. A privacy scan of built assets is also required before
any separately authorised deployment. The original `check_deployable.py`
requires the protected mapping and redaction log for its identifier checks;
those files are deliberately absent here. Its synthetic tests do not
substitute for that private pre-deployment check.

## Configuration and storage

[`app/.env.example`](app/.env.example) lists server configuration names with
empty credentials and submission disabled. Supply secrets through a private
server environment, not client `VITE_*` variables. The required values are
`SESSION_SECRET`, `ACCESS_PEPPER` and `REVIEWER_ACCESS`, the latter containing
pseudonyms and keyed hashes rather than plaintext access codes. Production
uses private Vercel Blob storage and a private `BLOB_READ_WRITE_TOKEN`.
Filesystem storage and insecure cookies are refused on Vercel.

The researcher-only `scripts/generate_access_codes.mjs` creates fresh
credentials only with its explicit creation flag. It writes private delivery
material and prints sensitive configuration. No such command is run as part
of this release. Existing access codes, reviewer pseudonym assignments,
signed consent records, submissions, receipts and private backups are
excluded from Git. The consent text in source is the unsigned instrument
template. Researcher-frozen rubric status does not assert institutional or
supervisor approval.

## Blinding and reference classifications

The sampler selects only development cases and refuses sealed IDs. It
redacts corpus identifiers and answer-bearing annotations, assigns CASE
identifiers and separates the private mapping and redaction log from the
reviewer bundle. The bundle supplies neutral context and generic rule
references. It provides no per-case research answer or feedback. Its
inclusion here preserves the instrument; do not regenerate or relabel the
study dataset when reproducing the software.

Only `app/dist` and the configured server endpoints form the deployed
instrument. This repository's researcher documentation, original labels,
sampler and analysis code must not be sent as reviewer study material.
Analyses using the private mapping are performed offline after classification.
The original reconciled research labels retain their limited independence.
Reviewer agreement was 11/20, with Cohen's kappa approximately 0.40. The nine
disagreements were retained and were not adjudicated into a new standard.

## Submission, withdrawal and export

The server requires authenticated sessions, consent and a valid complete
submission envelope. It validates schema, dataset identity, rubric,
declarations and canonical integrity hashes. Submissions and receipts are
versioned append-only. The authoritative version is the latest valid server
receipt at or before the deadline; ties use the integrity hash. Local draft
storage is not proof of submission. FINAL JSON exports support offline
integrity validation and CSV exports support inspection.

The recorded submission deadline is 25 October 2026, 23:59 EAT. Withdrawal
requests go privately to the researcher through the invitation channel
until 28 October 2026, 23:59 EAT. There is no automatic withdrawal API. The
researcher must record requests privately, apply the consent terms to
analysis inclusion and retention, and check both windows before treating
the assessment as administratively final. This release does not close the
study or process a withdrawal.

`researcher/scripts/fetch_submissions.mjs` retrieves and verifies receipts
and bodies, with write-once copies and a retrieval manifest. Its `fetch`
mode supports `--source fs:DIR` for synthetic local tests; live Blob access
needs a separately supplied private credential. Its destructive `purge`
mode is not needed for reproduction and is not invoked here. Keep outputs
in an external protected directory. `researcher/analysis/compare_reviews.py`
checks canonical export integrity and completeness before comparing two
classifications with reference labels. Its `--help` documents the required
private reviews, mapping, corpus root, new output directory and explicit
labelling-complete flag. No private-data analysis is run for this release.

The repository preserves the instrument and analysis procedures. It cannot
independently reproduce private agreement statistics without authorised
access to the protected responses and mapping.
