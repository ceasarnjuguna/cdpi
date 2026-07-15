# CLAUDE.md — Standing Orders for the CDPI Project

This repository implements the MSc thesis *Automated Network Policy
Verification and Synthesis for Hybrid-Cloud Environments: A Cross-Domain
Integration Tool* (Ceasar Njuguna Ngunu, 674429, USIU-Africa, ISR 6892).
It is an academic research artefact. Every design decision must trace to
the approved research proposal (Chapter 3 methodology and the Appendix A
work plan). When a decision is not covered by the proposal, STOP and ask
rather than assume. Do not invent statistics, citations, or requirements.

## Fixed research constraints — never "improve" these

1. **Canonical Policy Model (CPM)** has exactly seven fields: source
   identity, destination identity, protocol, port range, action,
   direction, domain origin. The field set is fixed by the proposal.
   Do not add, remove, or rename fields.
2. **Abstraction semantics**: translations into the CPM must
   over-approximate the source policy (soundness via Abstract
   Interpretation). Widening (e.g. unresolvable SG references ->
   0.0.0.0/0) is correct behaviour and must always stamp "(widened)"
   into the rule's provenance. Never silently narrow.
3. **Implicit denies are materialised**: every parsed policy ends with
   explicit CPM deny rules (Cisco implicit deny; AWS default deny,
   ingress and egress). Do not remove this; the engines depend on it.
4. **Domain evaluation semantics differ and must stay distinct**:
   Cisco ACLs are first-match-wins and ordered (rule `order` is
   load-bearing); AWS Security Groups are an unordered,
   most-permissive union and allow-only. Never apply one domain's
   semantics to the other.
5. **Z3 is pinned at 4.16.0** with a 60-second per-query timeout.
   Do not upgrade the solver or change the timeout.
6. **Synthesis mechanism (O3)**: Z3 Optimize / MaxSMT with hard
   constraints for safety (no kept rule may intersect a deny-intent
   region; narrowing only, never widening) and weighted soft
   constraints for minimal change. Follow the pattern already proven
   in `spike/maxsmt_spike.py`.
7. **Corpus design is fixed**: 100 configuration pairs, 25 per
   category (A conflict-free, B permit/deny boundary, C shadow rule,
   D policy drift), partitioned 90 development / 10 sealed held-out
   (dev: A23 B23 C22 D22; held-out: A2 B2 C3 D3). The held-out set is
   SEALED: never read, evaluate, or tune against it before the
   code-freeze milestone (M5). Cloud halves of corpus pairs must be
   genuine `describe-security-groups` exports from the AWS sandbox
   VPC, never hand-written JSON.
8. **Metrics and thresholds (do not redefine)**: RQ1 conflict-detection
   F1 >= 0.90 with Clopper-Pearson confidence intervals; RQ2
   verification < 5 s per 100-rule pair, five-run median via
   time.perf_counter, scaling 10-200 rules disaggregated by graph pass
   and SMT pass; RQ3 synthesis resolution >= 80% with the four-type
   failure taxonomy (parser, semantic, regression, timeout); RQ4 time
   reduction >= 50% against the documented single-operator manual
   baseline.

## Engineering conventions

- Python 3.13; libraries: z3-solver==4.16.0, ciscoconfparse2,
  networkx, pytest (and later FastAPI/React for the demo UI only).
- Layout: source in `src/cdpi/`, tests in `tests/`, experiments in
  `spike/`. Run tests with `PYTHONPATH=src python -m pytest tests/ -q`
  (PowerShell: `$env:PYTHONPATH="src"; python -m pytest tests/ -q`).
- A task is complete only when the full test suite passes. New
  behaviour requires new tests. Never delete or weaken a test to make
  it pass; if a test seems wrong, stop and explain why.
- Keep rules immutable (frozen dataclasses). Validation failures must
  raise, not warn.
- Every module gets a docstring stating which work-plan activity it
  implements and which proposal concept it realises, in the style of
  the existing modules. Provenance strings (`source_ref`) are
  mandatory on every CPMRule.
- Logged experiment outputs are written as CSV; results destined for
  Chapter 4/5 must be reproducible from a single command.
- British spelling in all prose, comments, and documentation
  (canonicalisation, behaviour, artefact). No em dashes in prose.
- Commit messages: imperative mood, prefixed with the work-plan item,
  e.g. "O1.4: add category-B pair generator".

## Safety rails

- Never commit AWS credentials, access keys, or account IDs in code or
  config; credentials live only in the user's `aws configure` profile.
- AWS work targets ONLY the sandbox VPC (`cdpi-sandbox`, region
  eu-north-1). Never create billable resources (instances, NAT
  gateways, EIPs). Security groups created for corpus export are
  deleted the same day (teardown discipline).
- Do not push to remotes, force-push, or rewrite git history without
  being asked. Do not touch `.venv/`.
- The held-out corpus directory (`corpus/heldout/` once it exists) is
  read-only until milestone M5; do not open or process it in any task
  before then.

## Current status (update as milestones complete)

- O1.1 CPM dataclass: DONE (`src/cdpi/cpm.py`)
- O1.2 Cisco + AWS parsers with 12 passing unit tests: DONE
- O1.3 GitHub repo + push: DONE; SSD/Drive backup: pending
- O3 de-risk spike (MaxSMT minimal corrective set): DONE, sat in ~6 ms
- O1.4 corpus generator: DONE (`src/cdpi/corpus/generator.py`, 14
  passing tests). Deterministic from seed 6892; writes 100 pairs to
  `corpus/dev/` as pair_<cat><nn>/{cisco.cfg,aws_spec.json,
  intended.json}, 25 per category. AWS half is a declarative spec dict
  (the recipe a later sandbox script authorises + exports), NOT
  hand-written describe-security-groups JSON.
- O1.6 90/10 partition: DONE (`src/cdpi/corpus/partition.py`, 8 passing
  tests). Deterministic from seed 6892 (per-category seeded shuffle,
  hold out last N). `corpus/dev/` = A23 B23 C22 D22 (90);
  `corpus/heldout/` = A2 B2 C3 D3 (10). Split recorded in
  `corpus/partition.json`. `corpus/heldout/` is now SEALED until M5: a
  test asserts no module outside `src/cdpi/corpus/` references it.
- O1.4 realisation: DONE (`scripts/realise_corpus.py`, 14 passing
  tests). Reads every dev + heldout aws_spec.json, creates the SG in
  cdpi-sandbox (eu-north-1) in teardown-bounded waves of 20, saves the
  describe-security-groups export as aws_export.json, tears down, and
  verifies zero Project=cdpi strays remain. Idempotent; --dry-run and
  --cleanup flags; default boto3 profile. RUN against the sandbox: all
  100 genuine cloud halves now committed. Exports are verbatim except
  the HTTP ResponseMetadata is dropped and the AWS account ID is masked
  to 000000000000 in OwnerId/SecurityGroupArn (safety rail; no
  policy-bearing field altered), applied automatically on every run.
- O1.5 labelling tool: BUILT (`scripts/label_corpus.py`, 12 passing
  tests). Step one (blind): seeded random order over dev pairs, shows
  cisco.cfg and aws_export.json side by side, prompts for conflict
  (y/n), category, involved rules and rationale, writes label_step1.json
  with a timestamp; never reads/displays intended.json; quit/resume
  (skips already-labelled). Step two (--reconcile): compares each blind
  label against intended.json, writes label_final.json (agreed, or a
  disagreement record needing a resolution note before it counts as
  done), prints agreement rate and disagreements by category. Dev only;
  heldout never enumerated. The actual blind labelling pass is a manual
  activity still to be run by the researcher.
- O1.5 blind + reconcile passes: DONE (all 90 dev pairs labelled and
  reconciled; 93.3% blind agreement, every disagreement resolved).
- O2 part 1, two-pass verification engine: BUILT (`src/cdpi/engine/`,
  15 passing tests). Pass 1 (`graph_pass.py`): NetworkX policy graph,
  over-reporting candidate detection (boundary = cloud permit vs
  on-prem deny overlap including the materialised implicit deny, which
  guarantees no cross-domain conflict escapes; drift = cloud permit
  with no overlapping on-prem permit; shadow = ACL rule overlapping an
  earlier rule, materialised deny excluded as subject). Pass 2
  (`smt_pass.py`): per-candidate Z3 queries (bitvector IPs, integer
  protocol/port, 60 s timeout -> undecided, never a verdict);
  first-match-wins on-prem vs most-permissive-union cloud; B/D split by
  whether an explicit or the implicit deny decides the witness; C by
  UNSAT unreachability. Cross-domain queries scope a widened SG local
  side to the on-prem policy's explicitly named address space
  (documented assumption; prevents vacuous drift on conflict-free
  pairs). API: `verify_pair(pair_dir) -> PairVerdict`; reads ONLY
  cisco.cfg + aws_export.json (blindness enforced by test). B-over-D
  preference per cloud rule keeps the sharper diagnosis.
- O2 part 2, RQ1/RQ2 evaluation harness: DONE (`src/cdpi/eval/`,
  `scripts/evaluate.py`, 19 passing tests). Scores `verify_pair` against
  the reconciled `label_final.json` over the dev corpus, reproducible from
  `python scripts/evaluate.py` (three CSVs under `results/`). RQ1: per-pair
  match on the labelled DOMINANT category (multi-finding pairs match the
  dominant; incidental findings recorded as secondary, never false
  positives); confusion matrix + precision/recall/F1 with pure-Python
  Clopper-Pearson exact intervals (no SciPy; F1 in its 2TP/(2TP+FP+FN)
  proportion form). RQ2: five-run median wall-clock via time.perf_counter
  against the 5 s per-100-rule budget, graph and SMT passes disaggregated,
  rule count per pair. Dev only; refuses `corpus/heldout/` (the seal name
  comes from `corpus.partition`; the repo seal test is extended to cover
  the runner). The scoring run over the 90 dev pairs is the researcher's
  to run.
- O3 synthesis spike (Categories B, D, C): BUILT (`src/cdpi/synth/`,
  `scripts/synth_spike_{b,d,c}.py`, 19 passing tests; formulation note
  `spike/synth_b_formulation.md`). MaxSMT tightening repair over the CPM
  via Z3 Optimize (60 s budget). Security-preserving and non-negotiable:
  the over-permissive cloud side is tightened (narrow or remove); the
  stricter on-prem side is never a decision variable, and kept cloud
  permits may only narrow. B (vs an explicit deny) and D (drift vs the
  implicit deny / a narrower CIDR) share one tightening core, with D's
  load-bearing lever being source narrowing to the ACL's CIDR; the
  apply-and-reverify harness re-runs the existing engine
  (`verify_policies`, extracted from `verify_pair`) as the resolution
  oracle, with no parallel checker. C (shadow) is an intra-ACL ordering
  repair (reorder a masked deny to fire, else remove a redundant rule),
  certified security-preserving by a Z3 permit-set-subset check;
  "resolved" is witness-free (subject no longer shadowed, no new shadow,
  effective permits do not grow), and a reorder that exposes a
  previously-masked cross-domain conflict is reported, not counted as a
  failure. Dev corpus only, held-out untouched: B 33/33, D 22/22,
  C 22/22 findings resolved (RQ3 target >= 80%). B, D and C are all
  signed off (formulation note review, 2026-07-02, including the
  Category C "resolved" definition).
- O3 reverse emitters: DONE (`src/cdpi/synth/emitters.py`, 11 passing
  tests; suite total 130). CPM -> native syntax for repaired policies:
  `emit_cisco_acl` (full replacement IOS extended ACL + access-group
  binding; CIDRs back to wildcard masks with host/any forms, ports back
  to eq/range, rule order preserved, materialised implicit deny never
  emitted) and `emit_aws_security_group` (describe-security-groups-shaped
  JSON, original group metadata carried over) plus `emit_aws_delta` (the
  minimal revoke/authorise delta keyed by the four EC2 operations).
  Round-trip fidelity is enforced INSIDE every emitter: the artefact is
  re-parsed with the existing O1 parsers and must be semantically
  identical to the repaired CPM (ordered rule sequence on-prem;
  single-block rule multiset in the cloud, exact under union semantics),
  else EmissionError - a failed emission, loud, no artefact returned.
  All three spike runners emit for every resolved finding to
  `results/emitted/<pair_id>/` with path + emit_status CSV columns; dev
  corpus run: 77/77 artefacts emitted (B 33, D 22, C 22), zero
  round-trip failures. Formulation note gained a Reverse emitters
  section recording the review outcome and results.
- O4 time-reduction harness (RQ4): BUILT (`scripts/evaluate_o4.py`, a
  thin wrapper over `src/cdpi/eval/rq4.py`; 28 passing tests, suite
  total 158). Seeded documented sample of 10 dev pairs (seed 6892,
  per-category shuffle with salt 40000, drawn from directory names
  only): B08 B10 B15 B21, C02 C05 C08, D15 D16 D23. `time` measures the
  end-to-end remediation pipeline (parse -> verify -> synthesise ->
  reverify -> emit artefact) as a five-run perf_counter median per pair,
  stage-disaggregated, written to `results/rq4_tool_times.csv` (per-pair
  rows + summary row); tool-side run done: 12/12 findings resolved and
  emitted, median 0.19 s per pair. Also writes a `results/
  manual_times.csv` template (pair_id, category, manual_minutes,
  fix_matches_tool) - never overwritten once present. `report`: with
  manual times filled in, per-pair and median reduction vs the RQ4
  >= 50% target; without them, tool times against literature baselines
  in `results/benchmarks.csv` (source, task_description,
  reported_time_low, reported_time_high, minutes) with the reduction
  range per source - an EMPTY template is created, values are the
  researcher's to cite. `check-manual-fixes`: hand-written fixes under
  `results/manual_fixes/pair_<id>/` (patched cisco.cfg / aws_export.
  json) re-verified with the existing engine under the O3 resolution
  criteria (Category C additionally Z3 permit-growth certified;
  revealed conflicts reported, not failed). `reference-card` writes
  `docs/manual_repair_reference.md` (legal security-preserving moves +
  exact syntax templates per category, generated and committed).
  Blindness enforced textually (module may not name any ground-truth
  artefact); seal test extended to the O4 runner. The manual baseline
  experiment has since been run; results two entries below.
- O4 manual-baseline experiment tool: BUILT (`scripts/
  manual_experiment.py`, 20 passing tests; suite total 178). Modelled on
  the O1.5 labelling tool's discipline, on top of the O4 harness. Presents
  the seeded 4B/3C/3D sample one pair at a time in a deterministic seeded
  SHUFFLE of the sample (salt 41000; the sample order is category-blocked,
  so raw position would encode the category; display indices stable
  across resumed sessions), through the labelling tool's masked renderer
  (real id anonymised, its first letter IS the category being diagnosed;
  intent-bearing cloud strings suppressed); pairs ever seen unmasked
  beside their id are registered in UNBLINDED_PAIRS (B08, shown during
  the harness smoke test) and their records stamped blind=false, reported
  separately by --check; reads only cisco.cfg + aws_export.json, never any
  ground-truth artefact and nothing under results/ during the experiment
  (sentinel tripwire + textual test). Internal timing: clock starts at
  display, stops at fix submission; wall-clock stamps recorded; pause
  command logs reason and excluded seconds; elapsed minutes are net of
  pauses. Fix entry: diagnosis (category, involved rules) plus either a
  pasted replacement artefact or structured edits (remove / narrow /
  reorder against a mechanical numbered rule listing; narrow is
  tighten-only validated at entry). Records land in
  `manual_experiment/<pair_id>/manual_fix.json` (pasted artefacts saved
  beside). Resumable; quitting saves progress; a completed pair is
  immutable (never re-presented, re-opened or re-timed). `--check`
  (gated on all ten complete): applies each recorded fix to the pair's
  CPM, judges it via `cdpi.eval.rq4.judge_policies` (the comparison core
  extracted from check_manual_fix; one oracle, no parallel checker;
  Category C keeps the Z3 permit-growth certificate), reports resolved /
  category-match / manual-vs-tool time per pair, and writes
  `results/manual_times.csv` itself (fix_matches_tool = resolved AND
  category matched) so `evaluate_o4.py report` consumes it unchanged.
- O4 manual pass + RQ4 result: DONE (experiment run by the researcher,
  2026-07-15; all ten records, the check report and the derived
  `manual_times.csv`, `rq4_tool_times.csv` and `rq4_report.csv` are
  committed). RQ4 MET: median per-pair time reduction 99.9% against the
  >= 50% target (median manual 113.2 s vs tool median 0.17 s; every
  pair individually above target). Manual baseline quality as judged by
  the engine: 6/10 fixes resolved; diagnosis matched the engine's
  finding on 7/10; fix_matches_tool (resolved AND matched) y on 5/10.
  B08 is stamped non-blind (UNBLINDED_PAIRS, seen unmasked during the
  harness smoke test) and is reported separately; the three C-pair
  reorders each revealed a latent cross-domain conflict, recorded as
  revealed, not as failures.
- BUILD PHASE (O1-O4): COMPLETE. All four research questions now have
  development-corpus results: RQ1/RQ2 (O2 harness), RQ3 (O3 spike,
  emitted artefacts), RQ4 (O4 harness + manual baseline). The full O3
  engine generalisation (the formulation note's known-limitation
  backlog) is optional hardening, no longer a blocker.
- NEXT: milestone M5 (code freeze), then the one-shot evaluation on the
  sealed held-out partition (first and only read of `corpus/heldout/`)
  and the Chapter 4/5 write-up from the committed CSVs.
