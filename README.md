# CDPI — Cross-Domain Policy Integration Tool

Build-phase repository for the MSc thesis *Automated Network Policy
Verification and Synthesis for Hybrid-Cloud Environments* (Ceasar
Njuguna Ngunu, 674429, USIU-Africa). All design decisions
trace to the proposal's Chapter 3 and the Appendix A work plan.

## Status against the work plan
- [x] O1.1 CPM seven-field dataclass with documented abstraction
      semantics (`src/cdpi/cpm.py`)
- [x] O1.2 Cisco IOS ACL parser + translation (`parsers/cisco.py`);
      AWS SG parser + translation (`parsers/aws.py`); 12 unit tests
- [x] O3 de-risk spike: MaxSMT minimal corrective set on a category-B
      conflict — sat in ~6 ms, regression check PASS (`spike/`)
- [ ] O1.3 GitHub repo + branch protection + SSD/Drive backup (manual)
- [x] O1.4 corpus generator (100 pairs, 25 per category) +
      sandbox-realisation script (`src/cdpi/corpus/`, `scripts/`)
- [x] O1.6 90/10 development / held-out split (`corpus/partition.json`)
- [ ] O1.5 two-step labelling
- [ ] O2 two-pass verification engine
- [ ] O3 full synthesis engine + reverse emitters
- [ ] O4 time-reduction evaluation

## Corpus
`corpus/dev/` (90 pairs) and `corpus/heldout/` (10, SEALED until M5) each
hold one pair per directory: `cisco.cfg` (on-prem ACL), `aws_spec.json`
(the declarative cloud-rule recipe), `intended.json` (the constructed
conflict), and `aws_export.json` (the genuine cloud half). The exports
are produced by `scripts/realise_corpus.py`, which creates each Security
Group in the `cdpi-sandbox` VPC and saves its `describe-security-groups`
response verbatim, with two non-policy-bearing adjustments: the HTTP
`ResponseMetadata` envelope is dropped, and the AWS account ID is masked
to `000000000000` in `OwnerId` and `SecurityGroupArn` for repository
hygiene. No rule, CIDR, port, protocol or `VpcId` is altered, so the
exports remain genuine. The same masking is applied automatically on
every run.

## Setup
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
PYTHONPATH=src python3 -m pytest tests/ -q
python3 spike/maxsmt_spike.py
