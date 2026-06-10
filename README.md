# CDPI — Cross-Domain Policy Integration Tool

Build-phase repository for the MSc thesis *Automated Network Policy
Verification and Synthesis for Hybrid-Cloud Environments* (Ceasar
Njuguna Ngunu, 674429, USIU-Africa, ISR 6892). All design decisions
trace to the proposal's Chapter 3 and the Appendix A work plan.

## Status against the work plan
- [x] O1.1 CPM seven-field dataclass with documented abstraction
      semantics (`src/cdpi/cpm.py`)
- [x] O1.2 Cisco IOS ACL parser + translation (`parsers/cisco.py`);
      AWS SG parser + translation (`parsers/aws.py`); 12 unit tests
- [x] O3 de-risk spike: MaxSMT minimal corrective set on a category-B
      conflict — sat in ~6 ms, regression check PASS (`spike/`)
- [ ] O1.3 GitHub repo + branch protection + SSD/Drive backup (manual)
- [ ] O1.4-6 corpus build, two-step labelling, 90/10 split
- [ ] O2 two-pass verification engine
- [ ] O3 full synthesis engine + reverse emitters
- [ ] O4 time-reduction evaluation

## Setup
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
PYTHONPATH=src python3 -m pytest tests/ -q
python3 spike/maxsmt_spike.py
