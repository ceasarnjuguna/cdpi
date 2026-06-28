"""Synthesis spike package (work-plan activity O3, de-risking pass).

A MaxSMT repair spike for the corpus conflict classes on the development
corpus:

* `synth_pass` - cross-domain boundary repairs (Category B against an
  explicit deny, Category D drift against the implicit deny / a narrowed
  CIDR), via one shared tightening core over Z3 Optimize.
* `shadow_pass` - Category C (shadow), an intra-ACL ordering repair
  (reorder the masked rule to fire, or remove a redundant one), certified
  security-preserving by Z3.
* `reverify` - applies a repair and re-runs the existing verification engine
  as the resolution oracle (cross-domain for B/D, shadow-specific for C).

The reverse emitters remain out of scope pending review of
`spike/synth_b_formulation.md`. Development partition only.
"""

# Import order matters: shadow_pass and synth_pass have no intra-package
# dependencies; reverify depends on both, so it is imported last.
from cdpi.synth.synth_pass import (RepairResult, RuleEdit, STATUS_SYNTHESISED,
                                   STATUS_TIMEOUT, STATUS_UNSAT,
                                   synthesise_b_repair, synthesise_d_repair)
from cdpi.synth.shadow_pass import (ShadowRepairResult, MOVE_REMOVE,
                                    MOVE_REORDER, STATUS_INSECURE,
                                    synthesise_c_repair)
from cdpi.synth.reverify import (ReverifyOutcome, ShadowReverifyOutcome,
                                 TAG_PARSER, TAG_REGRESSION, TAG_SEMANTIC,
                                 TAG_TIMEOUT, apply_repair, reverify,
                                 reverify_shadow)

__all__ = [
    # cross-domain (B, D)
    "RepairResult", "RuleEdit", "synthesise_b_repair", "synthesise_d_repair",
    "STATUS_SYNTHESISED", "STATUS_TIMEOUT", "STATUS_UNSAT",
    # shadow (C)
    "ShadowRepairResult", "synthesise_c_repair", "MOVE_REORDER", "MOVE_REMOVE",
    "STATUS_INSECURE",
    # reverify oracle + taxonomy
    "ReverifyOutcome", "ShadowReverifyOutcome", "apply_repair", "reverify",
    "reverify_shadow",
    "TAG_PARSER", "TAG_SEMANTIC", "TAG_REGRESSION", "TAG_TIMEOUT",
]
