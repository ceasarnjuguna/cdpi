# Experimental precise repair

`src/cdpi/synth/precise.py` is a supplementary research component. Its
exports are available through `cdpi.synth`; importing them does not select
this path in the historical category-specific runners. The original RQ3
evaluation uses `synthesise_b_repair`, `synthesise_c_repair` and
`synthesise_d_repair`, with their original target-resolution contracts.

The optional component explores precision-preserving composite repair and
comprehensive post-repair checks. Its tests are in
`tests/test_precise_repair.py`. Neither its capabilities nor supplementary
results replace the original 77-attempt evaluation or establish that the
proposal's three-condition success threshold has been met. The accepted
RQ2 source excludes this component and its exports.

The exact core-only Git revision is recorded in
[`benchmarks/rq2/PROVENANCE.json`](../benchmarks/rq2/PROVENANCE.json).
The module was added in commit `a83e059`, after the evaluated core
`b310a25`, which does not contain it. It was not used in the held-out
pass. It is preserved separately in release history and is not a
production deployment recommendation.
