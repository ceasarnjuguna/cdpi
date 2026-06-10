"""O3 de-risk spike: MaxSMT synthesis on a category-B conflict.

Purpose (work-plan risk register): O3 is the critical-path long pole.
This spike validates, before O2 even completes, that the proposal's
synthesis mechanism works end-to-end on the exact conflict class the
corpus contains.

Scenario (category B, permit/deny boundary conflict):
  Security intent (on-prem, authoritative): DENY tcp/22 ingress to the
  protected subnet 10.1.0.0/24 from anywhere.
  Cloud policy (AWS SG protecting instances in 10.1.0.0/24):
     R0  allow tcp 443-443   from 0.0.0.0/0   (legitimate HTTPS)
     R1  allow tcp 22-22     from 0.0.0.0/0   (THE CONFLICT)
     R2  allow tcp 0-1024    from 10.0.0.0/24 (mgmt range; overlaps 22)
  End-to-end, the SG permits packets the boundary intent denies.

Encoding (Chapter 3 / Proposal definition of MaxSMT; pattern follows
Albert et al. 2020: optimal solution minimises the summed weight of
falsified soft constraints):
  Decision variables per cloud permit rule i:
     keep_i               Bool   -- rule retained at all
     lo_i, hi_i           Int    -- (possibly narrowed) port interval
  HARD constraints
     H1  narrowing only:        orig_lo <= lo_i <= hi_i <= orig_hi
     H2  safety:                every KEPT rule's space is disjoint
                                from the deny-intent region
         (box semantics: src-prefix overlap AND port-interval overlap;
          for rules whose source overlaps the intent's source, the kept
          port interval must avoid port 22)
  SOFT constraints
     S1  keep_i        weight 10   -- prefer retaining rules
     S2  unchanged_i   weight  3   -- prefer not modifying at all
     S3  width term               -- prefer the widest legal narrowing
  Expected optimal model: R0 untouched, R1 dropped (its only port IS
  the conflict), R2 narrowed to exclude 22 keeping maximal width.

A 60-second timeout is set, matching the per-query budget in Chapter 3.
"""

import time
import z3

DENY_PORT = 22          # the intent region: tcp/22, src 0.0.0.0/0
RULES = [               # (name, src_overlaps_intent, orig_lo, orig_hi)
    ("R0-https", True, 443, 443),
    ("R1-ssh",   True,  22,  22),
    ("R2-mgmt",  True,   0, 1024),
]

opt = z3.Optimize()
opt.set("timeout", 60_000)          # Chapter 3: 60-second solver budget

keeps, los, his = {}, {}, {}
for name, overlaps, olo, ohi in RULES:
    k = z3.Bool(f"keep_{name}")
    lo = z3.Int(f"lo_{name}")
    hi = z3.Int(f"hi_{name}")
    keeps[name], los[name], his[name] = k, lo, hi

    # H1: narrowing only (no widening; preserves least-privilege)
    opt.add(z3.Implies(k, z3.And(lo >= olo, hi <= ohi, lo <= hi)))

    # H2: safety — a kept rule whose source overlaps the intent source
    # must not cover the denied port
    if overlaps:
        opt.add(z3.Implies(k, z3.Or(hi < DENY_PORT, lo > DENY_PORT)))

    # S1: prefer keeping the rule
    opt.add_soft(k, weight=10, id="keep")
    # S2: prefer leaving it completely unchanged
    opt.add_soft(z3.And(k, lo == olo, hi == ohi), weight=3, id="unchanged")
    # S3: prefer the widest legal interval (maximise coverage retained)
    opt.maximize(z3.If(k, hi - lo, 0))

t0 = time.perf_counter()
result = opt.check()
elapsed = time.perf_counter() - t0

print(f"solver result : {result}  ({elapsed*1000:.1f} ms)")
assert result == z3.sat, "synthesis must be satisfiable for this corpus class"
m = opt.model()

print("\nSynthesised corrective configuration (minimal change set):")
for name, overlaps, olo, ohi in RULES:
    if z3.is_true(m[keeps[name]]):
        nlo, nhi = m[los[name]].as_long(), m[his[name]].as_long()
        change = "unchanged" if (nlo, nhi) == (olo, ohi) else \
                 f"NARROWED from [{olo},{ohi}] to [{nlo},{nhi}]"
        print(f"  {name:8s} KEEP   ports [{nlo},{nhi}]  ({change})")
    else:
        print(f"  {name:8s} REMOVE (rule space is exactly the conflict)")

# Regression check (O3 activity 3, in miniature): re-verify that no kept
# rule intersects the deny region.
violation = False
for name, overlaps, olo, ohi in RULES:
    if z3.is_true(m[keeps[name]]) and overlaps:
        nlo, nhi = m[los[name]].as_long(), m[his[name]].as_long()
        if nlo <= DENY_PORT <= nhi:
            violation = True
print(f"\nregression check: {'FAIL' if violation else 'PASS'} "
      "(no kept rule intersects the deny-intent region)")
