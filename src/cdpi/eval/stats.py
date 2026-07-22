"""Exact binomial confidence intervals for the evaluation harness
(work-plan activity O2 part 2; proposal Chapter 3/4 evaluation protocol).

Realises the proposal's requirement that RQ1 detection accuracy be
reported with Clopper-Pearson exact confidence intervals. The interval is
the classic Beta-quantile form: for k successes in n Bernoulli trials at
confidence 1 - alpha,

    lower = BetaInv(alpha/2;     k,     n - k + 1)   (0 when k = 0)
    upper = BetaInv(1 - alpha/2; k + 1, n - k    )   (1 when k = n)

We deliberately avoid SciPy (not a project dependency; the project pins its
library set). The Beta quantile is obtained by bisecting the regularised
incomplete beta function I_x(a, b), which is itself evaluated with the
Lentz continued-fraction recurrence (Numerical Recipes, betacf) on top of
math.lgamma. This is self-contained, deterministic and accurate to ~1e-10,
which is far finer than any interval reported to Chapter 4.
"""

from __future__ import annotations

import math
from typing import Tuple

__all__ = ["reg_incomplete_beta", "beta_quantile", "clopper_pearson"]

_MAXIT = 300
_EPS = 1.0e-14
_FPMIN = 1.0e-300


def _betacf(a: float, b: float, x: float) -> float:
    """Continued-fraction expansion of the incomplete beta (Lentz's
    method). Used only in its region of fast convergence (x below the
    distribution's mean); the symmetry I_x(a,b) = 1 - I_{1-x}(b,a) handles
    the rest."""
    qab = a + b
    qap = a + 1.0
    qam = a - 1.0
    c = 1.0
    d = 1.0 - qab * x / qap
    if abs(d) < _FPMIN:
        d = _FPMIN
    d = 1.0 / d
    h = d
    for m in range(1, _MAXIT + 1):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        if abs(d) < _FPMIN:
            d = _FPMIN
        c = 1.0 + aa / c
        if abs(c) < _FPMIN:
            c = _FPMIN
        d = 1.0 / d
        h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        if abs(d) < _FPMIN:
            d = _FPMIN
        c = 1.0 + aa / c
        if abs(c) < _FPMIN:
            c = _FPMIN
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < _EPS:
            break
    return h


def reg_incomplete_beta(x: float, a: float, b: float) -> float:
    """The regularised incomplete beta function I_x(a, b), i.e. the CDF of
    a Beta(a, b) distribution at x. Monotone increasing in x on [0, 1]."""
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    log_beta = math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b)
    front = math.exp(log_beta + a * math.log(x) + b * math.log1p(-x))
    if x < (a + 1.0) / (a + b + 2.0):
        return front * _betacf(a, b, x) / a
    return 1.0 - front * _betacf(b, a, 1.0 - x) / b


def beta_quantile(p: float, a: float, b: float,
                  tol: float = 1.0e-12, maxit: int = 200) -> float:
    """Inverse Beta CDF: the x in [0, 1] with I_x(a, b) = p, found by
    bisection (the CDF is monotone, so bisection is robust and needs no
    derivative)."""
    if p <= 0.0:
        return 0.0
    if p >= 1.0:
        return 1.0
    lo, hi = 0.0, 1.0
    for _ in range(maxit):
        mid = 0.5 * (lo + hi)
        if reg_incomplete_beta(mid, a, b) < p:
            lo = mid
        else:
            hi = mid
        if hi - lo < tol:
            break
    return 0.5 * (lo + hi)


def clopper_pearson(k: int, n: int, alpha: float = 0.05) -> Tuple[float, float]:
    """Clopper-Pearson exact two-sided (1 - alpha) interval for the success
    probability behind k successes in n trials. n = 0 yields the
    uninformative (0, 1); k = 0 pins the lower bound to 0 and k = n pins the
    upper bound to 1 (the degenerate Beta cases)."""
    if n < 0 or k < 0 or k > n:
        raise ValueError(f"need 0 <= k <= n, got k={k}, n={n}")
    if n == 0:
        return (0.0, 1.0)
    lower = 0.0 if k == 0 else beta_quantile(alpha / 2.0, k, n - k + 1)
    upper = 1.0 if k == n else beta_quantile(1.0 - alpha / 2.0, k + 1, n - k)
    return (lower, upper)
