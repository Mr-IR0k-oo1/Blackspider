"""Statistics used by every runner. Stdlib only.

Percentiles use linear interpolation between closest ranks (the same definition as
numpy.percentile(method="linear")); analysis/validate.py recomputes them with an
independent nearest-rank implementation and checks agreement.
"""

from __future__ import annotations

import math
import statistics

# Two-sided 95% Student-t critical values, df 1..30 (larger df -> 1.96).
_T95 = [12.706, 4.303, 3.182, 2.776, 2.571, 2.447, 2.365, 2.306, 2.262, 2.228,
        2.201, 2.179, 2.160, 2.145, 2.131, 2.120, 2.110, 2.101, 2.093, 2.086,
        2.080, 2.074, 2.069, 2.064, 2.060, 2.056, 2.052, 2.048, 2.045, 2.042]


def percentile(values, q: float) -> float | None:
    """q in [0, 100]; linear interpolation (numpy 'linear')."""
    xs = sorted(values)
    if not xs:
        return None
    if len(xs) == 1:
        return float(xs[0])
    pos = (len(xs) - 1) * q / 100.0
    lo = math.floor(pos)
    hi = math.ceil(pos)
    if lo == hi:
        return float(xs[lo])
    return xs[lo] + (xs[hi] - xs[lo]) * (pos - lo)


def describe(values) -> dict:
    xs = [float(v) for v in values if v is not None]
    if not xs:
        return {"n": 0}
    return {
        "n": len(xs),
        "mean": statistics.fmean(xs),
        "stdev": statistics.stdev(xs) if len(xs) > 1 else 0.0,
        "min": min(xs),
        "p50": percentile(xs, 50),
        "p95": percentile(xs, 95),
        "p99": percentile(xs, 99),
        "max": max(xs),
    }


def ci95(values) -> dict:
    """Mean and 95% confidence half-width across repetitions (Student t)."""
    xs = [float(v) for v in values if v is not None]
    n = len(xs)
    if n == 0:
        return {"n": 0}
    mean = statistics.fmean(xs)
    if n == 1:
        return {"n": 1, "mean": mean, "half_width": None, "cv": None}
    sd = statistics.stdev(xs)
    t = _T95[n - 2] if n - 2 < len(_T95) else 1.96
    return {"n": n, "mean": mean, "stdev": sd, "half_width": t * sd / math.sqrt(n),
            "cv": sd / mean if mean else None, "min": min(xs), "max": max(xs)}


def prf(tp: int, fp: int, fn: int) -> dict:
    """Precision/recall/F1 exactly as specified: P=TP/(TP+FP), R=TP/(TP+FN), F1=2PR/(P+R).
    Undefined ratios (0/0) are reported as None, never as 1.0."""
    p = tp / (tp + fp) if tp + fp else None
    r = tp / (tp + fn) if tp + fn else None
    f1 = 2 * p * r / (p + r) if p is not None and r is not None and (p + r) > 0 else (0.0 if p == 0 or r == 0 else None)
    return {"tp": tp, "fp": fp, "fn": fn, "precision": p, "recall": r, "f1": f1}
