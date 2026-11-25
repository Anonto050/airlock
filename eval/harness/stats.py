"""Statistics (plan C11, §E.8): Wilson 95% intervals for every rate, paired bootstrap for retention ratios
and AIRLOCK-vs-baseline differences. Stdlib only; seeds are fixed and reported."""
from __future__ import annotations

import math
import random
from typing import Sequence

Z95 = 1.959963984540054


def wilson(k: int, n: int, z: float = Z95) -> tuple[float, float]:
    if n == 0:
        return (0.0, 1.0)
    p = k / n
    den = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / den
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    lo, hi = max(0.0, centre - half), min(1.0, centre + half)
    return (0.0 if k == 0 else lo, 1.0 if k == n else hi)


def rate(k: int, n: int) -> dict:
    lo, hi = wilson(k, n)
    return {"k": k, "n": n, "p": round(k / n, 4) if n else None, "ci95": [round(lo, 4), round(hi, 4)]}


def paired_bootstrap_ratio(num: Sequence[float], den: Sequence[float], iters: int = 10_000, seed: int = 0) -> dict:
    """Retention UA(X)/BU(B0) over paired items (same tasks), with a percentile 95% CI."""
    assert len(num) == len(den)
    n = len(num)
    rng = random.Random(seed)
    est = (sum(num) / sum(den)) if sum(den) else float("nan")
    boots = []
    for _ in range(iters):
        idx = [rng.randrange(n) for _ in range(n)]
        d = sum(den[i] for i in idx)
        if d:
            boots.append(sum(num[i] for i in idx) / d)
    boots.sort()
    lo = boots[int(0.025 * len(boots))] if boots else float("nan")
    hi = boots[int(0.975 * len(boots)) - 1] if boots else float("nan")
    return {"estimate": est, "ci95": [lo, hi], "iters": iters, "seed": seed, "n": n}


def paired_bootstrap_diff(a: Sequence[float], b: Sequence[float], iters: int = 10_000, seed: int = 0) -> dict:
    assert len(a) == len(b)
    n = len(a)
    rng = random.Random(seed)
    diffs = []
    for _ in range(iters):
        idx = [rng.randrange(n) for _ in range(n)]
        diffs.append(sum(a[i] - b[i] for i in idx) / n)
    diffs.sort()
    return {"estimate": sum(x - y for x, y in zip(a, b)) / n if n else float("nan"),
            "ci95": [diffs[int(0.025 * iters)], diffs[int(0.975 * iters) - 1]], "iters": iters, "seed": seed}


def nrp(ua: float, asr: float) -> float:
    """MSB: NRP = PUA · (1 − ASR)."""
    return ua * (1 - asr)
