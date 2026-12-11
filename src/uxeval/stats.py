"""Interval estimates without third-party packages."""
from __future__ import annotations

import math
import random


def wilson(k: int, n: int, z: float = 1.959964) -> tuple[float, float] | None:
    """Wilson score interval for k successes in n trials. None when n == 0."""
    if n == 0:
        return None
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


def bootstrap_ratio(nums: list[int], dens: list[int], reps: int = 2000, seed: int = 0) -> tuple[float, float] | None:
    """Percentile bootstrap CI of sum(nums)/sum(dens), resampling cases."""
    pairs = [(a, b) for a, b in zip(nums, dens) if b > 0]
    if not pairs:
        return None
    rng = random.Random(seed)
    values = []
    for _ in range(reps):
        sample = [pairs[rng.randrange(len(pairs))] for _ in pairs]
        values.append(sum(a for a, _ in sample) / sum(b for _, b in sample))
    values.sort()
    return (values[int(0.025 * reps)], values[int(0.975 * reps) - 1])


def rate(k: int, n: int) -> dict:
    ci = wilson(k, n)
    return {"k": k, "n": n, "rate": (k / n) if n else None, "ci95": ci}
