"""Rhythm of calls: a script keeps time, a person does not."""

from __future__ import annotations

from datetime import datetime
from itertools import pairwise
from statistics import mean, pstdev


def is_regular(times: list[datetime]) -> bool:
    if len(times) < 10:
        return False
    ordered = sorted(times)
    gaps = [(b - a).total_seconds() for a, b in pairwise(ordered)]
    avg = mean(gaps)
    return avg >= 1 and pstdev(gaps) / avg < 0.3
