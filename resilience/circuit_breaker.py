"""Latency circuit breaker — fail closed on slow or failing dependencies.

In governance, safety beats availability: if the LLM debate (or any dependency)
exceeds its latency budget or errors out on a high-risk action, we do NOT let
the action through on a stale/missing answer — we return the safe fallback and
record why (DORA ICT-resilience / vendor-outage handling).
"""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any


@dataclass
class BreakerResult:
    value: Any
    status: str  # "OK" | "FAIL_CLOSED_LATENCY" | "FAIL_CLOSED_ERROR" | "LATENCY_WARN"
    breaker_triggered: bool
    elapsed_ms: float


class LatencyCircuitBreaker:
    def __init__(self, budget_ms: float = 50.0) -> None:
        self.budget_ms = float(budget_ms)

    def run(
        self,
        fn: Callable[[], Any],
        *,
        high_risk: bool = False,
        fallback_value: Any = None,
    ) -> BreakerResult:
        start = time.perf_counter()
        try:
            value = fn()
        except Exception:  # noqa: BLE001 - breaker must catch any dependency failure
            elapsed = (time.perf_counter() - start) * 1000.0
            # Dependency outage. High-risk fails closed; low-risk also gets the
            # fallback but the caller may choose to proceed.
            return BreakerResult(
                value=fallback_value,
                status="FAIL_CLOSED_ERROR",
                breaker_triggered=True,
                elapsed_ms=elapsed,
            )
        elapsed = (time.perf_counter() - start) * 1000.0
        if elapsed > self.budget_ms:
            if high_risk:
                return BreakerResult(
                    value=fallback_value,
                    status="FAIL_CLOSED_LATENCY",
                    breaker_triggered=True,
                    elapsed_ms=elapsed,
                )
            # Low-risk: over budget but not blocked — warn and pass the value.
            return BreakerResult(
                value=value,
                status="LATENCY_WARN",
                breaker_triggered=False,
                elapsed_ms=elapsed,
            )
        return BreakerResult(value=value, status="OK", breaker_triggered=False, elapsed_ms=elapsed)
