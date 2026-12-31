"""Lightweight inline behaviour anomaly detector (no LLM)."""

from __future__ import annotations

import statistics
import threading
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field


@dataclass
class AnomalyResult:
    is_anomalous: bool
    score: float
    reasons: list[str] = field(default_factory=list)


class BehavioralAnomalyDetector:
    """Лёгкий inline-детектор аномалий без LLM: редкий инструмент и всплеск размера payload."""

    def __init__(self, window_size: int = 100, warmup: int = 10, z_threshold: float = 3.0) -> None:
        self._tools: dict[str, Counter[str]] = defaultdict(Counter)
        self._payload_sizes: dict[str, deque[int]] = defaultdict(lambda: deque(maxlen=window_size))
        self._warmup = warmup
        self._z = z_threshold
        self._lock = threading.Lock()

    def observe(self, agent_id: str, tool_name: str, payload_bytes: int) -> AnomalyResult:
        reasons: list[str] = []
        score = 0.0
        with self._lock:
            tool_counts = self._tools[agent_id]
            sizes = self._payload_sizes[agent_id]

            if sum(tool_counts.values()) >= self._warmup and tool_counts[tool_name] == 0:
                reasons.append(f"RARE_TOOL:{tool_name}")
                score += 0.6

            if len(sizes) >= self._warmup:
                mean = statistics.mean(sizes)
                # Floor the spread at 10% of the mean: with near-identical payloads a
                # raw stdev of ~0 would flag every few extra bytes as a spike.
                stdev = max(statistics.pstdev(sizes), 0.1 * mean, 1.0)
                z = (payload_bytes - mean) / stdev
                if z > self._z:
                    reasons.append(f"PAYLOAD_SPIKE:z={z:.1f}")
                    score += 0.5

            tool_counts[tool_name] += 1
            sizes.append(payload_bytes)
        return AnomalyResult(is_anomalous=score >= 0.5, score=round(min(score, 1.0), 2), reasons=reasons)
