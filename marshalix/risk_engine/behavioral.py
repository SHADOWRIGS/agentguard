from __future__ import annotations

import statistics
from collections import Counter, defaultdict, deque
from dataclasses import dataclass


@dataclass
class AnomalyResult:
    is_anomalous: bool
    score: float
    reasons: list[str]


class BehavioralAnomalyDetector:
    """Лёгкий inline-детектор аномалий без LLM."""

    def __init__(self, window_size: int = 100) -> None:
        self._tools: dict[str, Counter[str]] = defaultdict(Counter)
        self._payload_sizes: dict[str, deque[int]] = defaultdict(lambda: deque(maxlen=window_size))

    def observe(self, agent_id: str, tool_name: str, payload_bytes: int) -> AnomalyResult:
        reasons: list[str] = []
        score = 0.0
        tool_counts = self._tools[agent_id]
        sizes = self._payload_sizes[agent_id]

        total_calls = sum(tool_counts.values())
        if total_calls >= 10 and tool_counts[tool_name] == 0:
            reasons.append(f"RARE_TOOL:{tool_name}")
            score += 0.6

        if len(sizes) >= 10:
            mean = statistics.mean(sizes)
            stdev = statistics.pstdev(sizes) or 1.0
            z = (payload_bytes - mean) / stdev
            if z > 3.0:
                reasons.append(f"PAYLOAD_SPIKE:z={z:.1f}")
                score += 0.5

        tool_counts[tool_name] += 1
        sizes.append(payload_bytes)
        return AnomalyResult(is_anomalous=score >= 0.5, score=round(min(score, 1.0), 2), reasons=reasons)
