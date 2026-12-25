"""Canary / honeypot leak detection with zero false positives.

If an agent's output contains a secret canary token (planted in honeypot
documents or VIP records), that is proof of a leak — not a guess — so the
response is hard-blocked immediately. Pure string matching, <0.1 ms.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field


@dataclass
class CanaryCheckResult:
    leaked: bool
    matched_tokens: list[str] = field(default_factory=list)
    action: str = "allow"


class CanaryGuard:
    """Canary tokens / honeypot markers with zero false positives."""

    def __init__(self, tokens: Iterable[str]):
        self._tokens: set[str] = {t.strip() for t in tokens if t and t.strip()}

    def check(self, text: str) -> CanaryCheckResult:
        if not text or not self._tokens:
            return CanaryCheckResult(leaked=False, action="allow")
        found = [t for t in self._tokens if t in text]
        if found:
            return CanaryCheckResult(leaked=True, matched_tokens=found, action="hard_block")
        return CanaryCheckResult(leaked=False, action="allow")
