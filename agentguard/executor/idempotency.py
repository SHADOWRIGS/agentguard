"""In-memory idempotency store for MVP."""

from __future__ import annotations

from agentguard.models import StepResult


class IdempotencyStore:
    def __init__(self) -> None:
        self._store: dict[str, StepResult] = {}

    def seen(self, key: str) -> bool:
        return key in self._store

    def get(self, key: str) -> StepResult | None:
        return self._store.get(key)

    def record(self, key: str, result: StepResult) -> None:
        self._store[key] = result

    def clear(self) -> None:
        self._store.clear()
