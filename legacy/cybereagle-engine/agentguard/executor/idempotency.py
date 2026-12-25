"""Idempotency store — prevents duplicate execution of the same action."""

from __future__ import annotations

from typing import Any

from agentguard.models import canonical_json, sha256_hex


class IdempotencyStore:
    """In-memory idempotency store (MVP).

    Production would use Postgres or Redis for persistence across restarts.
    """

    def __init__(self) -> None:
        self._store: dict[str, dict[str, Any]] = {}

    def seen(self, key: str) -> bool:
        return key in self._store

    def get(self, key: str) -> dict[str, Any] | None:
        return self._store.get(key)

    def record(self, key: str, result: dict[str, Any]) -> None:
        self._store[key] = result

    @staticmethod
    def compute_key(decision_id: str, tool: str, args: dict[str, Any]) -> str:
        raw = (decision_id + tool).encode() + canonical_json(args)
        return sha256_hex(raw)
