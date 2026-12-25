"""In-memory idempotency store for MVP."""

from __future__ import annotations

from marshalix.models import StepResult


class IdempotencyStore:
    def __init__(self) -> None:
        # None value = key reserved (in flight); a StepResult = completed.
        self._store: dict[str, StepResult | None] = {}

    def seen(self, key: str) -> bool:
        return key in self._store

    def claim(self, key: str) -> bool:
        """Atomically reserve a key for execution. Returns True to the FIRST
        caller only; a concurrent duplicate gets False and must not run again.

        This replaces a check-then-insert (seen() then record()) where two
        interleaved executions with the same key could both pass the check and
        run the side effect twice (TOCTOU). The reserve-and-set here runs with
        no await in between, so it is atomic against other claims.
        """
        if key in self._store:
            return False
        self._store[key] = None
        return True

    def get(self, key: str) -> StepResult | None:
        return self._store.get(key)

    def record(self, key: str, result: StepResult) -> None:
        self._store[key] = result

    def clear(self) -> None:
        self._store.clear()
