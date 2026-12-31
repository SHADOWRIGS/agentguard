"""Idempotency store for executed action steps.

In memory by default (tests, dry-run demos). With a file ``path`` it is backed
by SQLite, so a step that already ran is not run again after a restart or by
another gateway replica sharing the file (audit 2026-12-28 SEC-03).

A key claimed by a process that then crashed before recording the result stays
reserved: the step is not retried automatically. For side effects such as a
payment or a token revocation, "maybe ran, ask a human" is the safe failure;
"ran twice" is not.
"""

from __future__ import annotations

import sqlite3
import threading
from pathlib import Path

from marshall_x.models import StepResult


class IdempotencyStore:
    def __init__(self, path: str | None = None) -> None:
        # None value = key reserved (in flight); a StepResult = completed.
        self._store: dict[str, StepResult | None] = {}
        self._lock = threading.Lock()
        self._conn: sqlite3.Connection | None = None
        if path and path != ":memory:":
            Path(path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA busy_timeout=10000;")
            self._conn.execute(
                "CREATE TABLE IF NOT EXISTS idempotency ("
                " idem_key TEXT PRIMARY KEY, result TEXT)"
            )

    def seen(self, key: str) -> bool:
        if self._conn is None:
            return key in self._store
        with self._lock:
            return self._conn.execute(
                "SELECT 1 FROM idempotency WHERE idem_key = ?", (key,)
            ).fetchone() is not None

    def claim(self, key: str) -> bool:
        """Atomically reserve a key for execution. Returns True to the FIRST
        caller only; a concurrent duplicate gets False and must not run again.

        This replaces a check-then-insert (seen() then record()) where two
        interleaved executions with the same key could both pass the check and
        run the side effect twice (TOCTOU). In memory the reserve-and-set runs
        under a lock; on disk it is a single INSERT against a primary key, so it
        is atomic across processes too.
        """
        with self._lock:
            if self._conn is None:
                if key in self._store:
                    return False
                self._store[key] = None
                return True
            cur = self._conn.execute(
                "INSERT OR IGNORE INTO idempotency (idem_key, result) VALUES (?, NULL)", (key,)
            )
            return cur.rowcount == 1

    def get(self, key: str) -> StepResult | None:
        if self._conn is None:
            return self._store.get(key)
        with self._lock:
            row = self._conn.execute(
                "SELECT result FROM idempotency WHERE idem_key = ?", (key,)
            ).fetchone()
        if row is None or row[0] is None:
            return None
        return StepResult.model_validate_json(row[0])

    def record(self, key: str, result: StepResult) -> None:
        if self._conn is None:
            self._store[key] = result
            return
        with self._lock:
            self._conn.execute(
                "INSERT INTO idempotency (idem_key, result) VALUES (?, ?) "
                "ON CONFLICT(idem_key) DO UPDATE SET result = excluded.result",
                (key, result.model_dump_json()),
            )

    def clear(self) -> None:
        with self._lock:
            self._store.clear()
            if self._conn is not None:
                self._conn.execute("DELETE FROM idempotency")
