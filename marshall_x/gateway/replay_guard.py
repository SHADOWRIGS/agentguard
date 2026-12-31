"""Replay protection for signed agent requests.

An agent signature binds the request body, but not *when* it was sent: a
captured, validly signed "pay 1,500" could be resent and approved again
(found on the bank stand v2, 26.12.2026 — a duplicate payment). This cache
makes the same (tenant, caller, body) idempotent inside a window: the first
request is processed once; every repeat gets the ORIGINAL result back, marked
``replay_of``, and nothing executes a second time. Concurrent duplicates wait
for the first one instead of racing it.

On by default whenever agent identity is enabled (signed bodies are the replay
vector), window ``MARSHALL_X_REPLAY_WINDOW_SECONDS`` (default 3600; 0 = off).
With a file ``path`` the cache is also kept in SQLite (audit 2026-12-28 SEC-03):
a restart no longer forgets which signed bodies were already processed, and a
second replica sharing the file returns the stored original instead of running
the request again. A duplicate that arrives at another replica while the first
is still being processed is refused (:class:`ReplayInFlight`, HTTP 409) rather
than run twice.
"""

from __future__ import annotations

import asyncio
import hashlib
import sqlite3
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from pathlib import Path
from typing import Any


class ReplayInFlight(Exception):
    """The same signed body is being processed right now by another replica."""


class ReplayCache:
    def __init__(
        self,
        window_seconds: float,
        max_entries: int = 100_000,
        clock=time.monotonic,
        *,
        path: str | None = None,
        encode: Callable[[Any], str] | None = None,
        decode: Callable[[str], Any] | None = None,
        wall_clock=time.time,
    ):
        self.window = window_seconds
        self.max_entries = max_entries
        self._clock = clock
        self._wall = wall_clock
        self._entries: OrderedDict[tuple, tuple[float, asyncio.Future]] = OrderedDict()
        self._db: sqlite3.Connection | None = None
        self._db_lock = threading.Lock()
        self._encode, self._decode = encode, decode
        if path and path != ":memory:":
            if encode is None or decode is None:
                raise ValueError("a durable replay cache needs encode and decode")
            Path(path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
            self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
            self._db.execute("PRAGMA journal_mode=WAL;")
            self._db.execute("PRAGMA busy_timeout=10000;")
            self._db.execute(
                "CREATE TABLE IF NOT EXISTS replay ("
                " k TEXT PRIMARY KEY, ts REAL NOT NULL, result TEXT)"
            )

    # --- durable side ---

    @staticmethod
    def _dbkey(key: tuple) -> str:
        return "\x1f".join(str(p) for p in key)

    def _db_claim(self, key: tuple) -> tuple[bool, Any]:
        """(claimed, stored_result). claimed=True: we own the key now. Otherwise
        stored_result is the original result, or raises ReplayInFlight."""
        assert self._db is not None
        k, now = self._dbkey(key), self._wall()
        with self._db_lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                row = self._db.execute("SELECT ts, result FROM replay WHERE k = ?", (k,)).fetchone()
                if row is not None and now - row[0] <= self.window:
                    self._db.execute("COMMIT")
                    if row[1] is None:
                        raise ReplayInFlight(k)
                    return False, self._decode(row[1])  # type: ignore[misc]
                self._db.execute(
                    "INSERT INTO replay (k, ts, result) VALUES (?, ?, NULL) "
                    "ON CONFLICT(k) DO UPDATE SET ts = excluded.ts, result = NULL",
                    (k, now),
                )
                self._db.execute("DELETE FROM replay WHERE ts < ?", (now - self.window,))
                self._db.execute("COMMIT")
            except ReplayInFlight:
                raise
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
        return True, None

    def _db_finish(self, key: tuple, result: Any | None) -> None:
        assert self._db is not None
        k = self._dbkey(key)
        with self._db_lock:
            if result is None:  # failed first attempt: let a genuine retry run
                self._db.execute("DELETE FROM replay WHERE k = ? AND result IS NULL", (k,))
            else:
                self._db.execute(
                    "UPDATE replay SET result = ? WHERE k = ?", (self._encode(result), k)  # type: ignore[misc]
                )

    @staticmethod
    def key(tenant: str, caller: str, body: bytes) -> tuple:
        return (tenant, caller, hashlib.sha256(body).hexdigest())

    def _evict(self, now: float) -> None:
        while self._entries:
            _, (ts, fut) = next(iter(self._entries.items()))
            if now - ts <= self.window and len(self._entries) <= self.max_entries:
                break
            if not fut.done() and now - ts <= self.window:
                break
            self._entries.popitem(last=False)

    async def run_once(self, key: tuple, work) -> tuple[Any, bool]:
        """Return (result, is_replay). ``work`` is awaited at most once per key
        inside the window. A failed first attempt is forgotten so a genuine
        retry can run."""
        now = self._clock()
        self._evict(now)
        hit = self._entries.get(key)
        if hit is not None and now - hit[0] <= self.window:
            return await asyncio.shield(hit[1]), True
        if self._db is not None:
            claimed, stored = self._db_claim(key)
            if not claimed:
                return stored, True
        fut: asyncio.Future = asyncio.get_running_loop().create_future()
        self._entries[key] = (now, fut)
        try:
            result = await work()
        except BaseException as exc:
            self._entries.pop(key, None)
            if self._db is not None:
                self._db_finish(key, None)
            fut.set_exception(exc)
            fut.exception()  # mark retrieved
            raise
        if self._db is not None:
            self._db_finish(key, result)
        fut.set_result(result)
        return result, False
