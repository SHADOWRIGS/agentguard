"""Replay protection for signed agent requests.

An agent signature binds the request body, but not *when* it was sent: a
captured, validly signed "pay 1,500" could be resent and approved again
(found on the bank stand v2, 26.12.2026 — a duplicate payment). This cache
makes the same (tenant, caller, body) idempotent inside a window: the first
request is processed once; every repeat gets the ORIGINAL result back, marked
``replay_of``, and nothing executes a second time. Concurrent duplicates wait
for the first one instead of racing it.

On by default whenever agent identity is enabled (signed bodies are the replay
vector), window ``MARSHALIX_REPLAY_WINDOW_SECONDS`` (default 3600; 0 = off).
In-process: a multi-instance deployment needs the shared store (Postgres item).
"""

from __future__ import annotations

import asyncio
import hashlib
import time
from collections import OrderedDict
from typing import Any


class ReplayCache:
    def __init__(self, window_seconds: float, max_entries: int = 100_000, clock=time.monotonic):
        self.window = window_seconds
        self.max_entries = max_entries
        self._clock = clock
        self._entries: OrderedDict[tuple, tuple[float, asyncio.Future]] = OrderedDict()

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
        fut: asyncio.Future = asyncio.get_running_loop().create_future()
        self._entries[key] = (now, fut)
        try:
            result = await work()
        except BaseException as exc:
            self._entries.pop(key, None)
            fut.set_exception(exc)
            fut.exception()  # mark retrieved
            raise
        fut.set_result(result)
        return result, False
