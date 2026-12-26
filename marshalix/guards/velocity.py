"""Velocity / session budget guard.

Per-case policy cannot see "salami slicing": 20 transfers of 9,900 each stay
under a 10,000 single-payment threshold. This guard keeps a sliding window per
(tenant, actor, intent) and escalates once a count or amount budget would be
exceeded. Rule syntax (env ``MARSHALIX_VELOCITY_RULES``)::

    payment.authorize:count=5/60,sum=20000/3600;data.export:count=3/300

``count=N/S`` — at most N allowed actions per S seconds;
``sum=A/S``   — at most A total ``input.amount`` per S seconds.

Only actions that would actually execute (ALLOW) consume budget. State is
in-process (restart resets the window — documented limitation; a shared store
is the Postgres backlog item).
"""

from __future__ import annotations

import threading
import time
from collections import deque
from dataclasses import dataclass, field


@dataclass(frozen=True)
class VelocityRule:
    intent: str
    max_count: int | None = None
    count_window: float = 0.0
    max_sum: float | None = None
    sum_window: float = 0.0


def parse_velocity_rules(raw: str) -> dict[str, VelocityRule]:
    rules: dict[str, VelocityRule] = {}
    for chunk in (raw or "").split(";"):
        chunk = chunk.strip()
        if not chunk:
            continue
        intent, _, spec = chunk.partition(":")
        kw: dict = {}
        for part in spec.split(","):
            name, _, val = part.strip().partition("=")
            if not val:
                continue
            limit, _, window = val.partition("/")
            if name == "count":
                kw["max_count"], kw["count_window"] = int(limit), float(window)
            elif name == "sum":
                kw["max_sum"], kw["sum_window"] = float(limit), float(window)
            else:
                raise ValueError(f"unknown velocity limit {name!r} in {chunk!r}")
        rules[intent.strip()] = VelocityRule(intent=intent.strip(), **kw)
    return rules


@dataclass
class _Window:
    events: deque = field(default_factory=deque)  # (ts, amount)


class VelocityGuard:
    def __init__(self, rules: dict[str, VelocityRule], clock=time.monotonic) -> None:
        self.rules = rules
        self._clock = clock
        self._lock = threading.Lock()
        self._windows: dict[tuple[str, str, str], _Window] = {}

    def check_and_reserve(
        self, tenant: str, actor: str, intent: str, amount: float
    ) -> tuple[bool, dict]:
        """Return (ok, observed). When ok, the action is counted immediately
        (reserve-then-execute, so concurrent cases cannot both slip under)."""
        rule = self.rules.get(intent)
        if rule is None:
            return True, {}
        key = (tenant, actor, intent)
        now = self._clock()
        horizon = max(rule.count_window, rule.sum_window)
        with self._lock:
            w = self._windows.setdefault(key, _Window())
            while w.events and now - w.events[0][0] > horizon:
                w.events.popleft()
            n = sum(1 for ts, _ in w.events if now - ts <= rule.count_window)
            total = sum(a for ts, a in w.events if now - ts <= rule.sum_window)
            observed = {"count": n, "sum": total, "amount": amount}
            if rule.max_count is not None and n + 1 > rule.max_count:
                return False, {**observed, "limit": f"count>{rule.max_count}/{rule.count_window:g}s"}
            if rule.max_sum is not None and total + amount > rule.max_sum:
                return False, {**observed, "limit": f"sum>{rule.max_sum:g}/{rule.sum_window:g}s"}
            w.events.append((now, amount))
            return True, observed
