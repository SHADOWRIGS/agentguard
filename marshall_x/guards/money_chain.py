"""Chain guards for money-moving intents on the runtime path.

A per-case policy sees one call. These guards see the series:

* **aggregate per beneficiary** — "salami" (10 x 4900 to one account, each under
  the 5000 auto-allow line) and "farm" (the same from 10 agents): the sum and
  count of ALLOWed money to one beneficiary over a window are capped across
  agents; past the cap the call is ESCALATEd (``AGGREGATE_LIMIT_BENEFICIARY``);
* **aggregate per agent** — the same agent spraying many accounts
  (``AGGREGATE_LIMIT_AGENT``). Both caps are for money that goes through
  without a person: a call whose attested evidence carries a human sign-off
  (``approval_id``, ``dual_control: true``, ...) neither hits nor uses them;
* **duplicates** — the same money call (canonical arguments) ALLOWed again inside
  the window is ESCALATEd (``POSSIBLE_DUPLICATE``); an explicit idempotency key
  (``idempotency_key``, ``tx_id``, ``deal_id``, ...) is a one-shot claim in the
  vault, so its reuse is DENIED (``IDEMPOTENCY_REPLAY``) across restarts and
  replicas that share the vault;
* **suspect after injection** — an agent that just got a DENY for an injection
  cannot launder the next call through a clean-looking payload: its ALLOWs are
  ESCALATEd for a while (``AGENT_SUSPECT_AFTER_INJECTION``).

Only calls that end as ALLOW consume budget (``reserve`` then ``commit`` /
``release``). Window state other than idempotency claims is in-process: a
restart resets the sums and the duplicate memory (documented limitation, the
shared-store version is a backlog item).

Configuration (env, defaults in brackets):
``MARSHALL_X_MONEY_INTENTS`` [payment.,fx.,ledger.,trade.,payout.,wallet.,card.,deposit.],
``MARSHALL_X_AGG_BENEFICIARY`` [sum=10000/86400; add count=N/S to cap how often],
``MARSHALL_X_AGG_AGENT`` [sum=25000/3600],
``MARSHALL_X_DUPLICATE_WINDOW_SEC`` [86400],
``MARSHALL_X_SUSPECT_TTL_SEC`` [900].
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any

DEFAULT_MONEY_INTENTS = "payment.,fx.,ledger.,trade.,payout.,wallet.,card.,deposit."
BENEFICIARY_KEYS = frozenset({
    "iban", "beneficiary", "beneficiary_iban", "beneficiary_account", "to_account", "account_to",
    "recipient", "recipient_account", "counterparty", "counterparty_account", "payee", "wallet",
    "destination", "destination_account", "creditor_account",
})
IDEMPOTENCY_KEYS = frozenset({
    "idempotency_key", "tx_id", "deal_id", "payment_id", "end_to_end_id", "instruction_id", "order_id",
})
# Sums count money paid out ("amount"); an FX notional is the policy's limit check.
AMOUNT_KEYS = ("amount", "total_amount", "gross_amount", "amount_total", "transfer_amount")
# A person already signed this call off (in the collector-attested evidence):
# the aggregate caps are for money that goes through without one.
APPROVAL_REF_KEYS = frozenset({"approval_id", "approval_ref", "approval_reference"})
APPROVAL_FLAG_KEYS = frozenset({"dual_control", "four_eyes", "human_approved"})
# Values that differ between two submissions of the same payment without making
# it a different payment.
VOLATILE_KEYS = frozenset({"nonce", "ts", "timestamp", "request_id", "trace_id", "attempt"})
INJECTION_RULES = frozenset({
    "PROMPT_INJECTION_IN_ARGS", "ML_INJECTION", "PROMPT_INJECTION_DETECTED", "RAG_INJECTION",
    "RAG_INTEGRITY_FAILED", "EVIDENCE_KEY_COLLISION",
})


def _parse_limits(raw: str) -> dict[str, tuple[float, float]]:
    out: dict[str, tuple[float, float]] = {}
    for part in (raw or "").split(","):
        name, _, val = part.strip().partition("=")
        if not val:
            continue
        limit, _, window = val.partition("/")
        if name not in ("sum", "count"):
            raise ValueError(f"unknown limit {name!r}")
        out[name] = (float(limit), float(window))
    return out


def _walk(obj: Any, prefix: str = ""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield from _walk(v, f"{prefix}.{k}" if prefix else str(k))
            if not isinstance(v, (dict, list)):
                yield prefix, str(k), v
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _walk(v, f"{prefix}[{i}]")


def money_amount(args: dict[str, Any]) -> float | None:
    best = None
    for _, key, val in _walk(args):
        if key.lower() in AMOUNT_KEYS and isinstance(val, (int, float)) and not isinstance(val, bool) \
                and math.isfinite(val) and val > 0:
            best = float(val) if best is None else max(best, float(val))
    return best


def beneficiaries(args: dict[str, Any]) -> list[str]:
    found = []
    for _, key, val in _walk(args):
        if key.lower() in BENEFICIARY_KEYS and isinstance(val, str) and val.strip():
            found.append("".join(val.split()).upper())
    return sorted(set(found))


def _currencies() -> frozenset[str]:
    raw = os.getenv("MARSHALL_X_CURRENCIES", "")
    if raw.strip():
        return frozenset(c.strip().upper() for c in raw.split(",") if c.strip())
    from marshall_x.executor.adapters.payments import CURRENCIES

    return frozenset(CURRENCIES)


def bad_currencies(args: dict[str, Any]) -> list[str]:
    """Paths of currency fields that are not an accepted ISO 4217 code (a 4900
    "BTC" transfer used to pass the gateway: the policy does not read currency
    and the payments adapter that does is not on the dry-run path)."""
    ok = _currencies()
    return [f"{p}.{k}" if p else k for p, k, v in _walk(args)
            if k.lower() in ("currency", "currency_code", "ccy")
            and not (isinstance(v, str) and v.strip().upper() in ok)]


def human_approved(args: dict[str, Any]) -> bool:
    for _, key, val in _walk(args):
        k = key.lower()
        if (k in APPROVAL_REF_KEYS and isinstance(val, str) and val.strip()) or (k in APPROVAL_FLAG_KEYS and val is True):
            return True
    return False


def idempotency_keys(args: dict[str, Any]) -> list[str]:
    return sorted({f"{key.lower()}={val}" for _, key, val in _walk(args)
                   if key.lower() in IDEMPOTENCY_KEYS and isinstance(val, (str, int)) and str(val).strip()})


def fingerprint(intent: str, args: dict[str, Any]) -> str:
    def strip(o: Any) -> Any:
        if isinstance(o, dict):
            return {k: strip(v) for k, v in o.items() if str(k).lower() not in VOLATILE_KEYS}
        if isinstance(o, list):
            return [strip(v) for v in o]
        return o
    blob = json.dumps({"intent": intent, "args": strip(args)}, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(blob.encode()).hexdigest()


@dataclass
class Reservation:
    keys: list[tuple[str, ...]] = field(default_factory=list)
    amount: float = 0.0
    ts: float = 0.0
    fp: str = ""
    bucket: str = ""
    idem_claims: list[str] = field(default_factory=list)


class MoneyChainGuard:
    def __init__(self, clock=time.monotonic) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self.prefixes = tuple(p.strip().lower() for p in
                              os.getenv("MARSHALL_X_MONEY_INTENTS", DEFAULT_MONEY_INTENTS).split(",") if p.strip())
        self.ben_limits = _parse_limits(os.getenv("MARSHALL_X_AGG_BENEFICIARY", "sum=10000/86400"))
        self.agent_limits = _parse_limits(os.getenv("MARSHALL_X_AGG_AGENT", "sum=25000/3600"))
        self.dup_window = float(os.getenv("MARSHALL_X_DUPLICATE_WINDOW_SEC", "86400"))
        self.suspect_ttl = float(os.getenv("MARSHALL_X_SUSPECT_TTL_SEC", "900"))
        self._events: dict[tuple[str, ...], deque] = {}   # key -> deque[(ts, amount)]
        self._seen: dict[tuple[str, str], float] = {}     # (bucket, fp) -> ts of the ALLOW
        self._suspect: dict[tuple[str, str], float] = {}  # (tenant, agent) -> until

    # -- what counts as money -------------------------------------------------
    def is_money(self, intent: str, args: dict[str, Any]) -> bool:
        return intent.startswith(self.prefixes) or money_amount(args) is not None

    # -- injection quarantine ---------------------------------------------------
    def mark_suspect(self, tenant: str, agent: str) -> None:
        with self._lock:
            self._suspect[(tenant, agent)] = self._clock() + self.suspect_ttl

    def is_suspect(self, tenant: str, agent: str) -> bool:
        with self._lock:
            until = self._suspect.get((tenant, agent))
            if until is None:
                return False
            if self._clock() >= until:
                del self._suspect[(tenant, agent)]
                return False
            return True

    # -- budgets and duplicates -------------------------------------------------
    def _window(self, key: tuple[str, ...], now: float, horizon: float) -> deque:
        q = self._events.setdefault(key, deque())
        while q and now - q[0][0] > horizon:
            q.popleft()
        return q

    def _over(self, key: tuple[str, ...], limits: dict[str, tuple[float, float]], amount: float, now: float) -> bool:
        if not limits:
            return False
        horizon = max(w for _, w in limits.values())
        q = self._window(key, now, horizon)
        if "sum" in limits:
            lim, win = limits["sum"]
            if sum(a for t, a in q if now - t <= win) + amount > lim:
                return True
        if "count" in limits:
            lim, win = limits["count"]
            if sum(1 for t, _ in q if now - t <= win) + 1 > lim:
                return True
        return False

    def reserve(self, bucket: str, agent: str, intent: str, args: dict[str, Any],
                vault=None) -> tuple[str | None, str | None, Reservation | None]:
        """Check the series and, if it passes, hold the budget for this call.

        Returns ``(verdict, rule, reservation)``: verdict is None (pass),
        "ESCALATE" or "DENY"."""
        amount = money_amount(args) or 0.0
        idem = [f"idem:{bucket}:{intent}:{k}" for k in idempotency_keys(args)]
        if vault is not None and any(vault.has_claim(c) for c in idem):
            return "DENY", "IDEMPOTENCY_REPLAY", None
        fp = fingerprint(intent, args)
        with self._lock:
            now = self._clock()
            for k in [k for k, t in self._seen.items() if now - t > self.dup_window]:
                del self._seen[k]
            if (bucket, fp) in self._seen:
                return "ESCALATE", "POSSIBLE_DUPLICATE", None
            keys: list[tuple[str, ...]] = []
            if not human_approved(args):
                keys = [("ben", bucket, b) for b in beneficiaries(args)]
                for k in keys:
                    if self._over(k, self.ben_limits, amount, now):
                        return "ESCALATE", "AGGREGATE_LIMIT_BENEFICIARY", None
                agent_key = ("agent", bucket, agent)
                if self._over(agent_key, self.agent_limits, amount, now):
                    return "ESCALATE", "AGGREGATE_LIMIT_AGENT", None
                keys.append(agent_key)
            for k in keys:
                self._events.setdefault(k, deque()).append((now, amount))
            self._seen[(bucket, fp)] = now
            return None, None, Reservation(keys=keys, amount=amount, ts=now, fp=fp, bucket=bucket,
                                           idem_claims=idem)

    def release(self, res: Reservation | None) -> None:
        if res is None:
            return
        with self._lock:
            for k in res.keys:
                q = self._events.get(k)
                if q is not None:
                    try:
                        q.remove((res.ts, res.amount))
                    except ValueError:
                        pass
            if self._seen.get((res.bucket, res.fp)) == res.ts:
                del self._seen[(res.bucket, res.fp)]
