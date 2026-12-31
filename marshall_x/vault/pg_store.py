"""PostgreSQL vault backend and Redis stores for multi-replica (HA) deployments.

* :class:`PostgresVaultStore` — same interface as the SQLite :class:`VaultStore`
  (append / get / get_by_case / latest_by_type / all_entries / verify_chain /
  has_claim), one hash chain per tenant, on the schema in
  ``schema_postgres.sql`` (append-only role, triggers, chain check under a
  per-tenant advisory lock).
* :class:`PostgresIdempotencyStore` — UNIQUE(tenant_id, idempotency_key),
  IN_PROGRESS → EXECUTED | FAILED only.
* :class:`RedisIdempotencyStore`, :class:`RedisReplayCache`,
  :class:`RedisVelocityGuard` — shared state for 2+ gateway replicas
  (SET NX, atomic Lua for the sliding window).

Select with ``MARSHALL_X_VAULT_URL=postgresql://...`` and
``MARSHALL_X_REDIS_URL=redis://...``. Drivers (``psycopg``, ``redis``) are in the
``storage`` extra.
"""

from __future__ import annotations

import json
import math
import threading
import time
import uuid
from typing import Any

from marshall_x.models import StepResult, VaultEntry, VaultEventType
from marshall_x.vault.store import ClaimTaken


class PostgresVaultStore:
    def __init__(self, dsn: str, tenant_id: str = "default", *, schema: str = "marshall_x") -> None:
        import psycopg

        self._psycopg = psycopg
        self.dsn, self.tenant_id, self.schema = dsn, tenant_id, schema
        self._conn = psycopg.connect(dsn, autocommit=False)
        self._lock = threading.Lock()
        with self._conn.cursor() as cur:
            cur.execute(f"SET search_path = {schema}")
        self._conn.commit()

    def _row(self, r) -> VaultEntry:
        entry_id, event_type, case_id, payload, ts, prev_hash, entry_hash = r
        return VaultEntry(entry_id=entry_id, event_type=VaultEventType(event_type), case_id=case_id,
                          payload=json.loads(payload), timestamp=ts, prev_hash=prev_hash,
                          entry_hash=entry_hash)

    _COLS = "entry_id, event_type, case_id, payload, ts, prev_hash, entry_hash"

    def append(self, event_type, case_id: str, payload: dict, *, claim: str | None = None) -> VaultEntry:
        psycopg = self._psycopg
        with self._lock:
            for attempt in range(5):
                try:
                    with self._conn.transaction(), self._conn.cursor() as cur:
                        cur.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))",
                                    (f"marshall_x:{self.tenant_id}",))
                        cur.execute("SELECT entry_hash FROM vault_entries WHERE tenant_id=%s "
                                    "ORDER BY seq DESC LIMIT 1", (self.tenant_id,))
                        row = cur.fetchone()
                        if claim is not None:
                            cur.execute("SELECT 1 FROM vault_claims WHERE tenant_id=%s AND claim_key=%s",
                                        (self.tenant_id, claim))
                            if cur.fetchone():
                                raise ClaimTaken(claim)
                        entry = VaultEntry(event_type=VaultEventType(event_type), case_id=case_id,
                                           payload=payload, prev_hash=row[0] if row else "")
                        entry.compute_hash()
                        cur.execute(
                            "INSERT INTO vault_entries (tenant_id, entry_id, event_type, case_id, payload, ts,"
                            " prev_hash, entry_hash) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
                            (self.tenant_id, entry.entry_id, entry.event_type.value, case_id,
                             json.dumps(payload, sort_keys=True, ensure_ascii=True),
                             entry.timestamp.isoformat(), entry.prev_hash, entry.entry_hash))
                        if claim is not None:
                            cur.execute("INSERT INTO vault_claims (tenant_id, claim_key, entry_id) VALUES (%s,%s,%s)",
                                        (self.tenant_id, claim, entry.entry_id))
                    return entry
                except psycopg.errors.UniqueViolation as exc:
                    if claim is not None and "vault_claims" in str(exc):
                        raise ClaimTaken(claim) from None
                    raise
                except psycopg.errors.SerializationFailure:
                    time.sleep(0.01 * (attempt + 1))
            raise RuntimeError("could not append after retries")

    def has_claim(self, claim: str) -> bool:
        with self._lock, self._conn.cursor() as cur:
            cur.execute("SELECT 1 FROM vault_claims WHERE tenant_id=%s AND claim_key=%s", (self.tenant_id, claim))
            r = cur.fetchone()
            self._conn.commit()
        return r is not None

    def _select(self, where: str, args: tuple, tail: str = "ORDER BY seq") -> list[VaultEntry]:
        with self._lock, self._conn.cursor() as cur:
            cur.execute(f"SELECT {self._COLS} FROM vault_entries WHERE tenant_id=%s {where} {tail}",
                        (self.tenant_id, *args))
            rows = cur.fetchall()
            self._conn.commit()
        return [self._row(r) for r in rows]

    def get(self, entry_id: str) -> VaultEntry | None:
        r = self._select("AND entry_id=%s", (entry_id,))
        return r[0] if r else None

    def get_by_case(self, case_id: str) -> list[VaultEntry]:
        return self._select("AND case_id=%s", (case_id,))

    def latest_by_type(self, event_type) -> VaultEntry | None:
        r = self._select("AND event_type=%s", (VaultEventType(event_type).value,), "ORDER BY seq DESC LIMIT 1")
        return r[0] if r else None

    def all_entries(self) -> list[VaultEntry]:
        return self._select("", ())

    def last_hash(self) -> str:
        r = self._select("", (), "ORDER BY seq DESC LIMIT 1")
        return r[0].entry_hash if r else ""

    def __len__(self) -> int:
        with self._lock, self._conn.cursor() as cur:
            cur.execute("SELECT count(*) FROM vault_entries WHERE tenant_id=%s", (self.tenant_id,))
            n = cur.fetchone()[0]
            self._conn.commit()
        return int(n)

    def verify_chain(self) -> bool:
        prev = ""
        for e in self.all_entries():
            recomputed = VaultEntry(entry_id=e.entry_id, event_type=e.event_type, case_id=e.case_id,
                                    payload=e.payload, timestamp=e.timestamp, prev_hash=e.prev_hash)
            if e.prev_hash != prev or recomputed.compute_hash() != e.entry_hash:
                return False
            prev = e.entry_hash
        return True


class PostgresIdempotencyStore:
    def __init__(self, dsn: str, tenant_id: str = "default", schema: str = "marshall_x") -> None:
        import psycopg

        self._conn = psycopg.connect(dsn, autocommit=True)
        self._conn.execute(f"SET search_path = {schema}")
        self.tenant_id = tenant_id
        self._lock = threading.Lock()

    def claim(self, key: str, case_id: str = "") -> bool:
        with self._lock:
            cur = self._conn.execute(
                "INSERT INTO idempotency_keys (tenant_id, idempotency_key, case_id, status) "
                "VALUES (%s,%s,%s,'IN_PROGRESS') ON CONFLICT DO NOTHING", (self.tenant_id, key, case_id))
            return cur.rowcount == 1

    def seen(self, key: str) -> bool:
        with self._lock:
            return self._conn.execute("SELECT 1 FROM idempotency_keys WHERE tenant_id=%s AND idempotency_key=%s",
                                      (self.tenant_id, key)).fetchone() is not None

    def record(self, key: str, result: StepResult) -> None:
        status = "EXECUTED" if str(result.status.value if hasattr(result.status, "value") else result.status) \
            in ("OK", "DRY_RUN", "PARTIAL") else "FAILED"
        with self._lock:
            self._conn.execute("UPDATE idempotency_keys SET status=%s, result=%s WHERE tenant_id=%s "
                               "AND idempotency_key=%s", (status, result.model_dump_json(), self.tenant_id, key))

    def get(self, key: str) -> StepResult | None:
        with self._lock:
            r = self._conn.execute("SELECT result FROM idempotency_keys WHERE tenant_id=%s AND idempotency_key=%s",
                                   (self.tenant_id, key)).fetchone()
        return StepResult.model_validate_json(r[0]) if r and r[0] else None


# --- Redis ---


def _redis(url: str):
    import redis

    return redis.Redis.from_url(url, decode_responses=True)


class RedisIdempotencyStore:
    """claim = SET NX (no TTL: a reserved key never frees itself)."""

    def __init__(self, url: str, tenant_id: str = "default", prefix: str = "mx:idem:") -> None:
        self.r, self.p = _redis(url), f"{prefix}{tenant_id}:"

    def claim(self, key: str) -> bool:
        return bool(self.r.set(self.p + key, "", nx=True))

    def seen(self, key: str) -> bool:
        return bool(self.r.exists(self.p + key))

    def record(self, key: str, result: StepResult) -> None:
        self.r.set(self.p + key, result.model_dump_json())

    def get(self, key: str) -> StepResult | None:
        v = self.r.get(self.p + key)
        return StepResult.model_validate_json(v) if v else None


class RedisReplayCache:
    """Signed-request replay window shared by replicas: first caller claims,
    later callers within the window get the stored result (or 'in flight')."""

    def __init__(self, url: str, window: int, prefix: str = "mx:replay:") -> None:
        self.r, self.window, self.p = _redis(url), window, prefix

    def claim(self, key: str) -> tuple[bool, str | None]:
        if self.r.set(self.p + key, "", nx=True, ex=self.window):
            return True, None
        v = self.r.get(self.p + key)
        return False, v or None

    def finish(self, key: str, result_json: str | None) -> None:
        if result_json is None:
            self.r.delete(self.p + key)  # failed: let a retry through
        else:
            self.r.set(self.p + key, result_json, ex=self.window, xx=True)


_VELOCITY_LUA = """
local key = KEYS[1]
local now, cw, sw, maxc, maxs, amt, horizon, member = tonumber(ARGV[1]), tonumber(ARGV[2]), tonumber(ARGV[3]),
  tonumber(ARGV[4]), tonumber(ARGV[5]), tonumber(ARGV[6]), tonumber(ARGV[7]), ARGV[8]
redis.call('ZREMRANGEBYSCORE', key, '-inf', now - horizon)
local n, total = 0, 0
local items = redis.call('ZRANGEBYSCORE', key, now - math.max(cw, sw), '+inf', 'WITHSCORES')
for i = 1, #items, 2 do
  local ts = tonumber(items[i + 1])
  local a = tonumber(string.match(items[i], '^[^|]*|(.*)$'))
  if now - ts <= cw then n = n + 1 end
  if now - ts <= sw then total = total + a end
end
if maxc >= 0 and n + 1 > maxc then return {0, n, tostring(total), 'count'} end
if maxs >= 0 and total + amt > maxs then return {0, n, tostring(total), 'sum'} end
redis.call('ZADD', key, now, member .. '|' .. tostring(amt))
redis.call('EXPIRE', key, math.ceil(horizon) + 1)
return {1, n, tostring(total), ''}
"""


class RedisVelocityGuard:
    """Drop-in for guards.velocity.VelocityGuard backed by Redis (atomic Lua)."""

    def __init__(self, url: str, rules: dict, clock=time.time, prefix: str = "mx:vel:") -> None:
        self.r, self.rules, self._clock, self.p = _redis(url), rules, clock, prefix
        self._script = self.r.register_script(_VELOCITY_LUA)

    def check_and_reserve(self, tenant: str, actor: str, intent: str, amount: float) -> tuple[bool, dict]:
        rule = self.rules.get(intent)
        if rule is None:
            return True, {}
        if isinstance(amount, bool) or not isinstance(amount, (int, float)) or not math.isfinite(amount) or amount < 0:
            return False, {"amount": repr(amount), "limit": "invalid_amount"}
        horizon = max(rule.count_window, rule.sum_window)
        ok, n, total, which = self._script(
            keys=[f"{self.p}{tenant}:{actor}:{intent}"],
            args=[self._clock(), rule.count_window, rule.sum_window,
                  -1 if rule.max_count is None else rule.max_count,
                  -1 if rule.max_sum is None else rule.max_sum, amount, horizon, uuid.uuid4().hex])
        observed: dict[str, Any] = {"count": int(n), "sum": float(total), "amount": amount}
        if not int(ok):
            lim = f"count>{rule.max_count}/{rule.count_window:g}s" if which == "count" \
                else f"sum>{rule.max_sum:g}/{rule.sum_window:g}s"
            return False, {**observed, "limit": lim}
        return True, observed
