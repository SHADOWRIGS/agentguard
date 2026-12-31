"""PostgreSQL vault + Redis stores, against REAL servers.

Skipped unless MARSHALL_X_TEST_PG_DSN (a DBA connection to an empty database)
and/or MARSHALL_X_TEST_REDIS_URL are set, e.g.:

  MARSHALL_X_TEST_PG_DSN="postgresql://postgres@/mx_test?host=/tmp/pg&port=55432" \
  MARSHALL_X_TEST_REDIS_URL="redis://127.0.0.1:56379/15" python3 -m pytest -q tests/test_pg_redis_backends.py
"""

from __future__ import annotations

import os
import threading
import uuid
from pathlib import Path

import pytest

from marshall_x.models import ExecutionStatus, StepResult, VaultEventType
from marshall_x.vault.store import ClaimTaken

PG = os.environ.get("MARSHALL_X_TEST_PG_DSN", "")
REDIS = os.environ.get("MARSHALL_X_TEST_REDIS_URL", "")
SCHEMA = Path(__file__).resolve().parent.parent / "marshall_x" / "vault" / "schema_postgres.sql"

pg = pytest.mark.skipif(not PG, reason="no MARSHALL_X_TEST_PG_DSN")
rd = pytest.mark.skipif(not REDIS, reason="no MARSHALL_X_TEST_REDIS_URL")


@pytest.fixture(scope="module")
def dsn():
    import psycopg

    with psycopg.connect(PG, autocommit=True) as c:
        c.execute(SCHEMA.read_text())
        c.execute("ALTER ROLE marshall_x_app PASSWORD 'test-only'")
    return PG


def _app_dsn(dsn: str) -> str:
    import psycopg

    info = psycopg.conninfo.conninfo_to_dict(dsn)
    info.update(user="marshall_x_app", password="test-only")
    return psycopg.conninfo.make_conninfo(**info)


@pg
def test_chain_per_tenant_and_verify(dsn):
    from marshall_x.vault.pg_store import PostgresVaultStore

    t = f"t{uuid.uuid4().hex[:8]}"
    v = PostgresVaultStore(_app_dsn(dsn), tenant_id=t)
    for i in range(5):
        v.append(VaultEventType.DECISION, f"c{i}", {"verdict": "DENY", "i": i})
    assert len(v) == 5 and v.verify_chain()
    assert v.latest_by_type(VaultEventType.DECISION).payload["i"] == 4
    other = PostgresVaultStore(_app_dsn(dsn), tenant_id=t + "b")
    other.append(VaultEventType.DECISION, "x", {})
    assert len(other) == 1 and len(v) == 5  # tenants do not see each other


@pg
def test_app_role_cannot_update_delete_or_truncate(dsn):
    import psycopg

    from marshall_x.vault.pg_store import PostgresVaultStore

    t = f"t{uuid.uuid4().hex[:8]}"
    PostgresVaultStore(_app_dsn(dsn), tenant_id=t).append(VaultEventType.DECISION, "c", {"v": 1})
    with psycopg.connect(_app_dsn(dsn), autocommit=True) as c:
        c.execute("SET search_path = marshall_x")
        for sql in ("UPDATE vault_entries SET payload='{}' WHERE tenant_id=%s",
                    "DELETE FROM vault_entries WHERE tenant_id=%s"):
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                c.execute(sql, (t,))
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            c.execute("TRUNCATE vault_entries")


@pg
def test_even_the_owner_hits_the_triggers(dsn):
    import psycopg

    from marshall_x.vault.pg_store import PostgresVaultStore

    PostgresVaultStore(_app_dsn(dsn), tenant_id=f"t{uuid.uuid4().hex[:8]}").append(
        VaultEventType.HUMAN_OVERRIDE, "c", {}, claim="c:resolved")  # rows for the row triggers
    with psycopg.connect(dsn, autocommit=True) as c:  # DBA / superuser
        c.execute("SET search_path = marshall_x")
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            c.execute("DELETE FROM vault_entries")
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            c.execute("TRUNCATE vault_entries, vault_claims")
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            c.execute("UPDATE vault_claims SET claim_key = 'x'")


@pg
def test_forged_prev_hash_is_refused(dsn):
    import psycopg

    from marshall_x.vault.pg_store import PostgresVaultStore

    t = f"t{uuid.uuid4().hex[:8]}"
    PostgresVaultStore(_app_dsn(dsn), tenant_id=t).append(VaultEventType.DECISION, "c", {})
    with psycopg.connect(_app_dsn(dsn), autocommit=True) as c:
        c.execute("SET search_path = marshall_x")
        with pytest.raises(psycopg.errors.SerializationFailure):
            c.execute("INSERT INTO vault_entries (tenant_id, entry_id, event_type, case_id, payload, ts,"
                      " prev_hash, entry_hash) VALUES (%s,%s,'decision','x','{}','t',%s,%s)",
                      (t, uuid.uuid4().hex, "a" * 64, "b" * 64))


@pg
def test_concurrent_appends_from_many_connections_never_fork(dsn):
    from marshall_x.vault.pg_store import PostgresVaultStore

    t = f"t{uuid.uuid4().hex[:8]}"
    stores = [PostgresVaultStore(_app_dsn(dsn), tenant_id=t) for _ in range(8)]

    def work(s):
        for i in range(25):
            s.append(VaultEventType.DECISION, f"c{i}", {"i": i})

    th = [threading.Thread(target=work, args=(s,)) for s in stores]
    [x.start() for x in th]
    [x.join() for x in th]
    assert len(stores[0]) == 200 and stores[0].verify_chain()


@pg
def test_one_shot_claim_ten_racers_one_winner(dsn):
    from marshall_x.vault.pg_store import PostgresVaultStore

    t = f"t{uuid.uuid4().hex[:8]}"
    stores = [PostgresVaultStore(_app_dsn(dsn), tenant_id=t) for _ in range(10)]
    wins, losses = [], []

    def go(s):
        try:
            s.append(VaultEventType.HUMAN_OVERRIDE, "case1", {"approved": True}, claim="case1:resolved")
            wins.append(1)
        except ClaimTaken:
            losses.append(1)

    th = [threading.Thread(target=go, args=(s,)) for s in stores]
    [x.start() for x in th]
    [x.join() for x in th]
    assert len(wins) == 1 and len(losses) == 9 and stores[0].has_claim("case1:resolved")


@pg
def test_idempotency_transitions(dsn):
    import psycopg

    from marshall_x.vault.pg_store import PostgresIdempotencyStore

    t = f"t{uuid.uuid4().hex[:8]}"
    s = PostgresIdempotencyStore(_app_dsn(dsn), tenant_id=t)
    assert s.claim("k1", "c1") and not s.claim("k1", "c1")
    res = StepResult(step_index=0, tool="x", status=ExecutionStatus.OK)
    s.record("k1", res)
    assert s.get("k1").status == ExecutionStatus.OK
    with psycopg.connect(_app_dsn(dsn), autocommit=True) as c:
        c.execute("SET search_path = marshall_x")
        with pytest.raises(psycopg.errors.RaiseException):  # EXECUTED -> IN_PROGRESS refused
            c.execute("UPDATE idempotency_keys SET status='IN_PROGRESS' WHERE tenant_id=%s", (t,))
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            c.execute("DELETE FROM idempotency_keys WHERE tenant_id=%s", (t,))


@rd
def test_redis_idempotency_and_replay():
    from marshall_x.vault.pg_store import RedisIdempotencyStore, RedisReplayCache

    t = uuid.uuid4().hex
    s = RedisIdempotencyStore(REDIS, tenant_id=t)
    results = []
    th = [threading.Thread(target=lambda: results.append(s.claim("k"))) for _ in range(10)]
    [x.start() for x in th]
    [x.join() for x in th]
    assert results.count(True) == 1
    r = RedisReplayCache(REDIS, window=60, prefix=f"mx:replay:{t}:")
    assert r.claim("body") == (True, None)
    assert r.claim("body") == (False, None)  # in flight
    r.finish("body", '{"ok":1}')
    assert r.claim("body") == (False, '{"ok":1}')


@rd
def test_redis_velocity_shared_by_replicas():
    from marshall_x.guards.velocity import parse_velocity_rules
    from marshall_x.vault.pg_store import RedisVelocityGuard

    rules = parse_velocity_rules("payment.transfer:count=3/60,sum=1000/60")
    p = f"mx:vel:{uuid.uuid4().hex}:"
    a, b = RedisVelocityGuard(REDIS, rules, prefix=p), RedisVelocityGuard(REDIS, rules, prefix=p)
    assert a.check_and_reserve("t", "bot", "payment.transfer", 400)[0]
    assert b.check_and_reserve("t", "bot", "payment.transfer", 400)[0]
    ok, obs = a.check_and_reserve("t", "bot", "payment.transfer", 400)  # sum 1200 > 1000
    assert not ok and obs["limit"].startswith("sum")
    assert b.check_and_reserve("t", "bot", "payment.transfer", 100)[0]
    ok, obs = a.check_and_reserve("t", "bot", "payment.transfer", 1)  # 4th call > count 3
    assert not ok and obs["limit"].startswith("count")
    assert not a.check_and_reserve("t", "bot", "payment.transfer", float("nan"))[0]
