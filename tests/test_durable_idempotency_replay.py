"""Audit 2026-12-28 SEC-03: idempotency and replay protection survive a restart
and are shared by replicas that use the same vault file.

Before the fix both lived only in process memory: a restart (or a second
gateway instance) forgot every step that had run and every signed body that
had been processed, so a replayed request or a re-sent decision ran again.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json

import pytest
from fastapi.testclient import TestClient

from marshall_x import config as cfg
from marshall_x.executor.idempotency import IdempotencyStore
from marshall_x.gateway import deps
from marshall_x.gateway.app import app
from marshall_x.gateway.replay_guard import ReplayCache, ReplayInFlight
from marshall_x.models import ExecutionStatus, StepResult, VaultEventType

CASE = {"intent": "data.export", "input": {
    "dataset_id": "ds-1", "data_classification": {"level": "public"},
    "user_role": {"level": "analyst"}, "export_request": {"row_count": 10}}}


@pytest.fixture(autouse=True)
def _reset():
    yield
    cfg._settings = None
    deps.reset_all()


# --- idempotency ---

def test_claimed_key_survives_restart(tmp_path):
    db = str(tmp_path / "idem.db")
    a = IdempotencyStore(db)
    assert a.claim("pay-1") is True
    a.record("pay-1", StepResult(tool="pay", status=ExecutionStatus.OK, output={"ok": 1}))
    b = IdempotencyStore(db)  # "after restart" / "other replica"
    assert b.claim("pay-1") is False
    assert b.get("pay-1").output == {"ok": 1}


def test_in_flight_key_is_not_rerun_by_another_replica(tmp_path):
    db = str(tmp_path / "idem.db")
    assert IdempotencyStore(db).claim("k") is True
    assert IdempotencyStore(db).claim("k") is False
    assert IdempotencyStore(db).get("k") is None  # reserved, never ran twice


def test_memory_store_unchanged():
    s = IdempotencyStore()
    assert s.claim("k") and not s.claim("k")


# --- replay cache, unit ---

def _cache(path):
    return ReplayCache(3600, path=path, encode=json.dumps, decode=json.loads)


def test_replay_result_survives_restart(tmp_path):
    db = str(tmp_path / "replay.db")
    runs = []

    async def work():
        runs.append(1)
        return {"case_id": "c-1"}

    key = ReplayCache.key("t", "bot", b"body")
    assert asyncio.run(_cache(db).run_once(key, work)) == ({"case_id": "c-1"}, False)
    assert asyncio.run(_cache(db).run_once(key, work)) == ({"case_id": "c-1"}, True)
    assert len(runs) == 1


def test_duplicate_at_other_replica_while_in_flight_is_refused(tmp_path):
    db = str(tmp_path / "replay.db")
    key = ReplayCache.key("t", "bot", b"body")
    first, second = _cache(db), _cache(db)

    async def scenario():
        started, release = asyncio.Event(), asyncio.Event()

        async def slow():
            started.set()
            await release.wait()
            return {"case_id": "c-1"}

        task = asyncio.create_task(first.run_once(key, slow))
        await started.wait()
        with pytest.raises(ReplayInFlight):
            await second.run_once(key, slow)
        release.set()
        return await task

    assert asyncio.run(scenario()) == ({"case_id": "c-1"}, False)


def test_failed_first_attempt_can_be_retried_after_restart(tmp_path):
    db = str(tmp_path / "replay.db")
    key = ReplayCache.key("t", "bot", b"body")

    async def boom():
        raise RuntimeError("downstream down")

    with pytest.raises(RuntimeError):
        asyncio.run(_cache(db).run_once(key, boom))

    async def ok():
        return {"case_id": "c-2"}

    assert asyncio.run(_cache(db).run_once(key, ok)) == ({"case_id": "c-2"}, False)


def test_expired_entry_runs_again(tmp_path):
    db = str(tmp_path / "replay.db")
    t = [1000.0]
    key = ReplayCache.key("t", "bot", b"body")

    def mk():
        return ReplayCache(60, path=db, encode=json.dumps, decode=json.loads, wall_clock=lambda: t[0])

    async def work():
        return {"n": t[0]}

    asyncio.run(mk().run_once(key, work))
    t[0] += 61
    assert asyncio.run(mk().run_once(key, work)) == ({"n": 1061.0}, False)


# --- end to end through the gateway ---

def _post(client, body: bytes):
    sig = hmac.new(b"s3cret", body, hashlib.sha256).hexdigest()
    return client.post("/api/cases", content=body, headers={
        "Content-Type": "application/json", "X-Agent-Id": "bot", "X-Agent-Signature": sig})


def test_gateway_restart_does_not_forget_a_signed_request(monkeypatch, tmp_path):
    monkeypatch.setenv("MARSHALL_X_VAULT_PATH", str(tmp_path / "vault.db"))
    monkeypatch.setenv("MARSHALL_X_AGENT_KEYS", "bot:s3cret")
    monkeypatch.setenv("MARSHALL_X_REPLAY_WINDOW_SECONDS", "3600")
    body = json.dumps(CASE).encode()
    cfg._settings = None
    deps.reset_all()
    first = _post(TestClient(app), body).json()
    # restart: every in-process singleton is dropped, only the files remain
    cfg._settings = None
    deps.reset_all()
    again = _post(TestClient(app), body).json()
    assert again["replay_of"] == first["case_id"]
    assert again["execution_status"] == "replay_not_executed"
    opened = [e for e in deps.get_vault().all_entries() if e.event_type == VaultEventType.CASE_OPENED]
    assert len(opened) == 1
