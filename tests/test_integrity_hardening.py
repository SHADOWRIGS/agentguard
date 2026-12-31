"""Audit findings #3 (vault anti-truncation) and #4 (idempotency TOCTOU)."""

from __future__ import annotations

import asyncio
import sqlite3

import pytest

from marshall_x.executor.engine import ExecutionEngine
from marshall_x.executor.idempotency import IdempotencyStore
from marshall_x.governor.sign import sign_decision
from marshall_x.models import (
    ActionPlan,
    ActionStep,
    Decision,
    ExecutionStatus,
    StepResult,
    VaultEventType,
    Verdict,
)
from marshall_x.vault.store import VaultStore


# --- #3: append-only vault ---

def _vault_with(n: int) -> VaultStore:
    v = VaultStore(":memory:")
    for i in range(n):
        v.append(VaultEventType.DECISION, f"case-{i}", {"i": i})
    return v


def test_update_is_rejected_by_trigger():
    v = _vault_with(2)
    entry_id = v.all_entries()[0].entry_id
    with pytest.raises(sqlite3.Error):
        v._conn.execute("UPDATE vault SET payload='{\"x\":1}' WHERE entry_id=?", (entry_id,))
        v._conn.commit()
    v._conn.rollback()
    assert v.verify_chain() is True


def test_delete_is_rejected_by_trigger():
    v = _vault_with(3)
    with pytest.raises(sqlite3.Error):
        v._conn.execute("DELETE FROM vault WHERE seq > 1")
        v._conn.commit()
    v._conn.rollback()
    assert v.verify_chain() is True
    assert len(v) == 3


def test_tail_truncation_is_detected_by_checkpoint():
    v = _vault_with(3)
    assert v.verify_chain() is True
    # Simulate at-rest tampering that bypasses the trigger (e.g. an attacker who
    # dropped the trigger or edited the file): remove the last record.
    v._conn.execute("DROP TRIGGER vault_no_delete")
    v._conn.execute("DELETE FROM vault WHERE seq = (SELECT MAX(seq) FROM vault)")
    v._conn.commit()
    # The surviving rows 1..2 still chain correctly, but the checkpoint remembers
    # there were 3 — so truncation is caught.
    assert len(v.all_entries()) == 2
    assert v.verify_chain() is False


# --- #4: idempotency atomic claim ---

def test_claim_is_single_winner():
    store = IdempotencyStore()
    assert store.claim("k") is True
    assert store.claim("k") is False          # reserved
    assert store.get("k") is None             # reserved, not yet completed
    result = StepResult(tool="revoke_token", status=ExecutionStatus.DRY_RUN)
    store.record("k", result)
    assert store.get("k") is result
    assert store.claim("k") is False          # completed, still no re-run


def _signed_allow(ex: ExecutionEngine) -> Decision:
    d = Decision(
        case_id="c-1",
        policy_id="POL-IAM-007",
        policy_version=1,
        verdict=Verdict.ALLOW,
        matched_rule="test",
        allowed_tools=["revoke_token"],
        action_plan=ActionPlan(steps=[ActionStep(tool="revoke_token")]),
    )
    sign_decision(d, ex.signing_key)
    return d


class _CountingAdapter:
    def __init__(self) -> None:
        self.calls = 0

    async def simulate(self, args):
        self.calls += 1
        await asyncio.sleep(0)  # yield, so concurrent claims actually race
        return {"ok": True}

    async def call(self, args):
        self.calls += 1
        return {"ok": True}


async def test_action_runs_at_most_once_under_concurrency():
    ex = ExecutionEngine(dry_run=True)
    counter = _CountingAdapter()
    ex._adapters["revoke_token"] = counter  # observe real adapter invocations
    d = _signed_allow(ex)
    await asyncio.gather(ex.run(d), ex.run(d), ex.run(d))
    # Without the atomic claim all three would pass the old check and run the
    # side effect; with it, the action executes exactly once.
    assert counter.calls == 1
