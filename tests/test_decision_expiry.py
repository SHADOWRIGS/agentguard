"""Audit #18 / F-10: a signed decision past its expiry must not execute
(replay / stale-decision protection). expires_at is bound into the signature."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta

from marshall_x.executor.engine import ExecutionEngine
from marshall_x.governor.sign import sign_decision
from marshall_x.models import ActionPlan, ActionStep, Decision, ExecutionStatus, Verdict

KEY = b"a-real-secret"


def _decision(expires_at):
    return Decision(
        case_id="c", policy_id="POL-IAM-007", policy_version=3, verdict=Verdict.ALLOW,
        matched_rule="A1", allowed_tools=["revoke_token"],
        action_plan=ActionPlan(steps=[ActionStep(tool="revoke_token", args={"user_id": "a"})]),
        expires_at=expires_at,
    )


def test_expired_decision_not_executed():
    ex = ExecutionEngine(dry_run=True, signing_key=KEY)
    d = _decision(datetime.now(UTC) - timedelta(seconds=1))
    sign_decision(d, KEY)
    res = asyncio.run(ex.run(d))
    assert res.status == ExecutionStatus.FAILED
    assert any(s.output.get("error") == "decision_expired" for s in res.steps)


def test_fresh_decision_executes():
    ex = ExecutionEngine(dry_run=True, signing_key=KEY)
    d = _decision(datetime.now(UTC) + timedelta(seconds=300))
    sign_decision(d, KEY)
    res = asyncio.run(ex.run(d))
    # revoke_token has an adapter; in dry-run it reports DRY_RUN, not an expiry/sig failure.
    assert not any(s.tool == "__expiry_check__" for s in res.steps)
