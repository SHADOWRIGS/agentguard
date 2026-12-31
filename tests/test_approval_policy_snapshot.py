"""Audit 2026-12-31 (finding F2): a human approval must be judged against the
policy as it stood at DECISION time — the snapshot frozen into the DECISION,
consistent with _replay() — not a hot-edited live policy. Fail-closed: a live
policy tightened since the decision is also honoured.
"""

from __future__ import annotations

import asyncio

from marshall_x.executor.engine import ExecutionEngine
from marshall_x.gateway import approvals
from marshall_x.governor.dsl import Policy
from marshall_x.governor.engine import GovernorEngine
from marshall_x.models import Fact, VaultEventType
from marshall_x.vault.store import VaultStore

PID = "POL-SNAP-TEST"
KEY = b"a-real-approval-key"


def _vault_with_escalation(snapshot_policy: Policy):
    vault = VaultStore(":memory:")
    case_id = "case-snap"
    facts = [Fact(type="danger", value={"raw": True}, provenance="case_input")]
    vault.append(
        VaultEventType.CASE_OPENED, case_id,
        {"intent": "revoke_token", "submitted_by": "submitter"},
    )
    vault.append(
        VaultEventType.EVIDENCE_FIXED, case_id,
        {"facts": [f.model_dump(mode="json") for f in facts]},
    )
    vault.append(
        VaultEventType.DECISION, case_id,
        {
            "decision_id": "d1", "verdict": "ESCALATE", "policy_id": PID,
            "matched_rule": "manual_escalation",
            "policy_snapshot": snapshot_policy.snapshot(),
        },
    )
    return vault, case_id


def _resolve(vault, gov, case_id):
    ex = ExecutionEngine(dry_run=True, signing_key=KEY)
    return asyncio.run(approvals.resolve(
        vault, gov, ex, case_id,
        approved=True, reviewer="reviewer", note="", signing_key=KEY,
    ))


def test_approval_uses_decision_time_snapshot_not_loosened_live():
    # Decision-time snapshot DENIES these facts; the live policy was LOOSENED to
    # allow them afterwards. The approval must still be refused — judged against
    # the policy the escalation was based on, like _replay().
    snap = Policy(
        policy=PID, version=1,
        deny_if=[{"id": "D1", "when": "danger == True"}],
        allow_if=[{"id": "A1", "when": "danger == True"}],
    )
    live = Policy(
        policy=PID, version=2,
        allow_if=[{"id": "A1", "when": "danger == True"}],
    )
    gov = GovernorEngine(policies={PID: live})
    vault, case_id = _vault_with_escalation(snap)

    res = _resolve(vault, gov, case_id)
    assert "error" in res, res
    assert res.get("matched_rule") == "D1"
    assert not any(
        e.event_type == VaultEventType.HUMAN_OVERRIDE for e in vault.get_by_case(case_id)
    )


def test_approval_failclosed_when_live_policy_tightened():
    # Decision-time snapshot ALLOWS; the live policy was TIGHTENED to deny. The
    # approval must be refused too (fail-closed): never approve what the current
    # policy would deny.
    snap = Policy(
        policy=PID, version=1,
        allow_if=[{"id": "A1", "when": "danger == True"}],
    )
    live = Policy(
        policy=PID, version=2,
        deny_if=[{"id": "D9", "when": "danger == True"}],
        allow_if=[{"id": "A1", "when": "danger == True"}],
    )
    gov = GovernorEngine(policies={PID: live})
    vault, case_id = _vault_with_escalation(snap)

    res = _resolve(vault, gov, case_id)
    assert "error" in res, res
    assert res.get("matched_rule") == "D9"
