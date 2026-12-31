"""H5 / audit F-07: overdue escalations auto-DENY on resolve, and a human may
not override a deny rule that matches the frozen evidence."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from marshall_x import config as cfg
from marshall_x.gateway import approvals, deps
from marshall_x.gateway.app import app
from marshall_x.governor.dsl import load_policies_dir
from marshall_x.governor.engine import GovernorEngine
from marshall_x.models import Fact, VaultEventType
from marshall_x.vault.store import VaultStore

POLICIES_DIR = str(Path(__file__).resolve().parent.parent / "policies")

ESCALATE_CASE = {
    "intent": "revoke_token",
    "input": {
        "auth_log": {"failed_attempts": 2},
        "geoip": {"countries_10min": 2, "distance_km": 3000},
        "siem_alert": {"severity": "high"},
        "account_profile": {"tier": "standard"},
    },
}


@pytest.fixture(autouse=True)
def _reset():
    yield
    cfg._settings = None
    deps.reset_all()


def test_overdue_approval_auto_denied(monkeypatch):
    monkeypatch.setenv("MARSHALL_X_VAULT_PATH", ":memory:")
    monkeypatch.setenv("MARSHALL_X_APPROVAL_SLA_SECONDS", "0")
    cfg._settings = None
    deps.reset_all()
    c = TestClient(app)
    cid = c.post("/api/cases", json=ESCALATE_CASE).json()["case_id"]
    r = c.post(f"/api/approvals/{cid}", json={"approved": True})
    assert r.status_code == 200, r.text
    assert r.json()["verdict"] == "DENY"
    assert r.json().get("reason") == "sla_timeout"


class _DummyExec:
    signing_key = b"k"
    dry_run = True


def test_override_refused_when_deny_rule_matches():
    vault = VaultStore(":memory:")
    gov = GovernorEngine(policies=load_policies_dir(POLICIES_DIR))
    case_id = "case-pay"
    # Frozen evidence that triggers POL-PAY-001 D1 (amount > 10000, no approval).
    facts = [
        Fact(type="transaction_log", value={"amount": 20000}, provenance="case_input"),
        Fact(type="account_profile", value={"tier": "standard"}, provenance="case_input"),
        Fact(type="fraud_score", value={"risk_level": "low"}, provenance="case_input"),
    ]
    vault.append(VaultEventType.CASE_OPENED, case_id,
                 {"intent": "payment.authorize", "submitted_by": "submitter"})
    vault.append(VaultEventType.EVIDENCE_FIXED, case_id,
                 {"facts": [f.model_dump(mode="json") for f in facts]})
    vault.append(VaultEventType.DECISION, case_id,
                 {"decision_id": "d1", "verdict": "ESCALATE",
                  "policy_id": "POL-PAY-001", "matched_rule": "manual_escalation"})

    res = asyncio.run(approvals.resolve(
        vault, gov, _DummyExec(), case_id,
        approved=True, reviewer="reviewer", note="", signing_key=b"k",
    ))
    assert "error" in res
    assert res.get("matched_rule") == "D1"
    # The case is NOT marked resolved by a refused override.
    assert not any(
        e.event_type == VaultEventType.HUMAN_OVERRIDE for e in vault.get_by_case(case_id)
    )
