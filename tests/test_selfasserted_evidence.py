"""C1 / audit F-01: self-asserted (untrusted) evidence must never auto-execute.

The case body is fully controlled by the caller. Two defences:
  1. Approval/attestation fields (manager_approval, dpo_approval, has_manager_ack,
     reviewer, ...) are dropped from case input so they cannot lift a deny rule.
  2. In live mode (dry_run=False) an ALLOW built only from untrusted case-body
     facts is downgraded to ESCALATE — a human reviews it instead of the agent
     executing a real action on facts it invented itself.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from marshalix import config as cfg
from marshalix.evidence.collector import EvidenceCollector
from marshalix.gateway import deps
from marshalix.gateway.app import app
from marshalix.models import Case, Verdict

# --- 1. Approval fields are dropped from untrusted case input ---

async def test_approval_fields_dropped_from_case_input():
    case = Case(
        intent="data.export",
        input={
            "dataset_id": "ds_1",
            "data_classification": {"level": "restricted"},
            "dpo_approval": True,
            "manager_approval": True,
            "has_manager_ack": True,
            "reviewer": "attacker",
        },
    )
    bundle = await EvidenceCollector().collect(case)
    types = {f.type for f in bundle.facts}
    assert "dpo_approval" not in types
    assert "manager_approval" not in types
    assert "has_manager_ack" not in types
    assert "reviewer" not in types
    # Non-approval facts still collected.
    assert "data_classification" in types


# --- 2. Live-mode fail-closed on self-asserted evidence ---

def _revoke_allow_body() -> dict:
    # POL-IAM-007 A1: impossible travel (>=3 countries/10min) + >=5 failed
    # attempts on a standard account -> ALLOW. Every fact is self-asserted.
    return {
        "intent": "revoke_token",
        "input": {
            "user_id": "u_1",
            "token_id": "t_1",
            "auth_log": {"failed_attempts": 7},
            "geoip": {"countries_10min": 3, "distance_km": 9000},
            "account_profile": {"tier": "standard"},
        },
    }


@pytest.fixture
def _reset():
    cfg._settings = None
    deps.reset_all()
    yield
    cfg._settings = None
    deps.reset_all()


def test_dry_run_demo_still_allows(monkeypatch, _reset):
    monkeypatch.setenv("MARSHALIX_DRY_RUN", "true")
    monkeypatch.setenv("MARSHALIX_VAULT_PATH", ":memory:")
    cfg._settings = None
    deps.reset_all()
    r = TestClient(app).post("/api/cases", json=_revoke_allow_body())
    assert r.status_code == 200
    assert r.json()["verdict"] == Verdict.ALLOW.value


# Live mode now requires a real signing key + API keys (H1 fail-closed guard).
_LIVE_HDR = {"X-API-Key": "live-key"}


def _set_live(monkeypatch):
    monkeypatch.setenv("MARSHALIX_DRY_RUN", "false")
    monkeypatch.setenv("MARSHALIX_SIGNING_KEY", "a-real-production-secret")
    monkeypatch.setenv("MARSHALIX_API_KEYS", "live-key")
    monkeypatch.setenv("MARSHALIX_VAULT_PATH", ":memory:")
    cfg._settings = None
    deps.reset_all()


def test_live_mode_self_asserted_allow_escalates(monkeypatch, _reset):
    _set_live(monkeypatch)
    r = TestClient(app).post("/api/cases", json=_revoke_allow_body(), headers=_LIVE_HDR)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["verdict"] == Verdict.ESCALATE.value
    assert body["matched_rule"] == "untrusted_evidence"
    # Non-ALLOW never reaches an adapter.
    assert body["execution_status"] != "OK"


def test_live_mode_opt_in_allows_untrusted(monkeypatch, _reset):
    _set_live(monkeypatch)
    monkeypatch.setenv("MARSHALIX_ALLOW_UNTRUSTED_EVIDENCE", "true")
    cfg._settings = None
    deps.reset_all()
    r = TestClient(app).post("/api/cases", json=_revoke_allow_body(), headers=_LIVE_HDR)
    assert r.status_code == 200, r.text
    assert r.json()["verdict"] == Verdict.ALLOW.value
