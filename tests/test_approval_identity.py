"""C3 / audit F-03: reviewer identity comes from the authenticated principal,
submitters cannot approve their own cases, and approving is a separate capability.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from marshall_x import config as cfg
from marshall_x.gateway import deps
from marshall_x.gateway.app import app
from marshall_x.models import VaultEventType

ESCALATE_CASE = {
    "intent": "revoke_token",
    "input": {
        "auth_log": {"failed_attempts": 2},
        "geoip": {"countries_10min": 2, "distance_km": 3000},
        "siem_alert": {"severity": "high"},
        "account_profile": {"tier": "standard"},
    },
}


def _client(monkeypatch, api_keys: str, approver_keys: str = "") -> TestClient:
    monkeypatch.setenv("MARSHALL_X_VAULT_PATH", ":memory:")
    monkeypatch.setenv("MARSHALL_X_API_KEYS", api_keys)
    monkeypatch.setenv("MARSHALL_X_APPROVER_KEYS", approver_keys)
    cfg._settings = None
    deps.reset_all()
    return TestClient(app)


@pytest.fixture(autouse=True)
def _reset():
    yield
    cfg._settings = None
    deps.reset_all()


def _open_escalation(c: TestClient, key: str) -> str:
    r = c.post("/api/cases", json=ESCALATE_CASE, headers={"X-API-Key": key})
    assert r.status_code == 200, r.text
    assert r.json()["verdict"] == "ESCALATE"
    return r.json()["case_id"]


def test_reviewer_identity_from_auth_not_body(monkeypatch):
    c = _client(monkeypatch, "submit-key,approve-key", "approve-key")
    cid = _open_escalation(c, "submit-key")
    # The body claims reviewer="ceo"; it must be ignored in favour of the auth identity.
    r = c.post(
        f"/api/approvals/{cid}",
        json={"approved": False, "reviewer": "ceo"},
        headers={"X-API-Key": "approve-key"},
    )
    assert r.status_code == 200, r.text
    override = next(
        e for e in deps.get_vault().get_by_case(cid)
        if e.event_type == VaultEventType.HUMAN_OVERRIDE
    )
    assert override.payload["reviewer"] != "ceo"
    assert override.payload["reviewer"].startswith("key:")


def test_self_approval_forbidden(monkeypatch):
    c = _client(monkeypatch, "appkey,app2", "appkey,app2")
    cid = _open_escalation(c, "appkey")
    # The same identity that submitted the case may not approve it.
    r = c.post(f"/api/approvals/{cid}", json={"approved": True}, headers={"X-API-Key": "appkey"})
    assert r.status_code == 409
    assert "self-approval" in r.json()["detail"]
    # A different approver can.
    r2 = c.post(f"/api/approvals/{cid}", json={"approved": True}, headers={"X-API-Key": "app2"})
    assert r2.status_code == 200, r2.text
    assert r2.json()["verdict"] == "ALLOW"


def test_approver_key_required(monkeypatch):
    c = _client(monkeypatch, "submit-key,approve-key", "approve-key")
    cid = _open_escalation(c, "submit-key")
    # A valid API key that is not an approver key cannot resolve approvals.
    r = c.post(f"/api/approvals/{cid}", json={"approved": True}, headers={"X-API-Key": "submit-key"})
    assert r.status_code == 403


def test_dev_mode_open_still_resolves(monkeypatch):
    c = _client(monkeypatch, "", "")
    cid = _open_escalation(c, "ignored-when-no-keys")
    r = c.post(f"/api/approvals/{cid}", json={"approved": False})
    assert r.status_code == 200
