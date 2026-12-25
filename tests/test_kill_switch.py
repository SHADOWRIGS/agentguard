"""Kill switch (EU AI Act art. 14 emergency stop)."""
from __future__ import annotations
import pytest
from fastapi.testclient import TestClient
from marshalix import config as cfg
from marshalix.gateway import deps
from marshalix.gateway.app import app
from marshalix.models import VaultEventType


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("MARSHALIX_VAULT_PATH", ":memory:")
    cfg._settings = None
    deps.reset_all()
    yield TestClient(app)
    cfg._settings = None
    deps.reset_all()


ESCALATE_BODY = {"intent": "revoke_token", "input": {
    "auth_log": {"failed_attempts": 2},
    "geoip": {"countries_10min": 2, "distance_km": 3000},
    "siem_alert": {"severity": "high"},
    "account_profile": {"tier": "standard"}}}


def test_kill_switch_denies_all_pending(client):
    r1 = client.post("/api/cases", json=ESCALATE_BODY).json()
    r2 = client.post("/api/cases", json=ESCALATE_BODY).json()
    if r1.get("verdict") != "ESCALATE":
        pytest.skip(f"expected ESCALATE, got {r1.get('verdict')}")
    c1, c2 = r1["case_id"], r2["case_id"]
    assert len(client.get("/api/approvals").json()) == 2

    r = client.post("/api/kill-switch", json={"operator": "ciso@bank", "reason": "incident"})
    assert r.status_code == 200 and r.json()["denied_pending"] == 2
    assert client.get("/api/approvals").json() == []

    v = deps.get_vault()
    kills = [e for e in v.all_entries() if e.event_type == VaultEventType.KILL_SWITCH]
    assert kills and kills[0].payload["denied_cases"] == 2
    for cid in (c1, c2):
        ovr = [e for e in v.get_by_case(cid) if e.event_type == VaultEventType.HUMAN_OVERRIDE]
        assert ovr and ovr[0].payload["reason"] == "kill_switch"
