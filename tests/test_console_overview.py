"""Overview numbers and the per-decision signature check behind the console."""

import pytest
from fastapi.testclient import TestClient

from marshall_x.config import Settings
from marshall_x.gateway import app as gateway
from marshall_x.gateway import auth, deps
from marshall_x.gateway.app import app
from marshall_x.models import VaultEventType

CASE = {"intent": "revoke_token", "input": {
    "auth_log": {"failed_attempts": 2}, "geoip": {"countries_10min": 2, "distance_km": 3000},
    "siem_alert": {"severity": "high"}, "account_profile": {"tier": "standard"}}}
AUTH = ("me", "k1")


@pytest.fixture
def client(monkeypatch):
    value = Settings(api_keys=("k1",))
    monkeypatch.setattr(auth, "get_settings", lambda: value)
    monkeypatch.setattr(gateway, "get_settings", lambda: value)
    deps.reset_all()
    yield TestClient(app)
    deps.reset_all()


def test_routes_need_a_key(client):
    for path in ("/api/overview", "/api/cases/x/signature"):
        assert client.get(path).status_code == 401


def test_overview_counts_every_case_once(client):
    assert client.get("/api/overview", auth=AUTH).json()["counts"]["total"] == 0
    for _ in range(3):
        assert client.post("/api/cases", json=CASE, auth=AUTH).status_code == 200
    data = client.get("/api/overview", auth=AUTH).json()
    c = data["counts"]
    assert c["total"] == 3
    assert c["allowed"] + c["denied"] + c["waiting"] == 3
    assert data["decision_ms"]["n"] == 3
    assert data["decision_ms"]["p50"] is not None
    assert data["kill_switch"] is False


def test_signature_holds_and_catches_a_changed_record(client, monkeypatch):
    case_id = client.post("/api/cases", json=CASE, auth=AUTH).json()["case_id"]
    good = client.get(f"/api/cases/{case_id}/signature", auth=AUTH).json()
    assert good["valid"] is True and good["decisions"]

    # The database refuses edits, so tamper with what is read back: a changed verdict
    # must no longer match its signature.
    vault = deps.get_vault()
    real = vault.get_by_case

    def edited(cid):
        out = real(cid)
        for e in out:
            if e.event_type == VaultEventType.DECISION:
                e.payload["verdict"] = "ALLOW" if e.payload["verdict"] != "ALLOW" else "DENY"
        return out

    monkeypatch.setattr(vault, "get_by_case", edited)
    bad = client.get(f"/api/cases/{case_id}/signature", auth=AUTH).json()
    assert bad["valid"] is False


def test_unknown_case_is_404(client):
    assert client.get("/api/cases/nope/signature", auth=AUTH).status_code == 404
