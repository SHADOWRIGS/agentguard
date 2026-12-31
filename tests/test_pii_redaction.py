"""H2 / audit #5: PII in case input is redacted before it reaches the vault."""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from marshall_x import config as cfg
from marshall_x.gateway import deps
from marshall_x.gateway.app import app


@pytest.fixture(autouse=True)
def _reset():
    yield
    cfg._settings = None
    deps.reset_all()


def test_pii_redacted_before_vault(monkeypatch):
    monkeypatch.setenv("MARSHALL_X_VAULT_PATH", ":memory:")
    cfg._settings = None
    deps.reset_all()
    c = TestClient(app)
    body = {
        "intent": "revoke_token",
        "input": {
            "auth_log": {"failed_attempts": 2},
            "geoip": {"countries_10min": 2, "distance_km": 3000},
            "siem_alert": {"severity": "high"},
            "account_profile": {
                "tier": "standard",
                "contact": "john.doe@example.com",
                "phone": "555-123-4567",
            },
        },
    }
    cid = c.post("/api/cases", json=body).json()["case_id"]

    entries = deps.get_vault().get_by_case(cid)
    blob = json.dumps([e.payload for e in entries])
    # Raw PII must not appear anywhere in the vault (case-opened OR evidence).
    assert "john.doe@example.com" not in blob
    assert "555-123-4567" not in blob
    # Placeholders are present instead.
    assert "[EMAIL_REDACTED]" in blob
    assert "[PHONE_REDACTED]" in blob

    # The export is clean too.
    export_blob = json.dumps(c.get(f"/api/cases/{cid}/export").json())
    assert "john.doe@example.com" not in export_blob
