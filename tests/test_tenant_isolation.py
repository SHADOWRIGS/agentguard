"""Audit H7: with tenant scoping configured, an API key only sees its own
tenant's cases, and a submitted case is bound to the caller's tenant — one key
can no longer list or read every tenant's cases."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from marshall_x import config
from marshall_x.gateway import deps
from marshall_x.gateway.app import app

KEY_A = "key-acme"
KEY_B = "key-globex"


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("MARSHALL_X_API_KEYS", f"{KEY_A},{KEY_B}")
    monkeypatch.setenv("MARSHALL_X_TENANT_KEYS", f"{KEY_A}:acme,{KEY_B}:globex")
    config._settings = None
    for attr in ("_vault", "_evidence", "_debate", "_governor", "_executor"):
        setattr(deps, attr, None)
    yield TestClient(app)
    config._settings = None
    for attr in ("_vault", "_evidence", "_debate", "_governor", "_executor"):
        setattr(deps, attr, None)


def _open_case(client, key, tenant_claim="whatever"):
    r = client.post(
        "/api/cases",
        headers={"X-API-Key": key},
        json={"intent": "iam.revoke_token", "input": {"user_id": "u"}, "tenant_id": tenant_claim},
    )
    assert r.status_code == 200, r.text
    return r.json()["case_id"]


def test_submitted_case_bound_to_caller_tenant(client):
    case_id = _open_case(client, KEY_A, tenant_claim="globex")  # tries to claim globex
    # read it back as A; it must be under acme, not the claimed globex
    r = client.get(f"/api/cases/{case_id}", headers={"X-API-Key": KEY_A})
    assert r.status_code == 200
    opened = next(
        e for e in r.json()["timeline"] if e["event_type"] == "case_opened"
    )
    assert opened["payload"]["tenant_id"] == "acme"


def test_list_is_scoped(client):
    a_case = _open_case(client, KEY_A)
    b_case = _open_case(client, KEY_B)

    a_list = client.get("/api/cases", headers={"X-API-Key": KEY_A}).json()
    a_ids = {c["case_id"] for c in a_list}
    assert a_case in a_ids
    assert b_case not in a_ids


def test_cross_tenant_read_is_404(client):
    b_case = _open_case(client, KEY_B)
    r = client.get(f"/api/cases/{b_case}", headers={"X-API-Key": KEY_A})
    assert r.status_code == 404
    # and the owner can read it
    assert client.get(f"/api/cases/{b_case}", headers={"X-API-Key": KEY_B}).status_code == 200


def test_cross_tenant_replay_and_export_blocked(client):
    b_case = _open_case(client, KEY_B)
    assert client.post(
        f"/api/cases/{b_case}/replay", headers={"X-API-Key": KEY_A}
    ).status_code == 404
    assert client.get(
        f"/api/cases/{b_case}/export", headers={"X-API-Key": KEY_A}
    ).status_code == 404


_ESCALATE = {
    "intent": "revoke_token",
    "input": {
        "auth_log": {"failed_attempts": 2},
        "geoip": {"countries_10min": 2, "distance_km": 3000},
        "siem_alert": {"severity": "high"},
        "account_profile": {"tier": "standard"},
    },
}


def test_cross_tenant_approval_is_404(monkeypatch):
    """H7: an approver key from one tenant may not resolve another tenant's
    escalation; the owning tenant's (distinct) approver can."""
    # distinct submit/approve keys per tenant so the self-approval rule doesn't
    # interfere with the approve path.
    acme_app, glx_sub, glx_app = "acme-app", "glx-sub", "glx-app"
    monkeypatch.setenv("MARSHALL_X_API_KEYS", f"{acme_app},{glx_sub},{glx_app}")
    monkeypatch.setenv(
        "MARSHALL_X_TENANT_KEYS",
        f"{acme_app}:acme,{glx_sub}:globex,{glx_app}:globex",
    )
    config._settings = None
    for attr in ("_vault", "_evidence", "_debate", "_governor", "_executor"):
        setattr(deps, attr, None)
    try:
        c = TestClient(app)
        cid = c.post("/api/cases", headers={"X-API-Key": glx_sub}, json=_ESCALATE).json()["case_id"]
        # acme's approver cannot even see globex's case → 404 (no existence leak)
        bad = c.post(f"/api/approvals/{cid}", headers={"X-API-Key": acme_app}, json={"approved": True})
        assert bad.status_code == 404
        # globex's own (distinct) approver can resolve it
        ok = c.post(f"/api/approvals/{cid}", headers={"X-API-Key": glx_app}, json={"approved": True})
        assert ok.status_code == 200, ok.text
    finally:
        config._settings = None
        for attr in ("_vault", "_evidence", "_debate", "_governor", "_executor"):
            setattr(deps, attr, None)
