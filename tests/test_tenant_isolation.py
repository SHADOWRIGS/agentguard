"""Audit H7: with tenant scoping configured, an API key only sees its own
tenant's cases, and a submitted case is bound to the caller's tenant — one key
can no longer list or read every tenant's cases."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from marshalix import config
from marshalix.gateway import deps
from marshalix.gateway.app import app

KEY_A = "key-acme"
KEY_B = "key-globex"


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("MARSHALIX_API_KEYS", f"{KEY_A},{KEY_B}")
    monkeypatch.setenv("MARSHALIX_TENANT_KEYS", f"{KEY_A}:acme,{KEY_B}:globex")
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
