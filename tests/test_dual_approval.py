"""Dual control (four-eyes) for high-risk intents.

When an intent is in MARSHALL_X_DUAL_APPROVAL_INTENTS, one approval is not enough:
the case is parked until a SECOND, distinct approver signs off. The submitter may
be neither approver, and one approver cannot stand in for two. Intents not in the
set keep single-approval behaviour.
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


def _client(monkeypatch, *, dual="revoke_token", api_keys="k1,k2,k3", approver_keys=""):
    monkeypatch.setenv("MARSHALL_X_DUAL_APPROVAL_INTENTS", dual)
    # Real identities so the self-approval / distinct-approver checks are live
    # (in open dev mode everyone is "anonymous" and they are skipped).
    monkeypatch.setenv("MARSHALL_X_API_KEYS", api_keys)
    if approver_keys:
        monkeypatch.setenv("MARSHALL_X_APPROVER_KEYS", approver_keys)
    cfg._settings = None
    deps.reset_all()
    return TestClient(app)


def _submit(client, key="k1"):
    r = client.post("/api/cases", json=ESCALATE_CASE, headers={"X-API-Key": key})
    assert r.status_code == 200, r.text
    return r.json()["case_id"]


def _approve(client, case_id, key, approved=True):
    return client.post(
        f"/api/approvals/{case_id}",
        json={"approved": approved},
        headers={"X-API-Key": key},
    )


def _executed(case_id):
    # A case that only ESCALATEd writes an EXECUTION_RESULT with status FAILED at
    # submission. A real action running produces OK / DRY_RUN — that is the only
    # signal that the approved action actually executed.
    return any(
        e.event_type == VaultEventType.EXECUTION_RESULT
        and e.payload.get("status") in ("OK", "DRY_RUN")
        for e in deps.get_vault().get_by_case(case_id)
    )


@pytest.fixture(autouse=True)
def _reset():
    yield
    cfg._settings = None
    deps.reset_all()


def test_first_approval_parks_without_executing(monkeypatch):
    client = _client(monkeypatch)
    cid = _submit(client, "k1")  # submitted by key k1's identity
    r = _approve(client, cid, "k2")
    assert r.status_code == 200
    body = r.json()
    assert body["verdict"] == "PENDING_SECOND_APPROVAL"
    assert not _executed(cid), "nothing may execute on a single approval"


def test_second_distinct_approver_executes(monkeypatch):
    client = _client(monkeypatch)
    cid = _submit(client, "k1")
    assert _approve(client, cid, "k2").json()["verdict"] == "PENDING_SECOND_APPROVAL"
    r2 = _approve(client, cid, "k3")
    assert r2.status_code == 200
    body = r2.json()
    assert body["verdict"] == "ALLOW"
    assert set(body["approvers"]) >= {"k2", "k3"} or len(body["approvers"]) == 2
    assert _executed(cid)


def test_same_approver_cannot_satisfy_both_legs(monkeypatch):
    client = _client(monkeypatch)
    cid = _submit(client, "k1")
    assert _approve(client, cid, "k2").json()["verdict"] == "PENDING_SECOND_APPROVAL"
    r2 = _approve(client, cid, "k2")  # same approver again
    assert r2.status_code == 409
    assert not _executed(cid)


def test_submitter_cannot_approve_even_first_leg(monkeypatch):
    client = _client(monkeypatch)
    cid = _submit(client, "k1")
    r = _approve(client, cid, "k1")  # submitter == approver
    assert r.status_code == 409
    assert not _executed(cid)


def test_reject_resolves_to_deny(monkeypatch):
    client = _client(monkeypatch)
    cid = _submit(client, "k1")
    r = _approve(client, cid, "k2", approved=False)
    assert r.status_code == 200
    assert r.json()["verdict"] == "DENY"
    assert not _executed(cid)


def test_non_dual_intent_single_approval_executes(monkeypatch):
    # Dual set does NOT include revoke_token here → single approval is enough.
    client = _client(monkeypatch, dual="make_payment")
    cid = _submit(client, "k1")
    r = _approve(client, cid, "k2")
    assert r.status_code == 200
    assert r.json()["verdict"] == "ALLOW"
    assert _executed(cid)
