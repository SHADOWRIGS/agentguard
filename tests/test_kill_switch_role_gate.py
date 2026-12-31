"""Kill-switch role gate (Strix finding, Medium/availability).

Engaging or releasing the EU-AI-Act art.14 emergency stop is an operator action:
it can deny every pending escalation (availability impact) and must not be
triggerable — or undone — by any ordinary API-key holder. The HTTP endpoints now
require an approver key when MARSHALL_X_APPROVER_KEYS is set.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from marshall_x import config as cfg
from marshall_x.gateway import deps
from marshall_x.gateway.app import app


def _client(monkeypatch, *, api="agent-key", approver="op-key"):
    monkeypatch.setenv("MARSHALL_X_API_KEYS", f"{api},{approver}")
    monkeypatch.setenv("MARSHALL_X_APPROVER_KEYS", approver)
    cfg._settings = None
    deps.reset_all()
    return TestClient(app)


@pytest.fixture(autouse=True)
def _reset():
    yield
    cfg._settings = None
    deps.reset_all()


def test_ordinary_key_cannot_engage(monkeypatch):
    c = _client(monkeypatch)
    r = c.post("/api/kill-switch", json={"reason": "dos"}, headers={"X-API-Key": "agent-key"})
    assert r.status_code == 403
    # and the switch stayed off
    assert c.get("/api/kill-switch", headers={"X-API-Key": "op-key"}).json()["active"] is False


def test_ordinary_key_cannot_release(monkeypatch):
    c = _client(monkeypatch)
    c.post("/api/kill-switch", json={"reason": "incident"}, headers={"X-API-Key": "op-key"})
    r = c.post("/api/kill-switch/release", json={"reason": "undo"}, headers={"X-API-Key": "agent-key"})
    assert r.status_code == 403
    assert c.get("/api/kill-switch", headers={"X-API-Key": "op-key"}).json()["active"] is True


def test_approver_can_engage_and_release(monkeypatch):
    c = _client(monkeypatch)
    assert c.post("/api/kill-switch", json={"reason": "incident"},
                  headers={"X-API-Key": "op-key"}).status_code == 200
    assert c.get("/api/kill-switch", headers={"X-API-Key": "op-key"}).json()["active"] is True
    assert c.post("/api/kill-switch/release", json={"reason": "clear"},
                  headers={"X-API-Key": "op-key"}).status_code == 200
    assert c.get("/api/kill-switch", headers={"X-API-Key": "op-key"}).json()["active"] is False


def test_operator_of_record_is_authenticated_identity_not_body(monkeypatch):
    """The body's `operator` is advisory; the recorded operator is the
    authenticated approver identity."""
    c = _client(monkeypatch)
    r = c.post("/api/kill-switch", json={"operator": "spoofed-admin", "reason": "x"},
               headers={"X-API-Key": "op-key"})
    assert r.status_code == 200
    assert r.json()["operator"] != "spoofed-admin"
