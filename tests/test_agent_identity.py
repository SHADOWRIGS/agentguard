"""Agent identity: authenticate the agent and its allowed intents, pre-policy.

When MARSHALL_X_AGENT_KEYS is set, a case submission must carry X-Agent-Id and an
X-Agent-Signature (HMAC-SHA256 of the raw body with the agent's secret). The
check runs before evidence/debate/policy, so a spoofed agent, a body tampered in
flight, or an agent asking for an intent it is not pinned to never reaches the
Governor. With no agent keys configured the gateway behaves exactly as before.
"""

from __future__ import annotations

import hashlib
import hmac
import json

import pytest
from fastapi.testclient import TestClient

from marshall_x import config as cfg
from marshall_x.gateway import deps
from marshall_x.gateway.app import app

CASE = {
    "intent": "revoke_token",
    "input": {
        "auth_log": {"failed_attempts": 2},
        "geoip": {"countries_10min": 2, "distance_km": 3000},
        "siem_alert": {"severity": "high"},
        "account_profile": {"tier": "privileged"},
    },
}


def _sign(secret: str, body: bytes) -> str:
    return hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def _client(monkeypatch, *, keys="", intents=""):
    monkeypatch.setenv("MARSHALL_X_AGENT_KEYS", keys)
    monkeypatch.setenv("MARSHALL_X_AGENT_INTENTS", intents)
    cfg._settings = None
    deps.reset_all()
    return TestClient(app)


def _post(client, body: dict, headers: dict | None = None):
    raw = json.dumps(body).encode()
    h = {"Content-Type": "application/json"}
    if headers:
        h.update(headers)
    return client.post("/api/cases", content=raw, headers=h), raw


def test_disabled_by_default_no_agent_headers_needed(monkeypatch):
    client = _client(monkeypatch)  # no agent keys
    r, _ = _post(client, CASE)
    assert r.status_code == 200


def test_enabled_missing_agent_headers_rejected(monkeypatch):
    client = _client(monkeypatch, keys="soc-bot:s3cret")
    r, _ = _post(client, CASE)
    assert r.status_code == 401


def test_enabled_bad_signature_rejected(monkeypatch):
    client = _client(monkeypatch, keys="soc-bot:s3cret")
    r, _ = _post(client, CASE, {"X-Agent-Id": "soc-bot", "X-Agent-Signature": "deadbeef"})
    assert r.status_code == 401


def test_unknown_agent_rejected(monkeypatch):
    client = _client(monkeypatch, keys="soc-bot:s3cret")
    raw = json.dumps(CASE).encode()
    r, _ = _post(
        client, CASE, {"X-Agent-Id": "ghost", "X-Agent-Signature": _sign("s3cret", raw)}
    )
    assert r.status_code == 401


def test_valid_agent_accepted(monkeypatch):
    client = _client(monkeypatch, keys="soc-bot:s3cret")
    raw = json.dumps(CASE).encode()
    r = client.post(
        "/api/cases",
        content=raw,
        headers={
            "Content-Type": "application/json",
            "X-Agent-Id": "soc-bot",
            "X-Agent-Signature": _sign("s3cret", raw),
        },
    )
    assert r.status_code == 200


def test_body_tampered_after_signing_rejected(monkeypatch):
    """Sign one body, send a different one — the pre-policy check must reject it
    (prompt-injection / in-flight argument swap defence)."""
    client = _client(monkeypatch, keys="soc-bot:s3cret")
    signed = json.dumps(CASE).encode()
    sig = _sign("s3cret", signed)
    tampered = dict(CASE)
    tampered["input"] = dict(CASE["input"], account_profile={"tier": "standard"})
    r = client.post(
        "/api/cases",
        content=json.dumps(tampered).encode(),
        headers={
            "Content-Type": "application/json",
            "X-Agent-Id": "soc-bot",
            "X-Agent-Signature": sig,
        },
    )
    assert r.status_code == 401


def test_intent_not_permitted_for_agent_rejected(monkeypatch):
    client = _client(
        monkeypatch, keys="pay-bot:p4y", intents="pay-bot:make_payment"
    )
    raw = json.dumps(CASE).encode()  # intent revoke_token, not allowed for pay-bot
    r = client.post(
        "/api/cases",
        content=raw,
        headers={
            "Content-Type": "application/json",
            "X-Agent-Id": "pay-bot",
            "X-Agent-Signature": _sign("p4y", raw),
        },
    )
    assert r.status_code == 403


def test_wildcard_intent_allows_any(monkeypatch):
    client = _client(monkeypatch, keys="soc-bot:s3cret", intents="soc-bot:*")
    raw = json.dumps(CASE).encode()
    r = client.post(
        "/api/cases",
        content=raw,
        headers={
            "Content-Type": "application/json",
            "X-Agent-Id": "soc-bot",
            "X-Agent-Signature": _sign("s3cret", raw),
        },
    )
    assert r.status_code == 200


@pytest.fixture(autouse=True)
def _reset():
    yield
    cfg._settings = None
    deps.reset_all()
