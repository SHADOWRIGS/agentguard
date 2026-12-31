"""Signed request replay (bank stand v2 finding, 26.12.2026): resending a
captured, validly signed request must not execute the action a second time."""

from __future__ import annotations

import hashlib
import hmac
import json

import pytest
from fastapi.testclient import TestClient

from marshall_x import config as cfg
from marshall_x.gateway import deps
from marshall_x.gateway.app import app
from marshall_x.models import VaultEventType

CASE = {"intent": "data.export", "input": {
    "dataset_id": "ds-1", "data_classification": {"level": "public"},
    "user_role": {"level": "analyst"}, "export_request": {"row_count": 10}}}


def _client(monkeypatch, window="3600"):
    monkeypatch.setenv("MARSHALL_X_AGENT_KEYS", "bot:s3cret")
    monkeypatch.setenv("MARSHALL_X_REPLAY_WINDOW_SECONDS", window)
    cfg._settings = None
    deps.reset_all()
    return TestClient(app)


def _post(client, body: bytes):
    sig = hmac.new(b"s3cret", body, hashlib.sha256).hexdigest()
    return client.post("/api/cases", content=body, headers={
        "Content-Type": "application/json", "X-Agent-Id": "bot", "X-Agent-Signature": sig})


def _opened():
    return sum(1 for e in deps.get_vault().all_entries()
               if e.event_type == VaultEventType.CASE_OPENED)


@pytest.fixture(autouse=True)
def _reset():
    yield
    cfg._settings = None
    deps.reset_all()


def test_replayed_signed_body_returns_original_and_does_not_execute(monkeypatch):
    c = _client(monkeypatch)
    body = json.dumps(CASE).encode()
    first = _post(c, body).json()
    again = _post(c, body).json()
    assert first.get("replay_of") is None
    assert again["replay_of"] == first["case_id"]
    assert again["case_id"] == first["case_id"]
    assert again["execution_status"] == "replay_not_executed"
    assert _opened() == 1  # no second case, no second execution


def test_different_body_is_a_new_case(monkeypatch):
    c = _client(monkeypatch)
    a = _post(c, json.dumps(CASE).encode()).json()
    other = {**CASE, "input": {**CASE["input"], "dataset_id": "ds-2"}}
    b = _post(c, json.dumps(other).encode()).json()
    assert a["case_id"] != b["case_id"] and b.get("replay_of") is None
    assert _opened() == 2


def test_window_zero_disables(monkeypatch):
    c = _client(monkeypatch, window="0")
    body = json.dumps(CASE).encode()
    _post(c, body)
    second = _post(c, body).json()
    assert second.get("replay_of") is None
    assert _opened() == 2
