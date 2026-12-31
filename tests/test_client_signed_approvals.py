"""Audit 2026-12-28 SEC-05: reviewers sign on their own devices; the server
holds public keys only and cannot forge an approval.

Before the fix the only per-reviewer signing was MARSHALL_X_REVIEWER_KEYS: every
reviewer's PRIVATE seed in the server environment, so a compromised server
could mint any approval, four-eyes included.
"""

from __future__ import annotations

import secrets

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from marshall_x import config as cfg
from marshall_x.config import assert_live_mode_secure
from marshall_x.gateway import deps
from marshall_x.gateway.app import app
from marshall_x.gateway.auth import _key_identity
from marshall_x.gateway.reviewer_keys import (
    _public_hex,
    approval_statement,
    sign_statement,
    verify_statement,
)
from marshall_x.models import VaultEventType
from marshall_x.vault.verify_offline import _check_client_signed, parse_public_key
from tests.live_env import live_settings

ESCALATE_CASE = {
    "intent": "revoke_token",
    "input": {
        "auth_log": {"failed_attempts": 2},
        "geoip": {"countries_10min": 2, "distance_km": 3000},
        "siem_alert": {"severity": "high"},
        "account_profile": {"tier": "standard"},
    },
}
SEED = secrets.token_bytes(32).hex()
PUB = _public_hex(Ed25519PrivateKey.from_private_bytes(bytes.fromhex(SEED)).public_key())
APPROVER = _key_identity("approver-key")


@pytest.fixture(autouse=True)
def _reset():
    yield
    cfg._settings = None
    deps.reset_all()


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("MARSHALL_X_API_KEYS", "submitter-key,approver-key,other-key")
    monkeypatch.setenv("MARSHALL_X_APPROVER_KEYS", "approver-key,other-key")
    monkeypatch.setenv("MARSHALL_X_REVIEWER_PUBLIC_KEYS", f"{APPROVER}={PUB}")
    cfg._settings = None
    deps.reset_all()
    return TestClient(app)


def _escalated(client) -> dict:
    r = client.post("/api/cases", json=ESCALATE_CASE, headers={"X-API-Key": "submitter-key"})
    assert r.json()["verdict"] == "ESCALATE", r.text
    pending = client.get("/api/approvals", headers={"X-API-Key": "approver-key"}).json()
    return next(p for p in pending if p["case_id"] == r.json()["case_id"])


def _sig(item: dict, approved: bool = True, reviewer: str = APPROVER, seed: str = SEED) -> str:
    w = item["sign_with"]
    return sign_statement(approval_statement(
        w["case_id"], w["decision_id"], w["evidence_bundle_hash"], approved, reviewer), seed)


def _approve(client, item, sig: str, key: str = "approver-key", approved: bool = True):
    return client.post(f"/api/approvals/{item['case_id']}",
                       json={"approved": approved, "client_signature": sig},
                       headers={"X-API-Key": key})


def test_live_mode_refuses_server_held_reviewer_seeds():
    with pytest.raises(RuntimeError, match="REVIEWER_KEYS"):
        assert_live_mode_secure(live_settings(reviewer_keys={"key:x": secrets.token_hex(32)}))
    assert_live_mode_secure(live_settings(reviewer_public_keys={"key:x": PUB}))  # fine


def test_approval_without_client_signature_is_refused(client):
    item = _escalated(client)
    r = _approve(client, item, "")
    assert r.status_code == 409 and "client signature" in r.json()["detail"]


def test_signature_from_another_key_is_refused(client):
    item = _escalated(client)
    r = _approve(client, item, _sig(item, seed=secrets.token_bytes(32).hex()))
    assert r.status_code == 409


def test_signature_for_reject_cannot_be_used_to_approve(client):
    item = _escalated(client)
    r = _approve(client, item, _sig(item, approved=False))
    assert r.status_code == 409


def test_signature_for_another_case_is_refused(client):
    a, b = _escalated(client), _escalated(client)
    r = _approve(client, b, _sig(a))
    assert r.status_code == 409


def test_unregistered_reviewer_cannot_approve_but_can_reject(client):
    item = _escalated(client)
    r = _approve(client, item, "", key="other-key")
    assert r.status_code == 409 and "registered public key" in r.json()["detail"]
    r = _approve(client, item, "", key="other-key", approved=False)
    assert r.status_code == 200 and r.json()["verdict"] == "DENY"


def test_valid_client_signature_executes_and_is_auditable_offline(client):
    item = _escalated(client)
    r = _approve(client, item, _sig(item))
    assert r.status_code == 200 and r.json()["verdict"] == "ALLOW", r.text
    override = next(e.payload for e in deps.get_vault().get_by_case(item["case_id"])
                    if e.event_type == VaultEventType.HUMAN_OVERRIDE)
    assert override["client_public_key"] == PUB
    assert verify_statement(override["client_statement"], override["client_signature"], PUB)
    keys = {APPROVER: parse_public_key(PUB)}
    assert _check_client_signed(override, APPROVER, keys) == ""
    tampered = {**override, "approved": False}
    assert _check_client_signed(tampered, APPROVER, keys) != ""


def test_settings_never_hold_a_private_reviewer_key(client):
    s = cfg.get_settings()
    assert s.reviewer_keys == {}
    assert SEED not in repr(s)


def test_reviewer_cli_signs_the_same_statement(monkeypatch, capsys):
    from marshall_x.gateway.reviewer_keys import _main

    monkeypatch.setenv("MARSHALL_X_MY_REVIEWER_SEED", SEED)
    assert _main(["sign", "--case", "c1", "--decision", "d1", "--bundle-hash", "h1",
                  "--reviewer", APPROVER, "--approve"]) == 0
    sig = capsys.readouterr().out.strip()
    assert verify_statement(approval_statement("c1", "d1", "h1", True, APPROVER), sig, PUB)
