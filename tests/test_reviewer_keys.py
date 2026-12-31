"""PR #30: per-reviewer Ed25519 signing for human-approval & kill-switch records.

Covers the registry, the sign/verify core (roundtrip, wrong key, tamper), the
HMAC fallback + legacy back-compat, fail-closed when no trusted key is on file,
and an end-to-end approval through the gateway that lands an Ed25519-signed
HUMAN_OVERRIDE record verifiable against the trusted registry.
"""

from __future__ import annotations

import hashlib
import hmac

import pytest

from marshall_x.gateway.reviewer_keys import (
    EMPTY_REGISTRY,
    ReviewerKeyRegistry,
    public_registry,
    sign_record,
    verify_record,
)
from marshall_x.models import canonical_json

HMAC_KEY = b"shared-secret"
R1 = "key:aaaa1111"
SEED1 = "11" * 32
SEED2 = "22" * 32


def _registry() -> ReviewerKeyRegistry:
    return ReviewerKeyRegistry.from_mapping({R1: SEED1})


# --- registry ---------------------------------------------------------------

def test_registry_build_and_lookup():
    reg = _registry()
    assert reg.has(R1)
    assert not reg.has("key:ffff0000")
    assert reg.private_for(R1) is not None
    assert len(bytes.fromhex(reg.public_hex_for(R1))) == 32
    assert reg.public_hex_for("key:ffff0000") is None


def test_registry_rejects_malformed_seed():
    with pytest.raises(ValueError, match="32 bytes"):
        ReviewerKeyRegistry.from_mapping({R1: "abcd"})


# --- ed25519 sign/verify core ----------------------------------------------

def test_ed25519_roundtrip():
    reg = _registry()
    body = {"case_id": "c1", "reviewer": R1, "approved": True}
    sig, algo, pub = sign_record(body, R1, reg, HMAC_KEY)
    assert algo == "ed25519"
    assert pub == reg.public_hex_for(R1)
    assert verify_record(body, sig, algo, R1, reg, HMAC_KEY) is True


def test_ed25519_tamper_body_fails():
    reg = _registry()
    body = {"case_id": "c1", "reviewer": R1, "approved": True}
    sig, algo, _ = sign_record(body, R1, reg, HMAC_KEY)
    body["approved"] = False  # flip a signed field
    assert verify_record(body, sig, algo, R1, reg, HMAC_KEY) is False


def test_ed25519_verify_against_wrong_registered_key_fails():
    signer = _registry()
    body = {"case_id": "c1", "reviewer": R1, "approved": True}
    sig, algo, _ = sign_record(body, R1, signer, HMAC_KEY)
    # same reviewer id, but a different key is on file for them
    other = ReviewerKeyRegistry.from_mapping({R1: SEED2})
    assert verify_record(body, sig, algo, R1, other, HMAC_KEY) is False


def test_ed25519_no_trusted_key_on_file_fails_closed():
    reg = _registry()
    body = {"case_id": "c1", "reviewer": R1, "approved": True}
    sig, algo, _ = sign_record(body, R1, reg, HMAC_KEY)
    # the embedded signature cannot be verified without a TRUSTED registry copy
    assert verify_record(body, sig, algo, R1, EMPTY_REGISTRY, HMAC_KEY) is False


# --- HMAC fallback + legacy back-compat -------------------------------------

def test_hmac_fallback_when_reviewer_not_registered():
    reg = _registry()
    body = {"case_id": "c1", "reviewer": "key:unregistered", "approved": True}
    sig, algo, pub = sign_record(body, "key:unregistered", reg, HMAC_KEY)
    assert algo == "hmac"
    assert pub == ""
    assert sig == hmac.new(HMAC_KEY, canonical_json(body), hashlib.sha256).hexdigest()
    assert verify_record(body, sig, algo, "key:unregistered", reg, HMAC_KEY) is True


def test_empty_registry_signs_hmac():
    body = {"case_id": "c1", "reviewer": R1, "approved": True}
    sig, algo, pub = sign_record(body, R1, None, HMAC_KEY)
    assert algo == "hmac" and pub == ""
    assert verify_record(body, sig, algo, R1, None, HMAC_KEY) is True


def test_legacy_empty_algo_verifies_as_hmac():
    body = {"case_id": "c1", "reviewer": R1, "approved": True}
    sig, _, _ = sign_record(body, R1, None, HMAC_KEY)
    # a pre-PR#30 record carried no algo field -> verified as HMAC
    assert verify_record(body, sig, "", R1, None, HMAC_KEY) is True


def test_hmac_wrong_key_fails():
    body = {"case_id": "c1", "reviewer": R1, "approved": True}
    sig, algo, _ = sign_record(body, R1, None, HMAC_KEY)
    assert verify_record(body, sig, algo, R1, None, b"other-secret") is False


# --- public-key export (auditor's trusted source) ---------------------------

def test_public_registry_emits_public_not_private():
    pub = public_registry({R1: SEED1})
    reg = _registry()
    assert pub[R1] == reg.public_hex_for(R1)
    # the private seed must never appear in the exported material
    assert SEED1 not in pub.values()
    assert pub[R1] != SEED1
    # the exported public key verifies real signatures (it IS the right key)
    body = {"case_id": "c1", "reviewer": R1, "approved": True}
    sig, algo, _ = sign_record(body, R1, reg, HMAC_KEY)
    verifier = ReviewerKeyRegistry.from_mapping({R1: SEED1})
    assert verify_record(body, sig, algo, R1, verifier, HMAC_KEY) is True
    assert pub[R1] == verifier.public_hex_for(R1)


def test_export_cli_prints_id_equals_public(monkeypatch, capsys):
    from marshall_x.gateway.reviewer_keys import _main

    monkeypatch.setenv("MARSHALL_X_REVIEWER_KEYS", f"{R1}={SEED1}")
    assert _main([]) == 0
    line = capsys.readouterr().out.strip()
    reg = _registry()
    assert line == f"{R1}={reg.public_hex_for(R1)}"
    assert SEED1 not in line  # no private seed in output


# --- end-to-end through the gateway -----------------------------------------

def _identity(key: str) -> str:
    return "key:" + hashlib.sha256(key.encode()).hexdigest()[:8]


def test_gateway_approval_signed_with_reviewer_ed25519(monkeypatch):
    from fastapi.testclient import TestClient

    from marshall_x import config as cfg
    from marshall_x.gateway import deps
    from marshall_x.gateway.app import app
    from marshall_x.models import VaultEventType

    submit_key, approve_key = "submit-key", "approve-key"
    reviewer_id = _identity(approve_key)

    monkeypatch.setenv("MARSHALL_X_VAULT_PATH", ":memory:")
    monkeypatch.setenv("MARSHALL_X_API_KEYS", f"{submit_key},{approve_key}")
    monkeypatch.setenv("MARSHALL_X_APPROVER_KEYS", approve_key)
    monkeypatch.setenv("MARSHALL_X_REVIEWER_KEYS", f"{reviewer_id}={SEED1}")
    cfg._settings = None
    deps.reset_all()
    try:
        c = TestClient(app)
        case = {
            "intent": "revoke_token",
            "input": {
                "auth_log": {"failed_attempts": 2},
                "geoip": {"countries_10min": 2, "distance_km": 3000},
                "siem_alert": {"severity": "high"},
                "account_profile": {"tier": "standard"},
            },
        }
        cid = c.post("/api/cases", json=case, headers={"x-api-key": submit_key}).json()["case_id"]
        r = c.post(
            f"/api/approvals/{cid}",
            json={"approved": True},
            headers={"x-api-key": approve_key},
        )
        assert r.status_code == 200, r.text
        assert r.json()["verdict"] == "ALLOW"

        override = next(
            e.payload
            for e in reversed(deps.get_vault().get_by_case(cid))
            if e.event_type == VaultEventType.HUMAN_OVERRIDE
        )
        assert override["reviewer"] == reviewer_id
        assert override["reviewer_sig_algo"] == "ed25519"

        reg = ReviewerKeyRegistry.from_mapping({reviewer_id: SEED1})
        assert override["reviewer_public_key"] == reg.public_hex_for(reviewer_id)

        # the record verifies against the TRUSTED registry, over its signed body
        body = {
            k: v
            for k, v in override.items()
            if k not in ("reviewer_signature", "reviewer_sig_algo", "reviewer_public_key")
        }
        assert verify_record(
            body,
            override["reviewer_signature"],
            override["reviewer_sig_algo"],
            reviewer_id,
            reg,
            approve_key.encode(),
        ) is True
        # and fails against an empty (no trusted key) registry
        assert verify_record(
            body, override["reviewer_signature"], override["reviewer_sig_algo"],
            reviewer_id, EMPTY_REGISTRY, approve_key.encode(),
        ) is False
    finally:
        cfg._settings = None
        deps.reset_all()
