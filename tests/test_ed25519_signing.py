"""Ed25519 decision signing: sign/verify, wrong key, per-field tamper,
backward-compatible hmac records, and executor fail-closed behaviour."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from marshalix.config import (
    DEFAULT_ED25519_SEED,
    DEFAULT_SIGNING_KEY,
    Settings,
    assert_live_mode_secure,
)
from marshalix.executor.engine import ExecutionEngine
from marshalix.governor.sign import (
    ALGO_ED25519,
    ALGO_HMAC,
    sign_decision,
    verify_signature,
)
from marshalix.models import ActionPlan, ActionStep, Decision, Verdict


def _decision(**kw) -> Decision:
    base = {
        "case_id": "case-1",
        "policy_id": "POL-PAY-001",
        "policy_version": 1,
        "verdict": Verdict.ALLOW,
        "matched_rule": "A1",
        "allowed_tools": ["authorize_payment"],
        "action_plan": ActionPlan(
            steps=[ActionStep(tool="authorize_payment", args={"amount": 100})]
        ),
        "evidence_bundle_hash": "abc123",
        "expires_at": datetime.now(UTC) + timedelta(minutes=5),
    }
    base.update(kw)
    return Decision(**base)


def test_ed25519_sign_verify_roundtrip():
    priv = Ed25519PrivateKey.generate()
    d = _decision()
    sig = sign_decision(d, priv)
    assert d.sig_algo == ALGO_ED25519
    assert d.signature == sig and len(sig) == 128  # 64 bytes hex
    assert d.public_key and len(d.public_key) == 64
    # verify with private (server) and with the public half (auditor)
    assert verify_signature(d, priv) is True
    assert verify_signature(d, priv.public_key()) is True
    assert verify_signature(d, bytes.fromhex(d.public_key)) is True


def test_ed25519_wrong_key_fails():
    d = _decision()
    sign_decision(d, Ed25519PrivateKey.generate())
    assert verify_signature(d, Ed25519PrivateKey.generate()) is False
    assert verify_signature(d, Ed25519PrivateKey.generate().public_key()) is False


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: setattr(d, "verdict", Verdict.DENY),
        lambda d: setattr(d, "case_id", "case-2"),
        lambda d: setattr(d, "matched_rule", "A2"),
        lambda d: setattr(d, "evidence_bundle_hash", "tampered"),
        lambda d: setattr(d, "allowed_tools", ["revoke_token"]),
        lambda d: d.action_plan.steps[0].args.__setitem__("amount", 999999),
        lambda d: setattr(d, "expires_at", d.expires_at + timedelta(days=3650)),
        lambda d: setattr(d, "policy_version", 99),
        lambda d: setattr(d, "policy_sha256", "deadbeef" * 8),
    ],
)
def test_ed25519_any_field_tamper_invalidates(mutate):
    priv = Ed25519PrivateKey.generate()
    d = _decision()
    sign_decision(d, priv)
    assert verify_signature(d, priv) is True
    mutate(d)  # change a signed field after signing
    assert verify_signature(d, priv) is False


def test_hmac_still_supported_and_backward_compatible():
    key = b"a-real-production-secret"
    d = _decision()
    sign_decision(d, key)  # bytes key -> hmac
    assert d.sig_algo == ALGO_HMAC
    assert d.public_key == ""
    assert verify_signature(d, key) is True
    assert verify_signature(d, b"other-key") is False
    # a legacy record written before sig_algo existed (empty) reads as hmac
    d.sig_algo = ""
    assert verify_signature(d, key) is True


def test_cross_algorithm_keys_do_not_satisfy():
    priv = Ed25519PrivateKey.generate()
    # hmac record cannot be verified with an ed25519 key
    d_hmac = _decision()
    sign_decision(d_hmac, b"k")
    assert verify_signature(d_hmac, priv) is False
    # ed25519 record cannot be verified with a bytes hmac key
    d_ed = _decision()
    sign_decision(d_ed, priv)
    assert verify_signature(d_ed, b"k") is False


def test_empty_signature_never_verifies():
    d = _decision()
    d.signature = ""
    d.sig_algo = ALGO_ED25519
    assert verify_signature(d, Ed25519PrivateKey.generate()) is False


@pytest.mark.asyncio
async def test_executor_fail_closed_on_ed25519():
    priv = Ed25519PrivateKey.generate()
    ex = ExecutionEngine(dry_run=True, signing_key=priv)

    # unsigned ALLOW -> signature_missing
    d = _decision()
    res = await ex.run(d)
    assert res.steps and res.steps[0].output.get("error") == "signature_missing"

    # tampered after signing -> signature_mismatch
    d2 = _decision()
    sign_decision(d2, priv)
    d2.action_plan.steps[0].args["amount"] = 1  # mutate a signed field
    res2 = await ex.run(d2)
    assert res2.steps and res2.steps[0].output.get("error") == "signature_mismatch"


def test_live_mode_refuses_default_ed25519_seed():
    bad = Settings(dry_run=False, signing_algo="ed25519",
                   ed25519_private_key=DEFAULT_ED25519_SEED, api_keys=("k",))
    with pytest.raises(RuntimeError, match="dev seed"):
        assert_live_mode_secure(bad)

    # a real ed25519 seed AND a real symmetric key are both required in live mode
    good = Settings(dry_run=False, signing_algo="ed25519",
                    ed25519_private_key="11" * 32, signing_key="a-real-secret",
                    api_keys=("k",))
    assert_live_mode_secure(good)  # no raise


def test_live_mode_refuses_default_hmac_key_even_under_ed25519():
    """Regression: the symmetric signing key signs human-approval reviewer
    signatures and kill-switch records regardless of the decision algorithm, so
    the built-in dev key must be rejected in live mode even under ed25519."""
    bad = Settings(dry_run=False, signing_algo="ed25519",
                   ed25519_private_key="11" * 32,
                   signing_key=DEFAULT_SIGNING_KEY, api_keys=("k",))
    with pytest.raises(RuntimeError, match="dev key"):
        assert_live_mode_secure(bad)


def test_live_mode_rejects_malformed_ed25519_seed():
    bad = Settings(dry_run=False, signing_algo="ed25519",
                   ed25519_private_key="abcd", api_keys=("k",))
    with pytest.raises(RuntimeError, match="32 bytes of hex"):
        assert_live_mode_secure(bad)


def test_approved_decision_binds_evidence_hash(monkeypatch):
    """Regression: the ALLOW decision built AFTER a human approval in
    approvals.resolve must carry evidence_bundle_hash, binding it to the frozen
    evidence (same guarantee as the automated path)."""
    from fastapi.testclient import TestClient

    from marshalix import config as cfg
    from marshalix.evidence.bundle import EvidenceBundle
    from marshalix.gateway import deps
    from marshalix.gateway.app import app
    from marshalix.models import Fact, VaultEventType

    monkeypatch.setenv("MARSHALIX_VAULT_PATH", ":memory:")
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
        cid = c.post("/api/cases", json=case).json()["case_id"]
        r = c.post(f"/api/approvals/{cid}", json={"approved": True})
        assert r.status_code == 200, r.text
        assert r.json()["verdict"] == "ALLOW"

        entries = deps.get_vault().get_by_case(cid)
        facts = next(
            [Fact(**f) for f in e.payload.get("facts", [])]
            for e in entries
            if e.event_type == VaultEventType.EVIDENCE_FIXED
        )
        bundle = EvidenceBundle(case_id=cid, facts=facts)
        bundle.compute_hash()
        decision = next(
            e.payload for e in entries if e.event_type == VaultEventType.DECISION
        )
        assert decision["evidence_bundle_hash"], "post-approval decision not bound to evidence"
        assert decision["evidence_bundle_hash"] == bundle.bundle_hash
        # the exact policy content hash is bound + stored for offline verification
        assert decision["policy_sha256"], "post-approval decision not bound to policy text"
    finally:
        cfg._settings = None
        deps.reset_all()
