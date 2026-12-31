"""key_id + trusted KeyRing for Ed25519 signatures, canonical form robustness,
and the startup gate (assert_prod_safe) on the runtime gateway."""

from __future__ import annotations

import base64
import math

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from marshall_x import config as cfg
from marshall_x.governor.keyring import KeyRing, key_id_for, verify_decision
from marshall_x.governor.sign import sign_decision
from marshall_x.models import Decision, Verdict
from marshall_x.vault.ed25519_signer import Ed25519VaultSigner, canonical_bytes


def _decision():
    return Decision(case_id="c1", policy_id="P", policy_version=1, verdict=Verdict.ALLOW)


def test_decision_gets_key_id_and_verifies_against_ring():
    priv = Ed25519PrivateKey.generate()
    d = _decision()
    sign_decision(d, priv)
    raw = priv.public_key().public_bytes_raw()
    assert d.key_id == key_id_for(raw)
    ring = KeyRing()
    ring.add(raw)
    assert verify_decision(d, ring)


def test_untrusted_key_fails_even_if_embedded_key_matches():
    priv = Ed25519PrivateKey.generate()
    d = _decision()
    sign_decision(d, priv)
    assert not verify_decision(d, KeyRing())  # empty ring: nothing is trusted


def test_rotation_old_and_new_keys_both_verify():
    old, new = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    ring = KeyRing()
    ring.add(old.public_key().public_bytes_raw())
    ring.add(new.public_key().public_bytes_raw())
    d1, d2 = _decision(), _decision()
    sign_decision(d1, old)
    sign_decision(d2, new)
    assert verify_decision(d1, ring) and verify_decision(d2, ring)


def test_relabelled_key_id_does_not_verify():
    a, b = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    ring = KeyRing()
    ring.add(b.public_key().public_bytes_raw())
    d = _decision()
    sign_decision(d, a)
    d.key_id = key_id_for(b.public_key().public_bytes_raw())  # claim b's key
    assert not verify_decision(d, ring)


def test_ring_refuses_mislabelled_entry():
    raw = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    with pytest.raises(ValueError):
        KeyRing().add(raw, "ed25519:0000000000000000")


def test_vault_record_alg_and_key_id_checked():
    s = Ed25519VaultSigner()
    rec = s.sign({"verdict": "DENY"})
    ring = KeyRing()
    ring.add(base64.b64decode(rec.public_key_b64))
    assert Ed25519VaultSigner.verify_trusted(rec.payload, rec.signature_b64, rec.key_id, ring)
    assert not Ed25519VaultSigner.verify_trusted(rec.payload, rec.signature_b64, rec.key_id, ring, alg="HS256")
    assert not Ed25519VaultSigner.verify_trusted(rec.payload, rec.signature_b64, "ed25519:ffff", ring)
    assert not Ed25519VaultSigner.verify_trusted({"verdict": "ALLOW"}, rec.signature_b64, rec.key_id, ring)


@pytest.mark.parametrize("bad_sig", ["not base64!!", "", "AAAA", "x" * 128])
def test_malformed_signature_is_false_not_an_exception(bad_sig):
    s = Ed25519VaultSigner()
    ring = KeyRing()
    ring.add(base64.b64decode(s.public_key_b64))
    assert not Ed25519VaultSigner.verify_trusted({"a": 1}, bad_sig, s.key_id, ring)
    assert not Ed25519VaultSigner.verify_offline({"a": 1}, bad_sig, s.public_key_b64)


def test_canonical_form_is_robust():
    assert canonical_bytes({"x": math.nan}) == b'{"x":{"$float":"NaN"}}'
    assert canonical_bytes({"x": math.inf}) == b'{"x":{"$float":"Infinity"}}'
    assert canonical_bytes({"x": -0.0}) == canonical_bytes({"x": 0.0})
    assert canonical_bytes({"b": 1, "a": "é"}) == b'{"a":"\\u00e9","b":1}'
    assert canonical_bytes({"t": (1, 2)}) == canonical_bytes({"t": [1, 2]})
    with pytest.raises(TypeError):
        canonical_bytes({1: "a"})  # type: ignore[dict-item]
    # NaN is signable and verifiable (no crash, deterministic bytes)
    s = Ed25519VaultSigner()
    rec = s.sign({"x": math.nan})
    assert Ed25519VaultSigner.verify_offline({"x": math.nan}, rec.signature_b64, rec.public_key_b64)


def test_trusted_keys_from_env(monkeypatch):
    raw = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    monkeypatch.setenv("MARSHALL_X_TRUSTED_PUBLIC_KEYS", f"{key_id_for(raw)}={raw.hex()}")
    assert key_id_for(raw) in KeyRing.from_env()


def _live(**kw):
    s = cfg.Settings(dry_run=False, signing_algo="ed25519",
                     ed25519_private_key=bytes(range(32)).hex(),
                     signing_key="Zq8#kP2!vN5@xR7$mT1%wL4^yB6&cD9*", api_keys=("k1",),
                     vault_path="/tmp/v.db")
    for k, v in kw.items():
        setattr(s, k, v)
    return s


def test_prod_gate_accepts_good_live_config():
    cfg.assert_prod_safe(_live())


@pytest.mark.parametrize("field,value", [
    ("signing_key", "short"), ("signing_key", "marshall-x-dev-key"), ("api_keys", ()),
    ("vault_path", ":memory:"), ("signing_algo", "hmac"),
])
def test_prod_gate_refuses_weak_live_config(field, value):
    with pytest.raises(RuntimeError):
        cfg.assert_prod_safe(_live(**{field: value}))


def test_prod_gate_refuses_weak_collector_key(monkeypatch):
    monkeypatch.setenv("MARSHALL_X_COLLECTOR_KEY", "collector")
    with pytest.raises(RuntimeError, match="COLLECTOR"):
        cfg.assert_prod_safe(_live())


def test_runtime_gateway_refuses_to_start_in_unsafe_live_mode(monkeypatch):
    from marshall_x.gateway import runtime_app

    monkeypatch.setenv("MARSHALL_X_DRY_RUN", "false")
    cfg._settings = None
    runtime_app.reset_runtime()
    try:
        with pytest.raises(RuntimeError):
            runtime_app.runtime()
    finally:
        cfg._settings = None
        runtime_app.reset_runtime()
