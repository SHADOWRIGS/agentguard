"""Decision signing.

Two algorithms are supported:

* **ed25519** (production): the server signs the canonical decision payload with
  an Ed25519 *private* key held only server-side (env / KMS). Verification uses
  the corresponding *public* key. The public key (hex) and the algorithm are
  recorded on the decision and in the audit export so an auditor can verify a
  decision OFFLINE with nothing but the published public key.
* **hmac** (legacy / tests): HMAC-SHA256 with a shared symmetric secret. Kept so
  decisions signed by older builds still verify.

The algorithm is chosen by the *type* of key passed to :func:`sign_decision`: an
Ed25519 private key → ed25519; raw ``bytes`` → hmac. :func:`verify_signature`
dispatches on the ``sig_algo`` recorded on the decision (an empty value means a
legacy hmac record). ``_signable_payload`` is unchanged across both algorithms.
"""

from __future__ import annotations

import hashlib
import hmac
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from marshall_x.models import Decision, canonical_json

ALGO_HMAC = "hmac"
ALGO_ED25519 = "ed25519"


def _signable_payload(decision: Decision) -> bytes:
    data = {
        "decision_id": decision.decision_id,
        "case_id": decision.case_id,
        "policy_id": decision.policy_id,
        "policy_version": decision.policy_version,
        "verdict": decision.verdict.value,
        "matched_rule": decision.matched_rule,
        "allowed_tools": decision.allowed_tools,
        "action_plan": decision.action_plan.model_dump(mode="json"),
        "evidence_bundle_hash": decision.evidence_bundle_hash,
        "policy_sha256": decision.policy_sha256,
        "expires_at": decision.expires_at.isoformat() if decision.expires_at else "",
    }
    return canonical_json(data)


def _public_hex(pub: Ed25519PublicKey) -> str:
    return pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ).hex()


def sign_decision(decision: Decision, key: Any, algo: str | None = None) -> str:
    """Sign a decision. ``key`` is an Ed25519 private key (→ ed25519) or raw
    ``bytes`` (→ hmac). ``algo`` forces the choice; normally it is inferred from
    the key type, which keeps every existing bytes-key caller on hmac."""
    payload = _signable_payload(decision)
    if algo is None:
        algo = ALGO_ED25519 if isinstance(key, Ed25519PrivateKey) else ALGO_HMAC

    if algo == ALGO_ED25519:
        if not isinstance(key, Ed25519PrivateKey):
            raise TypeError("ed25519 signing requires an Ed25519PrivateKey")
        sig = key.sign(payload).hex()
        decision.signature = sig
        decision.sig_algo = ALGO_ED25519
        decision.public_key = _public_hex(key.public_key())
        from marshall_x.governor.keyring import key_id_for

        decision.key_id = key_id_for(bytes.fromhex(decision.public_key))
        return sig

    if not isinstance(key, (bytes, bytearray)):
        raise TypeError("hmac signing requires a bytes key")
    sig = hmac.new(bytes(key), payload, hashlib.sha256).hexdigest()
    decision.signature = sig
    decision.sig_algo = ALGO_HMAC
    decision.public_key = ""
    decision.key_id = ""
    return sig


def _as_public_key(key: Any) -> Ed25519PublicKey | None:
    if isinstance(key, Ed25519PublicKey):
        return key
    if isinstance(key, Ed25519PrivateKey):
        return key.public_key()
    if isinstance(key, (bytes, bytearray)) and len(key) == 32:
        try:
            return Ed25519PublicKey.from_public_bytes(bytes(key))
        except ValueError:
            return None
    return None


def verify_signature(decision: Decision, key: Any) -> bool:
    """Verify ``decision`` against a TRUSTED key supplied by the caller — never
    the public key embedded in the decision itself. Dispatches on the decision's
    recorded algorithm; an empty ``sig_algo`` is treated as legacy hmac. Any
    missing signature, wrong key, wrong algorithm, or tampered field → False."""
    if not decision.signature:
        return False
    payload = _signable_payload(decision)
    algo = decision.sig_algo or ALGO_HMAC

    if algo == ALGO_ED25519:
        pub = _as_public_key(key)
        if pub is None:
            return False
        try:
            pub.verify(bytes.fromhex(decision.signature), payload)
            return True
        except (InvalidSignature, ValueError):
            return False

    if algo == ALGO_HMAC:
        # An asymmetric key must never satisfy an hmac record.
        if not isinstance(key, (bytes, bytearray)):
            return False
        expected = hmac.new(bytes(key), payload, hashlib.sha256).hexdigest()
        return hmac.compare_digest(decision.signature, expected)

    return False
