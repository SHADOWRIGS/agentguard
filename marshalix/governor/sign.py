"""Decision signing — HMAC-SHA256 for MVP, Ed25519/KMS later."""

from __future__ import annotations

import hashlib
import hmac

from marshalix.models import Decision, canonical_json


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
        "expires_at": decision.expires_at.isoformat() if decision.expires_at else "",
    }
    return canonical_json(data)


def sign_decision(decision: Decision, key: bytes) -> str:
    payload = _signable_payload(decision)
    sig = hmac.new(key, payload, hashlib.sha256).hexdigest()
    decision.signature = sig
    return sig


def verify_signature(decision: Decision, key: bytes) -> bool:
    payload = _signable_payload(decision)
    expected = hmac.new(key, payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(decision.signature, expected)
