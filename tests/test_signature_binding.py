"""Audit #1 / F-01: the HMAC signature binds the WHOLE decision — verdict,
matched_rule, allowed_tools and every action-plan step (tool + args, which carry
the target such as user_id). Mutating any of them after signing invalidates the
signature, so a valid signature on revoke_token(user=alice) cannot be replayed
as revoke_token(user=bob). (Refutes the audit guess that the signature covers
only verdict+tool.)"""

from __future__ import annotations

from marshall_x.governor.sign import sign_decision, verify_signature
from marshall_x.models import ActionPlan, ActionStep, Decision, Verdict

KEY = b"a-real-production-secret"


def _signed() -> Decision:
    d = Decision(
        case_id="c1",
        policy_id="POL-IAM-007",
        policy_version=3,
        verdict=Verdict.ALLOW,
        matched_rule="A1",
        allowed_tools=["revoke_token"],
        action_plan=ActionPlan(
            steps=[ActionStep(tool="revoke_token", args={"user_id": "alice", "token_id": "t1"})]
        ),
    )
    sign_decision(d, KEY)
    assert verify_signature(d, KEY)
    return d


def test_signature_binds_arguments():
    d = _signed()
    d.action_plan.steps[0].args["user_id"] = "bob"
    assert not verify_signature(d, KEY)


def test_signature_binds_tool():
    d = _signed()
    d.action_plan.steps[0].tool = "block_account"
    assert not verify_signature(d, KEY)


def test_signature_binds_verdict():
    d = _signed()
    d.verdict = Verdict.DENY
    assert not verify_signature(d, KEY)


def test_signature_binds_allowed_tools():
    d = _signed()
    d.allowed_tools = ["revoke_token", "rm_rf"]
    assert not verify_signature(d, KEY)


def test_signature_fails_under_wrong_key():
    d = _signed()
    assert not verify_signature(d, b"a-different-key")


def test_signature_binds_evidence_hash():
    d = _signed()
    d.evidence_bundle_hash = "tampered-hash"
    assert not verify_signature(d, KEY)


def test_signature_binds_expiry():
    from datetime import UTC, datetime, timedelta
    d = Decision(
        case_id="c1", policy_id="p", policy_version=1, verdict=Verdict.ALLOW,
        matched_rule="A1", allowed_tools=["revoke_token"],
        action_plan=ActionPlan(steps=[ActionStep(tool="revoke_token", args={"user_id": "a"})]),
        expires_at=datetime.now(UTC) + timedelta(seconds=300),
    )
    sign_decision(d, KEY)
    assert verify_signature(d, KEY)
    d.expires_at = datetime.now(UTC) + timedelta(days=3650)  # try to extend validity
    assert not verify_signature(d, KEY)
