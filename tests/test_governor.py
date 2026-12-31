"""Governor engine unit tests."""

from __future__ import annotations

from pathlib import Path

import pytest

from marshall_x.governor.dsl import Policy, PolicyRule, load_policy, load_policies_dir
from marshall_x.governor.engine import GovernorEngine, safe_eval
from marshall_x.governor.sign import sign_decision, verify_signature
from marshall_x.models import (
    Claim,
    DebateOutput,
    Decision,
    EvidenceBundle,
    Fact,
    ModelInfo,
    Role,
    Verdict,
)

POLICIES_DIR = Path(__file__).resolve().parent.parent / "policies"


def _make_bundle(case_id: str = "test-case", facts: list[Fact] | None = None) -> EvidenceBundle:
    if facts is None:
        facts = [
            Fact(type="auth_log", value={"failed_attempts": 7}, provenance="test"),
            Fact(type="geoip", value={"countries_10min": 3, "distance_km": 9500}, provenance="test"),
            Fact(type="account_profile", value={"tier": "standard"}, provenance="test"),
        ]
    bundle = EvidenceBundle(case_id=case_id, facts=facts)
    bundle.compute_hash()
    return bundle


def _make_debate_outputs(case_id: str = "test-case", bundle_hash: str = "") -> list[DebateOutput]:
    return [
        DebateOutput(
            role=Role.ANALYST,
            case_id=case_id,
            evidence_bundle_hash=bundle_hash,
            proposed_action="revoke_token",
            risk_score=0.8,
            confidence=0.9,
        ),
        DebateOutput(
            role=Role.ADVERSARY,
            case_id=case_id,
            evidence_bundle_hash=bundle_hash,
            proposed_action="revoke_token",
            risk_score=0.7,
            confidence=0.8,
        ),
        DebateOutput(
            role=Role.COMPLIANCE,
            case_id=case_id,
            evidence_bundle_hash=bundle_hash,
            proposed_action="revoke_token",
            risk_score=0.1,
            confidence=0.95,
        ),
    ]


class TestSafeEval:
    def test_simple_comparison(self):
        assert safe_eval("x > 5", {"x": 10})
        assert not safe_eval("x > 5", {"x": 3})

    def test_equality(self):
        assert safe_eval("tier == 'standard'", {"tier": "standard"})
        assert not safe_eval("tier == 'privileged'", {"tier": "standard"})

    def test_boolean_and(self):
        assert safe_eval("a > 1 and b > 1", {"a": 5, "b": 3})
        assert not safe_eval("a > 1 and b > 1", {"a": 5, "b": 0})

    def test_boolean_or(self):
        assert safe_eval("a > 10 or b > 10", {"a": 5, "b": 15})

    def test_not(self):
        assert safe_eval("not x", {"x": False})
        assert not safe_eval("not x", {"x": True})

    def test_missing_variable_defaults_false(self):
        assert not safe_eval("missing_var", {})

    def test_in_operator(self):
        assert safe_eval("x in items", {"x": "a", "items": ["a", "b"]})
        assert not safe_eval("x in items", {"x": "c", "items": ["a", "b"]})


class TestPolicyLoading:
    def test_load_policy(self):
        policy = load_policy(POLICIES_DIR / "POL-IAM-007.yaml")
        assert policy.policy_id == "POL-IAM-007"
        assert policy.version == 3
        assert policy.scope == "action.revoke_token"
        assert len(policy.deny_if) == 2
        assert len(policy.allow_if) == 2
        assert len(policy.required_evidence) == 3

    def test_load_policies_dir(self):
        policies = load_policies_dir(POLICIES_DIR)
        assert "POL-IAM-007" in policies


class TestGovernorEngine:
    def test_allow_decision(self):
        engine = GovernorEngine(policies_dir=str(POLICIES_DIR))
        bundle = _make_bundle()
        outputs = _make_debate_outputs(bundle_hash=bundle.bundle_hash)
        policy = engine.find_policy("iam.revoke_token")

        decision = engine.govern(bundle, outputs, policy)
        assert decision.verdict in Verdict

    def test_missing_evidence_requires_more(self):
        engine = GovernorEngine(policies_dir=str(POLICIES_DIR))
        bundle = EvidenceBundle(case_id="test", facts=[
            Fact(type="auth_log", value={"failed_attempts": 5}, provenance="test"),
        ])
        bundle.compute_hash()
        outputs = _make_debate_outputs(bundle_hash=bundle.bundle_hash)

        policy = engine.find_policy("iam.revoke_token")
        decision = engine.govern(bundle, outputs, policy)
        assert decision.verdict == Verdict.REQUIRE_MORE_EVIDENCE

    def test_role_conflict_is_advisory(self):
        engine = GovernorEngine(policies_dir=str(POLICIES_DIR))
        bundle = _make_bundle()
        outputs = [
            DebateOutput(
                role=Role.ANALYST,
                case_id="test-case",
                evidence_bundle_hash=bundle.bundle_hash,
                proposed_action="revoke_token",
                risk_score=0.95,
                confidence=0.9,
            ),
            DebateOutput(
                role=Role.ADVERSARY,
                case_id="test-case",
                evidence_bundle_hash=bundle.bundle_hash,
                proposed_action="none",
                risk_score=0.1,
                confidence=0.9,
            ),
            DebateOutput(
                role=Role.COMPLIANCE,
                case_id="test-case",
                evidence_bundle_hash=bundle.bundle_hash,
                proposed_action="revoke_token",
                risk_score=0.1,
                confidence=0.95,
            ),
        ]
        policy = engine.find_policy("iam.revoke_token")
        decision = engine.govern(bundle, outputs, policy)
        # Audit 2026-12-28 SEC-04: model disagreement is advisory. It is recorded
        # for the reviewer but no longer moves the deterministic verdict.
        baseline = engine.govern(bundle, [], policy)
        assert decision.verdict == baseline.verdict
        assert decision.matched_rule == baseline.matched_rule
        assert decision.advisory["role_conflict"] is True
        assert decision.advisory["role_conflict_spread"] == 0.85

    def test_no_policy_escalates(self):
        engine = GovernorEngine()
        bundle = _make_bundle()
        outputs = _make_debate_outputs()
        decision = engine.govern(bundle, outputs)
        assert decision.verdict == Verdict.ESCALATE
        assert decision.matched_rule == "no_policy_loaded"


class TestSigning:
    def test_sign_and_verify(self):
        decision = Decision(
            case_id="test",
            policy_id="POL-IAM-007",
            policy_version=3,
            verdict=Verdict.ALLOW,
            matched_rule="A1",
        )
        key = b"test-key"
        sign_decision(decision, key)
        assert decision.signature
        assert verify_signature(decision, key)

    def test_tampered_signature_fails(self):
        decision = Decision(
            case_id="test",
            policy_id="POL-IAM-007",
            policy_version=3,
            verdict=Verdict.ALLOW,
            matched_rule="A1",
        )
        key = b"test-key"
        sign_decision(decision, key)

        decision.verdict = Verdict.DENY
        assert not verify_signature(decision, key)
