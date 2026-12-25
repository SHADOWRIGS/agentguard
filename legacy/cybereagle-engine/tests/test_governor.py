"""Tests for the Governor policy engine."""

from agentguard.governor.dsl import PolicyCompiler, evaluate_condition
from agentguard.governor.engine import GovernorEngine
from agentguard.governor.policy_store import PolicyStore
from agentguard.governor.sign import Signer
from agentguard.models import (
    Claim,
    DebateOutput,
    DebateRole,
    Decision,
    EvidenceBundle,
    Fact,
    ModelInfo,
    Verdict,
)


def test_evaluate_simple_comparison():
    ctx = {"geoip.countries_10min": 3, "auth_log.failed_attempts": 7}
    assert evaluate_condition("geoip.countries_10min >= 3", ctx) is True
    assert evaluate_condition("geoip.countries_10min >= 5", ctx) is False
    assert evaluate_condition("auth_log.failed_attempts >= 5", ctx) is True


def test_evaluate_and_or():
    ctx = {"geoip.countries_10min": 3, "auth_log.failed_attempts": 7}
    assert (
        evaluate_condition("geoip.countries_10min >= 3 and auth_log.failed_attempts >= 5", ctx)
        is True
    )
    assert (
        evaluate_condition("geoip.countries_10min >= 5 or auth_log.failed_attempts >= 5", ctx)
        is True
    )
    assert (
        evaluate_condition("geoip.countries_10min >= 5 and auth_log.failed_attempts >= 10", ctx)
        is False
    )


def test_evaluate_equality_string():
    ctx = {"account.tier": "privileged", "siem.alert_severity": "critical"}
    assert evaluate_condition('account.tier == "privileged"', ctx) is True
    assert evaluate_condition('account.tier != "standard"', ctx) is True
    assert evaluate_condition('siem.alert_severity == "critical"', ctx) is True


def test_evaluate_not():
    ctx = {"evidence": {"auth_log", "geoip"}}
    assert evaluate_condition('not evidence.has("manager_ack")', ctx) is True
    assert evaluate_condition('not evidence.has("auth_log")', ctx) is False


def test_evaluate_contains():
    ctx = {"claims.adversary.risk_flags": ["false_positive_travel", "vpn_possible"]}
    assert (
        evaluate_condition('claims.adversary.risk_flags contains "false_positive_travel"', ctx)
        is True
    )
    assert evaluate_condition('claims.adversary.risk_flags contains "nonexistent"', ctx) is False


def test_evaluate_has_function():
    ctx = {"evidence": {"auth_log", "geoip", "account_profile"}}
    assert evaluate_condition('evidence.has("auth_log")', ctx) is True
    assert evaluate_condition('evidence.has("manager_ack")', ctx) is False


def test_policy_compiler():
    compiler = PolicyCompiler()
    policy = compiler.compile_from_dict(
        {
            "policy": "TEST-001",
            "version": 1,
            "scope": "iam.test",
            "required_evidence": ["auth_log"],
            "deny_if": [{"id": "D1", "when": 'account.tier == "admin"'}],
            "allow_if": [{"id": "A1", "when": "auth_log.failed >= 5"}],
            "escalate_to": "role:admin",
        }
    )
    assert policy.id == "TEST-001"
    assert policy.version == 1
    assert len(policy.deny_if) == 1
    assert len(policy.allow_if) == 1


def test_policy_store_loads_from_dir():
    store = PolicyStore("policies")
    assert len(store.all_policies()) >= 1
    policy = store.active_for("iam.revoke_token")
    assert policy.id == "POL-IAM-007"


def test_governor_allow(sample_bundle, sample_debate_outputs):
    store = PolicyStore("policies")
    policy = store.active_for("iam.revoke_token")
    engine = GovernorEngine()

    decision = engine.govern(sample_bundle, sample_debate_outputs, policy)
    assert decision.verdict == Verdict.ALLOW
    assert decision.matched_rule == "A1"


def test_governor_deny_privileged():
    facts = [
        Fact(id="ev_01", type="siem_alert", value={"alert_severity": "critical"}),
        Fact(id="ev_02", type="auth_log", value={"failed_attempts": 7}),
        Fact(id="ev_03", type="geoip", value={"countries_10min": 3, "distance_km": 8000}),
        Fact(id="ev_04", type="account_profile", value={"account_tier": "privileged"}),
    ]
    bundle = EvidenceBundle(case_id="case_priv", facts=facts)
    bundle.compute_hash()

    model_info = ModelInfo(name="test", version="1.0", prompt_hash="abc")
    outputs = [
        DebateOutput(
            role=DebateRole.ANALYST,
            case_id="case_priv",
            evidence_bundle_hash=bundle.bundle_hash,
            proposed_action="revoke_token",
            claims=[Claim(claim="test", evidence_ids=["ev_01"], confidence=0.9)],
            risk_score=0.8,
            model=model_info,
        ),
        DebateOutput(
            role=DebateRole.ADVERSARY,
            case_id="case_priv",
            evidence_bundle_hash=bundle.bundle_hash,
            proposed_action="none",
            claims=[],
            risk_score=0.3,
            model=model_info,
        ),
        DebateOutput(
            role=DebateRole.COMPLIANCE,
            case_id="case_priv",
            evidence_bundle_hash=bundle.bundle_hash,
            proposed_action="revoke_token",
            claims=[],
            risk_score=0.1,
            model=model_info,
        ),
    ]

    store = PolicyStore("policies")
    policy = store.active_for("iam.revoke_token")
    engine = GovernorEngine()
    decision = engine.govern(bundle, outputs, policy)
    assert decision.verdict == Verdict.DENY
    assert decision.matched_rule == "D1"


def test_governor_missing_evidence():
    facts = [Fact(id="ev_01", type="siem_alert", value={"alert_severity": "critical"})]
    bundle = EvidenceBundle(case_id="case_missing", facts=facts)
    bundle.compute_hash()

    model_info = ModelInfo(name="test", version="1.0", prompt_hash="abc")
    outputs = [
        DebateOutput(
            role=DebateRole.ANALYST,
            case_id="case_missing",
            evidence_bundle_hash=bundle.bundle_hash,
            proposed_action="none",
            claims=[],
            model=model_info,
        ),
        DebateOutput(
            role=DebateRole.ADVERSARY,
            case_id="case_missing",
            evidence_bundle_hash=bundle.bundle_hash,
            proposed_action="none",
            claims=[],
            model=model_info,
        ),
        DebateOutput(
            role=DebateRole.COMPLIANCE,
            case_id="case_missing",
            evidence_bundle_hash=bundle.bundle_hash,
            proposed_action="none",
            claims=[],
            model=model_info,
        ),
    ]

    store = PolicyStore("policies")
    policy = store.active_for("iam.revoke_token")
    engine = GovernorEngine()
    decision = engine.govern(bundle, outputs, policy)
    assert decision.verdict == Verdict.REQUIRE_MORE_EVIDENCE


def test_governor_escalate_conflict():
    facts = [
        Fact(id="ev_01", type="siem_alert", value={"alert_severity": "low"}),
        Fact(id="ev_02", type="auth_log", value={"failed_attempts": 1}),
        Fact(id="ev_03", type="geoip", value={"countries_10min": 1, "distance_km": 50}),
        Fact(id="ev_04", type="account_profile", value={"account_tier": "standard"}),
    ]
    bundle = EvidenceBundle(case_id="case_conflict", facts=facts)
    bundle.compute_hash()

    model_info = ModelInfo(name="test", version="1.0", prompt_hash="abc")
    outputs = [
        DebateOutput(
            role=DebateRole.ANALYST,
            case_id="case_conflict",
            evidence_bundle_hash=bundle.bundle_hash,
            proposed_action="revoke_token",
            claims=[],
            risk_score=0.9,
            model=model_info,
        ),
        DebateOutput(
            role=DebateRole.ADVERSARY,
            case_id="case_conflict",
            evidence_bundle_hash=bundle.bundle_hash,
            proposed_action="none",
            claims=[],
            risk_score=0.1,
            model=model_info,
        ),
        DebateOutput(
            role=DebateRole.COMPLIANCE,
            case_id="case_conflict",
            evidence_bundle_hash=bundle.bundle_hash,
            proposed_action="none",
            claims=[],
            model=model_info,
        ),
    ]

    store = PolicyStore("policies")
    policy = store.active_for("iam.revoke_token")
    engine = GovernorEngine(conflict_threshold=0.5)
    decision = engine.govern(bundle, outputs, policy)
    assert decision.verdict == Verdict.ESCALATE
    assert "role_conflict" in decision.matched_rule


def test_policy_store_loads_payment_policy():
    store = PolicyStore("policies")
    policy = store.active_for("payment.authorize")
    assert policy.id == "POL-PAY-001"
    assert policy.scope == "payment.authorize"
    assert len(policy.deny_if) == 2
    assert len(policy.allow_if) == 1
    assert policy.required_evidence == ["transaction_log", "account_profile", "fraud_score"]


def test_policy_store_loads_data_export_policy():
    store = PolicyStore("policies")
    policy = store.active_for("data.export")
    assert policy.id == "POL-DATA-001"
    assert policy.scope == "data.export"
    assert len(policy.deny_if) == 2
    assert len(policy.allow_if) == 2


def test_policy_store_loads_api_rate_limit_policy():
    store = PolicyStore("policies")
    policy = store.active_for("api.rate_limit_override")
    assert policy.id == "POL-API-001"
    assert policy.scope == "api.rate_limit_override"
    assert len(policy.deny_if) == 1
    assert len(policy.allow_if) == 2


def test_payment_deny_critical_fraud():
    ctx = {
        "fraud_score.risk_level": "critical",
        "transaction_log.amount": 500,
        "evidence": {"transaction_log", "account_profile", "fraud_score"},
    }
    store = PolicyStore("policies")
    policy = store.active_for("payment.authorize")
    for rule in policy.deny_if:
        if rule.id == "D2":
            assert evaluate_condition(rule.when, ctx) is True


def test_payment_allow_low_risk():
    ctx = {
        "fraud_score.risk_level": "low",
        "transaction_log.amount": 3000,
        "evidence": {"transaction_log", "account_profile", "fraud_score"},
    }
    store = PolicyStore("policies")
    policy = store.active_for("payment.authorize")
    for rule in policy.allow_if:
        if rule.id == "A1":
            assert evaluate_condition(rule.when, ctx) is True


def test_data_export_deny_restricted_no_dpo():
    ctx = {
        "data_classification.level": "restricted",
        "evidence": {"data_classification", "user_role", "export_request"},
    }
    store = PolicyStore("policies")
    policy = store.active_for("data.export")
    for rule in policy.deny_if:
        if rule.id == "D1":
            assert evaluate_condition(rule.when, ctx) is True


def test_api_deny_free_tier():
    ctx = {
        "account.tier": "free",
        "evidence": {"usage_metrics", "account_profile", "support_ticket"},
    }
    store = PolicyStore("policies")
    policy = store.active_for("api.rate_limit_override")
    for rule in policy.deny_if:
        if rule.id == "D1":
            assert evaluate_condition(rule.when, ctx) is True


# ---------------------------------------------------------------------------
# DSL edge-case tests
# ---------------------------------------------------------------------------


def test_dsl_nested_boolean():
    ctx = {"a": 1, "b": 2, "c": 3}
    assert evaluate_condition("(a >= 1 and b >= 2) or c >= 10", ctx) is True
    assert evaluate_condition("(a >= 10 and b >= 2) or c >= 3", ctx) is True
    assert evaluate_condition("(a >= 10 and b >= 20) or c >= 30", ctx) is False
    assert evaluate_condition("(a >= 1 or b >= 20) and c >= 3", ctx) is True


def test_dsl_double_not():
    ctx = {"flag": True}
    assert evaluate_condition("not not flag", ctx) is True
    assert evaluate_condition("not not not flag", ctx) is False


def test_dsl_string_equality():
    ctx = {"status": "active", "region": "eu-west-1"}
    assert evaluate_condition('status == "active"', ctx) is True
    assert evaluate_condition('status != "inactive"', ctx) is True
    assert evaluate_condition('region == "eu-west-1"', ctx) is True
    assert evaluate_condition('region == "us-east-1"', ctx) is False


def test_dsl_numeric_operators():
    ctx = {"score": 75}
    assert evaluate_condition("score > 50", ctx) is True
    assert evaluate_condition("score < 100", ctx) is True
    assert evaluate_condition("score >= 75", ctx) is True
    assert evaluate_condition("score <= 75", ctx) is True
    assert evaluate_condition("score > 75", ctx) is False
    assert evaluate_condition("score < 75", ctx) is False
    assert evaluate_condition("score == 75", ctx) is True
    assert evaluate_condition("score != 75", ctx) is False


def test_dsl_contains_string():
    ctx = {"message": "critical error detected"}
    assert evaluate_condition('message contains "critical"', ctx) is True
    assert evaluate_condition('message contains "warning"', ctx) is False


def test_dsl_contains_list():
    ctx = {"tags": ["prod", "us-east", "critical"]}
    assert evaluate_condition('tags contains "prod"', ctx) is True
    assert evaluate_condition('tags contains "staging"', ctx) is False


def test_dsl_has_on_dict():
    ctx = {"metadata": {"owner": "admin", "env": "prod"}}
    assert evaluate_condition('metadata.has("owner")', ctx) is True
    assert evaluate_condition('metadata.has("missing_key")', ctx) is False


def test_dsl_missing_variable_is_none():
    ctx = {"a": 1}
    assert evaluate_condition("nonexistent == 0", ctx) is False
    assert evaluate_condition("a >= 1", ctx) is True


def test_dsl_boolean_literal():
    ctx = {"flag": True}
    assert evaluate_condition("flag == true", ctx) is True
    assert evaluate_condition("flag == false", ctx) is False


def test_dsl_parenthesised_expr():
    ctx = {"x": 10, "y": 20, "z": 30}
    assert evaluate_condition("(x > 5) and (y < 25)", ctx) is True
    assert evaluate_condition("(x > 5) and (y < 15)", ctx) is False


def test_dsl_malformed_expression():
    import pytest

    ctx = {"a": 1}
    with pytest.raises(ValueError):
        evaluate_condition("a >=", ctx)
    with pytest.raises(ValueError):
        evaluate_condition("@#$%", ctx)
    with pytest.raises(ValueError):
        evaluate_condition("a >= 1 ) extra", ctx)


def test_dsl_float_comparison():
    ctx = {"temperature": 36.6}
    assert evaluate_condition("temperature >= 36.0", ctx) is True
    assert evaluate_condition("temperature < 37.0", ctx) is True
    assert evaluate_condition("temperature == 36.6", ctx) is True


def test_dsl_negative_number():
    ctx = {"balance": -100}
    assert evaluate_condition("balance < 0", ctx) is True
    assert evaluate_condition("balance >= -100", ctx) is True


def test_signer_sign_verify():
    signer = Signer()
    priv, pub = signer.generate_keypair()
    data = b"test data for signing"
    sig = signer.sign(priv, data)
    assert signer.verify(pub, sig, data)
    assert not signer.verify(pub, sig, b"tampered data")


def test_signer_decision_round_trip():
    signer = Signer()
    decision = Decision(
        case_id="case_test",
        policy_id="POL-001",
        policy_version=1,
        verdict=Verdict.ALLOW,
        matched_rule="A1",
    )
    decision.signature = signer.sign_decision(decision)
    assert signer.verify_decision(decision)

    decision.matched_rule = "TAMPERED"
    assert not signer.verify_decision(decision)
