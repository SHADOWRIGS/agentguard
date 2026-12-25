"""Shared test fixtures for AgentGuard tests."""

from __future__ import annotations

import pytest

from agentguard.models import (
    Case,
    Claim,
    DebateOutput,
    DebateRole,
    EvidenceBundle,
    Fact,
    ModelInfo,
)


@pytest.fixture
def sample_case() -> Case:
    return Case(
        case_id="case_test001",
        tenant_id="test",
        intent="iam.revoke_token",
        input={
            "user_id": "usr_42",
            "token_id": "tok_abc",
            "alert_severity": "critical",
            "alert_type": "impossible_travel",
            "source_ip": "1.2.3.4",
            "source_ips": ["1.2.3.4", "5.6.7.8", "9.10.11.12"],
            "countries": ["DE", "US", "JP"],
            "countries_10min": 3,
            "distance_km": 8000,
            "failed_attempts": 7,
            "account_tier": "standard",
            "last_login": "2026-10-25T10:00:00Z",
            "sessions": [{"ip": "1.2.3.4", "country": "DE"}],
        },
    )


@pytest.fixture
def sample_bundle(sample_case: Case) -> EvidenceBundle:
    facts = [
        Fact(
            id="ev_01",
            type="siem_alert",
            value={"alert_severity": "critical", "alert_type": "impossible_travel"},
            provenance="siem_webhook",
        ),
        Fact(
            id="ev_02",
            type="auth_log",
            value={"failed_attempts": 7, "user_id": "usr_42"},
            provenance="iam_okta",
        ),
        Fact(
            id="ev_03",
            type="geoip",
            value={"countries_10min": 3, "distance_km": 8000, "countries": ["DE", "US", "JP"]},
            provenance="geoip",
        ),
        Fact(
            id="ev_04",
            type="account_profile",
            value={"account_tier": "standard", "user_id": "usr_42"},
            provenance="iam_okta",
        ),
    ]
    bundle = EvidenceBundle(case_id=sample_case.case_id, facts=facts)
    bundle.compute_hash()
    return bundle


@pytest.fixture
def sample_debate_outputs(sample_bundle: EvidenceBundle) -> list[DebateOutput]:
    model_info = ModelInfo(name="test-model", version="1.0", prompt_hash="abc123")
    return [
        DebateOutput(
            role=DebateRole.ANALYST,
            case_id=sample_bundle.case_id,
            evidence_bundle_hash=sample_bundle.bundle_hash,
            proposed_action="revoke_token",
            claims=[
                Claim(
                    claim="Token used from 3 countries in 10 min",
                    evidence_ids=["ev_01", "ev_03"],
                    confidence=0.9,
                ),
                Claim(claim="Multiple failed attempts", evidence_ids=["ev_02"], confidence=0.8),
            ],
            risk_flags=[],
            policy_refs=["POL-IAM-007"],
            risk_score=0.85,
            confidence=0.9,
            model=model_info,
        ),
        DebateOutput(
            role=DebateRole.ADVERSARY,
            case_id=sample_bundle.case_id,
            evidence_bundle_hash=sample_bundle.bundle_hash,
            proposed_action="none",
            claims=[
                Claim(claim="Could be VPN usage", evidence_ids=["ev_03"], confidence=0.4),
            ],
            risk_flags=["vpn_possible"],
            policy_refs=[],
            risk_score=0.3,
            confidence=0.5,
            model=model_info,
        ),
        DebateOutput(
            role=DebateRole.COMPLIANCE,
            case_id=sample_bundle.case_id,
            evidence_bundle_hash=sample_bundle.bundle_hash,
            proposed_action="revoke_token",
            claims=[
                Claim(
                    claim="Action matches policy requirements",
                    evidence_ids=["ev_01", "ev_02", "ev_03"],
                    confidence=0.85,
                ),
            ],
            risk_flags=[],
            policy_refs=["POL-IAM-007"],
            risk_score=0.1,
            confidence=0.85,
            model=model_info,
        ),
    ]
