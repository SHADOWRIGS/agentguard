"""End-to-end tests — full pipeline from case input to vault entry."""

import json

from agentguard.evidence.bundle import BundleBuilder
from agentguard.governor.engine import GovernorEngine
from agentguard.governor.policy_store import PolicyStore
from agentguard.governor.sign import Signer
from agentguard.models import Case, VaultEventType, Verdict
from agentguard.vault.export import ExportService
from agentguard.vault.replay import ReplayService
from agentguard.vault.store import VaultStore


def _make_allow_case() -> Case:
    return Case(
        case_id="e2e_allow_001",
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
        },
    )


def _make_deny_case() -> Case:
    return Case(
        case_id="e2e_deny_001",
        intent="iam.revoke_token",
        input={
            "user_id": "usr_99",
            "token_id": "tok_xyz",
            "alert_severity": "high",
            "source_ip": "10.0.0.1",
            "countries_10min": 3,
            "distance_km": 8000,
            "failed_attempts": 7,
            "account_tier": "privileged",
        },
    )


def _run_pipeline(case: Case):
    vault = VaultStore()
    builder = BundleBuilder()
    engine = GovernorEngine()
    policy_store = PolicyStore("policies")
    signer = Signer()

    vault.append(VaultEventType.CASE_OPENED, case.case_id, case.model_dump())

    bundle = builder.build(case)
    vault.append(VaultEventType.EVIDENCE_FIXED, case.case_id, bundle.model_dump())

    from agentguard.models import (
        Claim,
        DebateOutput,
        DebateRole,
        ModelInfo,
    )

    model_info = ModelInfo(name="test-model", version="1.0", prompt_hash="test123")
    outputs = [
        DebateOutput(
            role=DebateRole.ANALYST,
            case_id=case.case_id,
            evidence_bundle_hash=bundle.bundle_hash,
            proposed_action="revoke_token",
            claims=[
                Claim(
                    claim="suspicious activity",
                    evidence_ids=[f.id for f in bundle.facts[:2]],
                    confidence=0.9,
                )
            ],
            risk_score=0.85,
            confidence=0.9,
            model=model_info,
        ),
        DebateOutput(
            role=DebateRole.ADVERSARY,
            case_id=case.case_id,
            evidence_bundle_hash=bundle.bundle_hash,
            proposed_action="none",
            claims=[],
            risk_flags=["vpn_possible"],
            risk_score=0.3,
            confidence=0.5,
            model=model_info,
        ),
        DebateOutput(
            role=DebateRole.COMPLIANCE,
            case_id=case.case_id,
            evidence_bundle_hash=bundle.bundle_hash,
            proposed_action="revoke_token",
            claims=[],
            risk_score=0.1,
            confidence=0.85,
            model=model_info,
        ),
    ]

    for o in outputs:
        vault.append(VaultEventType.DEBATE_OUTPUT, case.case_id, o.model_dump())

    policy = policy_store.active_for(case.intent)
    decision = engine.govern(bundle, outputs, policy)
    decision.case_id = case.case_id
    decision.signature = signer.sign_decision(decision)

    vault.append(VaultEventType.DECISION, case.case_id, decision.model_dump())

    return decision, vault, engine, policy_store, signer


def test_e2e_allow_verdict():
    decision, vault, _, _, _ = _run_pipeline(_make_allow_case())
    assert decision.verdict == Verdict.ALLOW
    assert decision.matched_rule == "A1"
    assert vault.verify_chain()


def test_e2e_deny_privileged():
    decision, vault, _, _, _ = _run_pipeline(_make_deny_case())
    assert decision.verdict == Verdict.DENY
    assert decision.matched_rule == "D1"
    assert vault.verify_chain()


def test_e2e_replay_determinism():
    decision, vault, engine, policy_store, _ = _run_pipeline(_make_allow_case())

    replay_svc = ReplayService()
    result = replay_svc.replay(decision.decision_id, vault, engine, policy_store)
    assert result.match is True
    assert result.original_verdict == result.replayed_verdict


def test_e2e_export():
    _, vault, _, _, _ = _run_pipeline(_make_allow_case())

    export_svc = ExportService()
    raw = export_svc.export_case("e2e_allow_001", vault)
    data = json.loads(raw)
    assert data["case_id"] == "e2e_allow_001"
    assert data["chain_valid"] is True
    assert len(data["entries"]) >= 5


def test_e2e_vault_chain_integrity():
    _, vault, _, _, _ = _run_pipeline(_make_allow_case())
    assert vault.verify_chain()
    assert vault.entry_count >= 5

    types = [e.event_type for e in vault.entries]
    assert VaultEventType.CASE_OPENED in types
    assert VaultEventType.EVIDENCE_FIXED in types
    assert VaultEventType.DEBATE_OUTPUT in types
    assert VaultEventType.DECISION in types


def test_e2e_signature_valid():
    decision, _, _, _, signer = _run_pipeline(_make_allow_case())
    assert decision.signature != ""
    assert signer.verify_decision(decision)
