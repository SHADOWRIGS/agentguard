"""End-to-end pipeline test: evidence -> debate -> governor -> executor -> vault."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from agentguard.debate.orchestrator import DebateOrchestrator
from agentguard.evidence.bundle import EvidenceCollector
from agentguard.executor.engine import ExecutionEngine
from agentguard.governor.dsl import load_policies_dir
from agentguard.governor.engine import GovernorEngine
from agentguard.governor.sign import sign_decision, verify_signature
from agentguard.models import Case, ExecutionStatus, Verdict, VaultEventType
from agentguard.vault.store import VaultStore

POLICIES_DIR = Path(__file__).resolve().parent.parent / "policies"
FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"


@pytest.fixture
def vault() -> VaultStore:
    return VaultStore()


@pytest.fixture
def evidence() -> EvidenceCollector:
    return EvidenceCollector()


@pytest.fixture
def debate() -> DebateOrchestrator:
    return DebateOrchestrator()


@pytest.fixture
def governor() -> GovernorEngine:
    return GovernorEngine(policies_dir=str(POLICIES_DIR))


@pytest.fixture
def executor() -> ExecutionEngine:
    return ExecutionEngine(dry_run=True)


@pytest.fixture
def suspicious_input() -> dict:
    fixture_path = FIXTURES_DIR / "suspicious_token_input.json"
    with fixture_path.open() as f:
        return json.load(f)


async def test_full_pipeline(vault, evidence, debate, governor, executor, suspicious_input):
    case = Case(intent="iam.revoke_token", input=suspicious_input)
    vault.append(VaultEventType.CASE_OPENED, case.case_id, case.model_dump(mode="json"))

    bundle = evidence.collect(case)
    assert len(bundle.facts) > 0
    assert bundle.bundle_hash

    vault.append(VaultEventType.EVIDENCE_FIXED, case.case_id, {
        "bundle_id": bundle.bundle_id,
        "bundle_hash": bundle.bundle_hash,
        "facts": [f.model_dump(mode="json") for f in bundle.facts],
    })

    outputs = await debate.run(case.case_id, bundle)
    assert len(outputs) == 3
    roles = {o.role.value for o in outputs}
    assert roles == {"analyst", "adversary", "compliance"}

    for output in outputs:
        vault.append(VaultEventType.DEBATE_OUTPUT, case.case_id, output.model_dump(mode="json"))

    policy = governor.find_policy("iam.revoke_token")
    assert policy is not None
    assert policy.policy_id == "POL-IAM-007"

    decision = governor.govern(bundle, outputs, policy)
    assert decision.verdict in Verdict
    assert decision.matched_rule

    sign_decision(decision, executor.signing_key)
    assert decision.signature
    assert verify_signature(decision, executor.signing_key)

    vault.append(VaultEventType.DECISION, case.case_id, {
        "decision_id": decision.decision_id,
        "verdict": decision.verdict.value,
        "matched_rule": decision.matched_rule,
        "policy_id": decision.policy_id,
        "policy_version": decision.policy_version,
    })

    exec_result = await executor.run(decision)
    vault.append(VaultEventType.EXECUTION_RESULT, case.case_id, exec_result.model_dump(mode="json"))

    assert vault.verify_chain()
    case_entries = vault.get_by_case(case.case_id)
    event_types = [e.event_type for e in case_entries]
    assert VaultEventType.CASE_OPENED in event_types
    assert VaultEventType.EVIDENCE_FIXED in event_types
    assert VaultEventType.DEBATE_OUTPUT in event_types
    assert VaultEventType.DECISION in event_types
    assert VaultEventType.EXECUTION_RESULT in event_types


async def test_pipeline_missing_evidence(vault, evidence, debate, governor, executor):
    case = Case(intent="iam.revoke_token", input={"user_id": "u_test"})

    bundle = evidence.collect(case)
    outputs = await debate.run(case.case_id, bundle)
    policy = governor.find_policy("iam.revoke_token")
    decision = governor.govern(bundle, outputs, policy)

    assert decision.verdict == Verdict.REQUIRE_MORE_EVIDENCE
    assert "missing" in decision.matched_rule


async def test_replay_determinism(vault, evidence, debate, governor, executor, suspicious_input):
    case = Case(intent="iam.revoke_token", input=suspicious_input)

    bundle = evidence.collect(case)
    outputs = await debate.run(case.case_id, bundle)
    policy = governor.find_policy("iam.revoke_token")

    decision1 = governor.govern(bundle, outputs, policy)
    decision2 = governor.govern(bundle, outputs, policy)

    assert decision1.verdict == decision2.verdict
    assert decision1.matched_rule == decision2.matched_rule
