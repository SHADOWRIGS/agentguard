"""Tests for core domain models."""

from marshall_x.models import (
    ActionPlan,
    ActionStep,
    Case,
    Claim,
    DebateOutput,
    Decision,
    EvidenceBundle,
    ExecutionResult,
    ExecutionStatus,
    Fact,
    ModelInfo,
    Role,
    StepResult,
    VaultEntry,
    VaultEventType,
    Verdict,
    canonical_json,
    sha256_hex,
)


def test_canonical_json_deterministic():
    obj = {"b": 2, "a": 1, "c": {"z": 0, "y": 9}}
    assert canonical_json(obj) == canonical_json(obj)
    assert b'"a":1' in canonical_json(obj)
    assert b'"b":2' in canonical_json(obj)


def test_sha256_hex():
    h = sha256_hex(b"hello")
    assert len(h) == 64
    assert h == sha256_hex(b"hello")
    assert h != sha256_hex(b"world")


def test_verdict_values():
    assert Verdict.ALLOW == "ALLOW"
    assert Verdict.DENY == "DENY"
    assert Verdict.ESCALATE == "ESCALATE"
    assert Verdict.REQUIRE_MORE_EVIDENCE == "REQUIRE_MORE_EVIDENCE"


def test_role_values():
    assert Role.ANALYST == "analyst"
    assert Role.ADVERSARY == "adversary"
    assert Role.COMPLIANCE == "compliance"


def test_fact_creation():
    fact = Fact(type="geoip", value={"country": "US"}, provenance="test")
    assert fact.id
    assert fact.type == "geoip"
    assert fact.timestamp


def test_evidence_bundle_hash():
    bundle = EvidenceBundle(
        case_id="test_case",
        facts=[Fact(type="a", value={"x": 1}, provenance="test")],
    )
    h1 = bundle.compute_hash()
    assert h1
    assert bundle.bundle_hash == h1
    h2 = bundle.compute_hash()
    assert h1 == h2


def test_claim_validation():
    claim = Claim(claim="test claim", evidence_ids=["e1"], confidence=0.9)
    assert claim.confidence == 0.9


def test_debate_output():
    output = DebateOutput(
        role=Role.ANALYST,
        case_id="c1",
        evidence_bundle_hash="abc",
        proposed_action="revoke_token",
        risk_score=0.8,
        confidence=0.9,
    )
    assert output.role == Role.ANALYST
    assert output.risk_score == 0.8


def test_decision_defaults():
    decision = Decision(
        case_id="c1",
        policy_id="POL-1",
        policy_version=1,
        verdict=Verdict.ALLOW,
    )
    assert decision.decision_id
    assert decision.signature == ""
    assert decision.allowed_tools == []
    assert decision.action_plan.steps == []


def test_action_plan():
    plan = ActionPlan(steps=[
        ActionStep(tool="revoke_token", args={"token_id": "t1"}),
    ])
    assert len(plan.steps) == 1
    assert plan.steps[0].tool == "revoke_token"
    assert plan.steps[0].timeout == 30
    assert plan.steps[0].on_fail == "STOP"


def test_vault_entry_hash_chain():
    e1 = VaultEntry(
        event_type=VaultEventType.CASE_OPENED,
        case_id="c1",
        payload={"intent": "test"},
        prev_hash="",
    )
    e1.compute_hash()
    assert e1.entry_hash

    e2 = VaultEntry(
        event_type=VaultEventType.EVIDENCE_FIXED,
        case_id="c1",
        payload={"facts": []},
        prev_hash=e1.entry_hash,
    )
    e2.compute_hash()
    assert e2.entry_hash
    assert e2.entry_hash != e1.entry_hash


def test_case_creation():
    case = Case(intent="revoke_token", input={"token_id": "t1"})
    assert case.case_id
    assert case.intent == "revoke_token"
    assert case.tenant_id == "default"


def test_step_result():
    result = StepResult(
        tool="revoke_token",
        status=ExecutionStatus.OK,
        output={"revoked": True},
    )
    assert result.status == ExecutionStatus.OK


def test_execution_result():
    result = ExecutionResult(
        decision_id="d1",
        status=ExecutionStatus.DRY_RUN,
        steps=[],
    )
    assert result.status == ExecutionStatus.DRY_RUN
