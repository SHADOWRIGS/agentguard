"""Tests for the debate orchestrator."""

from agentguard.debate.orchestrator import DebateOrchestrator
from agentguard.evidence.bundle import EvidenceCollector
from agentguard.models import Case, EvidenceBundle, Fact, Role


async def test_run_produces_three_roles(debate: DebateOrchestrator, suspicious_bundle: EvidenceBundle):
    outputs = await debate.run(suspicious_bundle.case_id, suspicious_bundle)
    assert len(outputs) == 3
    roles = {o.role for o in outputs}
    assert roles == {Role.ANALYST, Role.ADVERSARY, Role.COMPLIANCE}


async def test_all_outputs_reference_bundle_hash(debate: DebateOrchestrator, suspicious_bundle: EvidenceBundle):
    outputs = await debate.run(suspicious_bundle.case_id, suspicious_bundle)
    for output in outputs:
        assert output.evidence_bundle_hash == suspicious_bundle.bundle_hash


async def test_analyst_risk_score_scales(debate: DebateOrchestrator):
    collector = EvidenceCollector()
    low_risk = Case(intent="test", input={
        "geoip": {"countries_10min": 1, "distance_km": 100},
        "auth_log": {"failed_attempts": 0},
        "account_profile": {"tier": "standard"},
    })
    high_risk = Case(intent="test", input={
        "geoip": {"countries_10min": 5, "distance_km": 15000},
        "auth_log": {"failed_attempts": 10},
        "account_profile": {"tier": "standard"},
    })
    low_bundle = collector.collect(low_risk)
    high_bundle = collector.collect(high_risk)

    low_outputs = await debate.run("c1", low_bundle)
    high_outputs = await debate.run("c2", high_bundle)

    low_analyst = next(o for o in low_outputs if o.role == Role.ANALYST)
    high_analyst = next(o for o in high_outputs if o.role == Role.ANALYST)
    assert low_analyst.risk_score < high_analyst.risk_score


async def test_adversary_detects_travel(debate: DebateOrchestrator):
    collector = EvidenceCollector()
    case = Case(intent="test", input={
        "geoip": {"countries_10min": 1, "distance_km": 200},
        "auth_log": {"failed_attempts": 0},
        "account_profile": {"tier": "standard"},
    })
    bundle = collector.collect(case)
    outputs = await debate.run("c1", bundle)
    adversary = next(o for o in outputs if o.role == Role.ADVERSARY)
    assert "false_positive_travel" in adversary.risk_flags
    assert adversary.risk_score < 0.5


async def test_adversary_confirms_impossible_travel(debate: DebateOrchestrator):
    collector = EvidenceCollector()
    case = Case(intent="test", input={
        "geoip": {"countries_10min": 3, "distance_km": 15000},
        "auth_log": {"failed_attempts": 5},
        "account_profile": {"tier": "standard"},
    })
    bundle = collector.collect(case)
    outputs = await debate.run("c1", bundle)
    adversary = next(o for o in outputs if o.role == Role.ADVERSARY)
    assert "false_positive_travel" not in adversary.risk_flags
    assert adversary.risk_score >= 0.5


async def test_compliance_flags_privileged(debate: DebateOrchestrator):
    collector = EvidenceCollector()
    case = Case(intent="test", input={
        "geoip": {"countries_10min": 1, "distance_km": 100},
        "auth_log": {"failed_attempts": 0},
        "account_profile": {"tier": "privileged"},
    })
    bundle = collector.collect(case)
    outputs = await debate.run("c1", bundle)
    compliance = next(o for o in outputs if o.role == Role.COMPLIANCE)
    assert "privileged_account" in compliance.risk_flags
    assert compliance.proposed_action == "escalate"


async def test_validate_outputs_drops_invalid_claims(debate: DebateOrchestrator):
    bundle = EvidenceBundle(
        case_id="c1",
        facts=[Fact(id="fact_1", type="geoip", value={}, provenance="test")],
    )
    bundle.compute_hash()
    outputs = await debate.run("c1", bundle)
    for output in outputs:
        output.claims.append(
            type(output.claims[0])(
                claim="bad claim",
                evidence_ids=["nonexistent_id"],
                confidence=0.5,
            )
        )
    validated = debate.validate_outputs(outputs, bundle)
    for output in validated:
        for claim in output.claims:
            assert all(eid in {"fact_1"} for eid in claim.evidence_ids)
