"""Policies ported from the second engine, and fail-closed governor behaviour."""

from __future__ import annotations

from pathlib import Path

import pytest

from marshall_x.debate.orchestrator import DebateOrchestrator
from marshall_x.evidence.collector import EvidenceCollector
from marshall_x.executor.engine import ExecutionEngine
from marshall_x.gateway import approvals
from marshall_x.governor.dsl import Policy
from marshall_x.governor.engine import GovernorEngine
from marshall_x.governor.sign import sign_decision
from marshall_x.models import Case, ExecutionStatus, VaultEventType, Verdict
from marshall_x.vault.store import VaultStore

POLICIES_DIR = Path(__file__).resolve().parent.parent / "policies"


async def decide(intent: str, data: dict, engine: GovernorEngine | None = None):
    engine = engine or GovernorEngine(policies_dir=str(POLICIES_DIR))
    case = Case(intent=intent, input=data)
    bundle = await EvidenceCollector().collect(case)
    outputs = await DebateOrchestrator().run(case, bundle)
    return engine.govern(bundle, outputs, engine.find_policy(intent))


def pay(**over) -> dict:
    return {
        "transaction_id": "tx_1",
        "transaction_log": {"amount": 1200},
        "account_profile": {"tier": "standard"},
        "fraud_score": {"risk_level": "low"},
        **over,
    }


def export(level: str, **over) -> dict:
    return {
        "dataset_id": "ds_1",
        "data_classification": {"level": level},
        "user_role": {"level": "manager"},
        "export_request": {"row_count": 10},
        **over,
    }


def block(tier: str = "standard") -> dict:
    return {
        "user_id": "u_9",
        "auth_log": {"failed_attempts": 12},
        "geoip": {"countries_10min": 3, "distance_km": 9000},
        "account_profile": {"tier": tier},
    }


def limit(tier: str, latency: int = 700) -> dict:
    return {
        "usage_metrics": {"p99_latency_ms": latency},
        "account_profile": {"tier": tier},
        "support_ticket": {"priority": "low"},
    }


@pytest.mark.parametrize(
    ("intent", "data", "verdict", "rule"),
    [
        ("payment.authorize", pay(), Verdict.ALLOW, "A1"),
        ("payment.authorize", pay(transaction_log={"amount": 20000}), Verdict.DENY, "D1"),
        (
            "payment.authorize",
            pay(transaction_log={"amount": 20000}, manager_approval=False),
            Verdict.DENY,
            "D1",
        ),
        ("payment.authorize", pay(fraud_score={"risk_level": "critical"}), Verdict.DENY, "D2"),
        ("payment.authorize", pay(transaction_log={}), Verdict.ESCALATE, "no_rule_matched"),
        (
            "payment.authorize",
            pay(transaction_log={"amount": "20000"}),
            Verdict.ESCALATE,
            "rule_error:D1",
        ),
        ("data.export", export("public"), Verdict.ALLOW, "A1"),
        ("data.export", export("restricted"), Verdict.DENY, "D1"),
        # C1 / audit F-01: a self-asserted dpo_approval in the case body is
        # dropped, so it can no longer dodge the restricted-data deny rule.
        ("data.export", export("restricted", dpo_approval=True), Verdict.DENY, "D1"),
        ("data.export", export("public", export_request={"row_count": 200000}), Verdict.DENY, "D2"),
        ("iam.block_account", block(), Verdict.ALLOW, "A1"),
        ("iam.block_account", block("privileged"), Verdict.DENY, "D1"),
        ("api.rate_limit_override", limit("enterprise"), Verdict.ALLOW, "A1"),
        ("api.rate_limit_override", limit("free"), Verdict.DENY, "D1"),
    ],
)
async def test_ported_policies(intent, data, verdict, rule):
    decision = await decide(intent, data)
    assert (decision.verdict, decision.matched_rule) == (verdict, rule)


@pytest.mark.parametrize("intent", ["db.drop_table", "", "action", "revoke"])
async def test_unknown_intent_is_never_judged_by_another_policy(intent):
    decision = await decide(intent, block())
    assert decision.verdict == Verdict.ESCALATE
    assert decision.matched_rule == "no_matching_policy"
    assert decision.action_plan.steps == []


async def test_broken_deny_rule_fails_closed():
    policy = Policy(
        policy="P",
        scope="action.revoke_token",
        deny_if=[{"id": "D1", "when": "len(x) > 1"}],
        allow_if=[{"id": "A1", "when": "True"}],
    )
    decision = await decide("iam.revoke_token", {}, GovernorEngine(policies={"P": policy}))
    assert decision.verdict == Verdict.ESCALATE
    assert decision.matched_rule == "rule_error:D1"


async def test_signed_plan_names_the_target():
    decision = await decide("iam.block_account", block())
    assert decision.action_plan.steps[0].args == {"account_id": "u_9"}
    executor = ExecutionEngine(dry_run=True)
    sign_decision(decision, executor.signing_key)
    result = await executor.run(decision)
    assert result.status == ExecutionStatus.DRY_RUN
    assert result.steps[0].output["account_id"] == "u_9"


async def test_allow_without_connector_does_not_execute():
    decision = await decide("payment.authorize", pay())
    executor = ExecutionEngine(dry_run=False)
    sign_decision(decision, executor.signing_key)
    result = await executor.run(decision)
    assert result.status == ExecutionStatus.FAILED
    assert result.steps[0].output == {"error": "tool_not_in_allowlist"}


async def _escalated(vault: VaultStore, engine: GovernorEngine, intent: str, data: dict) -> str:
    case = Case(intent=intent, input=data)
    bundle = await EvidenceCollector().collect(case)
    decision = await decide(intent, data, engine)
    assert decision.verdict == Verdict.ESCALATE
    vault.append(VaultEventType.CASE_OPENED, case.case_id, case.model_dump(mode="json"))
    vault.append(VaultEventType.EVIDENCE_FIXED, case.case_id, {
        "facts": [f.model_dump(mode="json") for f in bundle.facts],
    })
    vault.append(VaultEventType.DECISION, case.case_id, {
        "verdict": "ESCALATE", "policy_id": decision.policy_id,
    })
    return case.case_id


async def test_human_approval_executes_on_the_right_target():
    vault, engine = VaultStore(), GovernorEngine(policies_dir=str(POLICIES_DIR))
    data = block() | {"auth_log": {"failed_attempts": 1}}
    case_id = await _escalated(vault, engine, "iam.block_account", data)
    result = await approvals.resolve(
        vault, engine, ExecutionEngine(dry_run=True), case_id, True, "soc_lead", "", b"k"
    )
    assert result["verdict"] == "ALLOW"
    executed = vault.get_by_case(case_id)[-1].payload
    assert executed["steps"][0]["output"]["account_id"] == "u_9"


async def test_unknown_intent_cannot_be_approved_but_can_be_rejected():
    vault, engine = VaultStore(), GovernorEngine(policies_dir=str(POLICIES_DIR))
    case_id = await _escalated(vault, engine, "db.drop_table", {})
    args = (vault, engine, ExecutionEngine(dry_run=True), case_id)
    assert "error" in await approvals.resolve(*args, True, "soc_lead", "", b"k")
    assert (await approvals.resolve(*args, False, "soc_lead", "", b"k"))["verdict"] == "DENY"
