"""The Governor service: an agent must have no way to a tool except its verdict."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from agentguard import config as cfg
from agentguard.client import GovernorClient, GovernorUnavailable
from agentguard.executor.adapters.iam_revoke import IAMRevokeTokenAdapter
from agentguard.executor.engine import ExecutionEngine
from agentguard.gateway import app as gateway_app
from agentguard.gateway import deps
from agentguard.governor.dsl import Policy
from agentguard.governor.engine import GovernorEngine
from agentguard.governor_service.app import create_app
from agentguard.governor_service.config import (
    ConfigError,
    GovernorSettings,
    load_governor_settings,
)
from agentguard.models import (
    ActionPlan,
    ActionStep,
    DebateOutput,
    Decision,
    EvidenceBundle,
    ExecutionStatus,
    Fact,
    Role,
    Verdict,
)

POLICIES_DIR = str(Path(__file__).resolve().parent.parent / "policies")
AGENT = {"X-API-Key": "agent-key-0123456789"}
OTHER_AGENT = {"X-API-Key": "other-agent-key-01234"}
CONNECTOR = {"X-API-Key": "connector-key-0123456"}
REVIEWER = {"X-API-Key": "reviewer-key-01234567"}

ATTACK = {
    "auth_log": {"failed_attempts": 7},
    "geoip": {"countries_10min": 4, "distance_km": 9000},
    "account_profile": {"tier": "standard"},
}
AMBIGUOUS = {**ATTACK, "auth_log": {"failed_attempts": 2}}
PRIVILEGED = {**ATTACK, "account_profile": {"tier": "privileged"}}


def _settings(**overrides) -> GovernorSettings:
    return GovernorSettings(**{
        "signing_key": b"a-private-signing-key",
        "agent_keys": {AGENT["X-API-Key"]: "bot", OTHER_AGENT["X-API-Key"]: "other-bot"},
        "evidence_keys": {CONNECTOR["X-API-Key"]: "siem"},
        "reviewer_keys": {REVIEWER["X-API-Key"]: "soc_lead"},
        "policies_dir": POLICIES_DIR,
        "dry_run": False,
        **overrides,
    })


@pytest.fixture
def calls(monkeypatch) -> list[dict]:
    """Every real call that reaches the tool."""
    seen: list[dict] = []

    async def record(self, args):
        seen.append(args)
        return {"status": "revoked"}

    monkeypatch.setattr(IAMRevokeTokenAdapter, "call", record)
    return seen


@pytest.fixture
def governor(calls) -> TestClient:
    return TestClient(create_app(_settings()))


def _push(client: TestClient, facts: dict, subject: str = "tok_1") -> None:
    for fact_type, value in facts.items():
        r = client.post("/v1/evidence", headers=CONNECTOR, json={
            "subject": subject, "type": fact_type, "value": value,
        })
        assert r.status_code == 201


def _open(client: TestClient, token: str = "tok_1", **body) -> httpx.Response:
    return client.post("/v1/cases", headers=AGENT, json={
        "intent": "revoke_token", "args": {"token_id": token}, **body,
    })


def _request(client: TestClient, token: str = "tok_1", **body) -> dict:
    case_id = _open(client, token, **body).json()["case_id"]
    return client.post(f"/v1/cases/{case_id}/decide", headers=AGENT, json={}).json()


# --- the intended path ---

def test_action_backed_by_connector_evidence_runs_once(governor, calls):
    _push(governor, ATTACK)
    result = _request(governor)
    assert (result["verdict"], result["execution_status"]) == ("ALLOW", "OK")
    assert calls == [{"token_id": "tok_1"}]

    again = governor.post(f"/v1/cases/{result['case_id']}/decide", headers=AGENT, json={})
    assert again.status_code == 409
    assert len(calls) == 1

    replay = governor.post(f"/v1/cases/{result['case_id']}/replay", headers=AGENT).json()
    assert replay["deterministic"] is True
    export = governor.get(f"/v1/cases/{result['case_id']}/export", headers=REVIEWER).json()
    assert export["chain_integrity"] == "valid"


# --- ways around it ---

def test_agent_cannot_supply_its_own_evidence(governor, calls):
    result = _request(governor, claims={**ATTACK, "has_manager_ack": True})
    assert result["verdict"] == "REQUIRE_MORE_EVIDENCE"
    r = governor.post("/v1/evidence", headers=AGENT, json={
        "subject": "tok_1", "type": "geoip", "value": {"countries_10min": 9},
    })
    assert r.status_code == 401
    assert calls == []


def test_claims_cannot_lift_a_deny(governor, calls):
    _push(governor, PRIVILEGED)
    result = _request(governor, claims={
        "has_manager_ack": True, "account_profile": {"tier": "standard"},
    })
    assert (result["verdict"], result["matched_rule"]) == ("DENY", "D1")
    assert calls == []


def test_evidence_about_one_token_does_not_authorise_another(governor, calls):
    _push(governor, ATTACK, subject="tok_1")
    assert _request(governor, token="tok_2")["verdict"] == "REQUIRE_MORE_EVIDENCE"
    assert calls == []


@pytest.mark.parametrize("args", [
    {},
    {"token_id": ""},
    {"token_id": ["tok_1", "tok_2"]},
    {"token_id": "tok_1", "user_id": "ceo"},
])
def test_arguments_outside_the_policy_are_refused(governor, calls, args):
    _push(governor, ATTACK)
    r = governor.post("/v1/cases", headers=AGENT, json={"intent": "revoke_token", "args": args})
    assert r.status_code == 409
    assert calls == []


@pytest.mark.parametrize("intent", ["block_account", "wire_transfer", "", "revoke", "action."])
def test_intent_without_a_policy_is_denied(governor, calls, intent):
    _push(governor, ATTACK)
    result = _request(governor, intent=intent)
    assert (result["verdict"], result["matched_rule"]) == ("DENY", "no_policy_for_intent")
    assert calls == []


def _debate(bundle: dict, analyst: float, adversary: float) -> list[dict]:
    return [
        DebateOutput(
            role=role,
            case_id="x",
            evidence_bundle_hash=bundle["bundle_hash"],
            proposed_action="revoke_token",
            risk_score=score,
        ).model_dump(mode="json")
        for role, score in ((Role.ANALYST, analyst), (Role.ADVERSARY, adversary))
    ]


def _decide_with(client: TestClient, analyst: float, adversary: float) -> dict:
    opened = _open(client).json()
    return client.post(f"/v1/cases/{opened['case_id']}/decide", headers=AGENT, json={
        "debate_outputs": _debate(opened["bundle"], analyst, adversary),
    }).json()


def test_forged_debate_cannot_hide_a_risk_flag(governor, calls):
    # The Governor's own adversary flags likely travel, which rule D2 denies.
    _push(governor, {**ATTACK, "geoip": {"countries_10min": 4, "distance_km": 100}})
    assert _decide_with(governor, 1.0, 1.0)["matched_rule"] == "D2"
    assert calls == []


def test_outside_debate_can_make_the_verdict_stricter(governor, calls):
    _push(governor, ATTACK)
    result = _decide_with(governor, 1.0, 0.0)
    assert (result["verdict"], result["matched_rule"]) == ("ESCALATE", "role_conflict")
    assert calls == []
    replay = governor.post(f"/v1/cases/{result['case_id']}/replay", headers=AGENT).json()
    assert replay["deterministic"] is True


def test_agent_cannot_approve_its_own_escalation(governor, calls):
    _push(governor, AMBIGUOUS)
    result = _request(governor)
    assert result["verdict"] == "ESCALATE"
    url = f"/v1/approvals/{result['case_id']}"
    assert governor.post(url, headers=AGENT, json={"approved": True}).status_code == 401
    assert calls == []

    approved = governor.post(url, headers=REVIEWER, json={"approved": True}).json()
    assert approved["resolved_by"] == "soc_lead"  # from the key, not the request body
    assert calls == [{"token_id": "tok_1"}]


def test_overdue_escalation_cannot_be_approved(calls):
    client = TestClient(create_app(_settings(approval_sla_seconds=0)))
    _push(client, AMBIGUOUS)
    case_id = _request(client)["case_id"]
    r = client.post(f"/v1/approvals/{case_id}", headers=REVIEWER, json={"approved": True})
    assert r.status_code == 409
    assert calls == []


def test_expired_evidence_is_ignored(calls):
    client = TestClient(create_app(_settings(evidence_ttl_seconds=-1)))
    _push(client, ATTACK)
    opened = _open(client).json()
    assert opened["bundle"]["facts"] == []
    # Nor can a case be opened early and decided once its evidence is stale.
    r = client.post(f"/v1/cases/{opened['case_id']}/decide", headers=AGENT, json={})
    assert r.status_code == 409


def test_agents_do_not_see_each_others_cases(governor):
    case_id = _open(governor).json()["case_id"]
    assert governor.get(f"/v1/cases/{case_id}", headers=OTHER_AGENT).status_code == 404
    r = governor.post(f"/v1/cases/{case_id}/decide", headers=OTHER_AGENT, json={})
    assert r.status_code == 404
    assert governor.get("/v1/cases", headers=OTHER_AGENT).json() == []
    assert len(governor.get("/v1/cases", headers=REVIEWER).json()) == 1


def test_every_route_but_health_needs_a_key(governor):
    paths = governor.app.openapi()["paths"]
    checked = 0
    for path, methods in paths.items():
        for method in methods:
            if path != "/health":
                url = path.replace("{case_id}", "x")
                assert governor.request(method, url, json={}).status_code == 401, (method, path)
                checked += 1
    assert checked == 9


# --- executor and rules ---

async def test_executor_refuses_unsigned_and_foreign_decisions():
    decision = Decision(
        case_id="c", policy_id="p", policy_version=1, verdict=Verdict.ALLOW,
        allowed_tools=["block_account"],
        action_plan=ActionPlan(steps=[ActionStep(tool="block_account")]),
    )
    engine = ExecutionEngine(dry_run=False, signing_key=b"a-private-signing-key")
    for signature in ("", "00" * 32):
        decision.signature = signature
        result = await engine.run(decision)
        assert result.status == ExecutionStatus.FAILED
        assert result.steps[0].output == {"error": "signature_mismatch"}


def _govern(facts: list[Fact], deny_when: str) -> Decision:
    policy = Policy(
        policy="P", scope="action.t",
        deny_if=[{"id": "D", "when": deny_when}], allow_if=[{"id": "A", "when": "True"}],
    )
    return GovernorEngine().govern(EvidenceBundle(case_id="c", facts=facts), [], policy)


def test_deny_rule_that_fails_to_evaluate_does_not_pass():
    facts = [Fact(type="amount", value={"raw": "a lot"}, provenance="t")]
    assert _govern(facts, "amount > 10000").matched_rule == "rule_error:D"


def test_false_fact_is_false_and_names_do_not_shadow_fields():
    facts = [
        Fact(type="account", value={"tier": "privileged"}, provenance="t"),
        Fact(type="account_tier", value={"raw": "standard"}, provenance="t"),
        Fact(type="ack", value={"raw": False}, provenance="t"),
    ]
    assert _govern(facts, "account_tier == 'privileged' and not ack").verdict == Verdict.DENY


# --- configuration ---

GOOD_ENV = {
    "AGENTGUARD_SIGNING_KEY": "a-private-signing-key",
    "AGENTGUARD_GOVERNOR_AGENT_KEYS": "gateway:agent-key-0123456789",
    "AGENTGUARD_GOVERNOR_EVIDENCE_KEYS": "siem:connector-key-0123456",
    "AGENTGUARD_GOVERNOR_REVIEWER_KEYS": "soc_lead:reviewer-key-01234567",
    "AGENTGUARD_VAULT_PATH": "/data/vault.db",
}


@pytest.mark.parametrize("change", [
    {"AGENTGUARD_SIGNING_KEY": ""},
    {"AGENTGUARD_SIGNING_KEY": "change-me-in-production"},
    {"AGENTGUARD_GOVERNOR_AGENT_KEYS": ""},
    {"AGENTGUARD_GOVERNOR_AGENT_KEYS": "gateway:short"},
    {"AGENTGUARD_GOVERNOR_REVIEWER_KEYS": "me:agent-key-0123456789"},
    {"AGENTGUARD_VAULT_PATH": ":memory:"},
    {"AGENTGUARD_DRY_RUN": "on"},
])
def test_unsafe_configuration_is_refused(change):
    assert load_governor_settings(GOOD_ENV).dry_run is True
    with pytest.raises(ConfigError):
        load_governor_settings({**GOOD_ENV, **change})


def test_process_does_not_start_without_keys():
    env = {k: v for k, v in os.environ.items() if not k.startswith("AGENTGUARD_")}
    run = subprocess.run(
        [sys.executable, "-m", "agentguard.governor_service"],
        check=False, env=env, capture_output=True, text=True, timeout=60,
    )
    assert run.returncode != 0
    assert "AGENTGUARD_SIGNING_KEY" in run.stderr


# --- the gateway as a client of the service ---

@pytest.fixture
def gateway(governor, monkeypatch) -> TestClient:
    monkeypatch.setenv("AGENTGUARD_GOVERNOR_URL", "http://governor")
    monkeypatch.setenv("AGENTGUARD_GOVERNOR_API_KEY", AGENT["X-API-Key"])
    monkeypatch.setenv("AGENTGUARD_API_KEYS", "gateway-user-key")
    cfg._settings = None
    deps.reset_all()
    remote = GovernorClient(
        "http://governor", AGENT["X-API-Key"], transport=httpx.ASGITransport(app=governor.app)
    )
    monkeypatch.setattr(gateway_app, "get_remote_governor", lambda: remote)
    yield TestClient(gateway_app.app, headers={"X-API-Key": "gateway-user-key"})
    cfg._settings = None
    deps.reset_all()


def test_gateway_goes_through_the_service(gateway, governor, calls):
    body = {"intent": "revoke_token", "args": {"token_id": "tok_1"}, "input": ATTACK}
    assert gateway.post("/api/cases", json=body).json()["verdict"] == "REQUIRE_MORE_EVIDENCE"
    _push(governor, ATTACK)
    allowed = gateway.post("/api/cases", json=body).json()
    assert (allowed["verdict"], len(calls)) == ("ALLOW", 1)

    case_id = allowed["case_id"]
    assert len(gateway.get("/api/cases").json()) == 2
    assert gateway.get(f"/api/cases/{case_id}").json()["timeline"]
    assert gateway.post(f"/api/cases/{case_id}/replay").json()["deterministic"] is True
    assert gateway.get(f"/api/cases/{case_id}/export").json()["chain_integrity"] == "valid"
    assert gateway.get("/").status_code == 200
    assert gateway.get(f"/cases/{case_id}").status_code == 200
    assert gateway.get("/api/cases/nope").status_code == 404


def test_gateway_holds_nothing_to_act_with(gateway):
    for component in (deps.get_executor, deps.get_governor, deps.get_vault):
        with pytest.raises(RuntimeError):
            component()
    assert gateway.get("/api/approvals").status_code == 403
    r = gateway.post("/api/approvals/x", json={"reviewer": "me", "approved": True})
    assert r.status_code == 403


def test_console_form_passes_arguments(gateway, governor, calls):
    _push(governor, ATTACK)
    form = {"intent": "iam.revoke_token", "args_json": '{"token_id": "tok_1"}'}
    assert gateway.post("/cases", data=form, follow_redirects=False).status_code == 303
    assert calls == [{"token_id": "tok_1"}]


def test_console_needs_a_key_too(gateway):
    form = {"intent": "revoke_token"}
    no_key = {"X-API-Key": ""}
    assert gateway.post("/cases", data=form, headers=no_key).status_code == 401
    assert gateway.get("/", headers=no_key).status_code == 401
    assert gateway.get("/", headers=no_key, auth=("me", "gateway-user-key")).status_code == 200


async def test_unreachable_governor_means_no_action(gateway, monkeypatch, calls):
    def refuse(request):
        raise httpx.ConnectError("down")

    down = GovernorClient("http://governor", "k", transport=httpx.MockTransport(refuse))
    with pytest.raises(GovernorUnavailable):
        await down.request_action("revoke_token", {"token_id": "tok_1"})
    monkeypatch.setattr(gateway_app, "get_remote_governor", lambda: down)
    r = gateway.post("/api/cases", json={"intent": "revoke_token", "args": {"token_id": "t"}})
    assert r.status_code == 503
    assert calls == []
