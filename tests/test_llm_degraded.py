"""H6 / audit 1.6: when a live model is configured but unavailable, a debate role
falls back to the stub. That degradation is marked, and the gateway escalates an
ALLOW built on a degraded debate instead of silently executing (fail-closed)."""

from __future__ import annotations

import asyncio

import pytest
from fastapi.testclient import TestClient

from marshall_x import config as cfg
from marshall_x.debate.orchestrator import DebateOrchestrator, debate_degraded
from marshall_x.gateway import deps
from marshall_x.gateway.app import app
from marshall_x.models import Case, EvidenceBundle, Fact


class _BoomClient:
    model = "unreachable-model"

    def complete_json(self, system, user):
        raise RuntimeError("model down")


def _a1_case() -> dict:
    # POL-IAM-007 A1: impossible travel (3 countries) + 7 failed attempts, long
    # distance so D2 (benign travel) does not fire -> ALLOW on a healthy debate.
    return {
        "intent": "revoke_token",
        "input": {
            "user_id": "u1", "token_id": "t1",
            "auth_log": {"failed_attempts": 7},
            "geoip": {"countries_10min": 3, "distance_km": 9000},
            "account_profile": {"tier": "standard"},
        },
    }


def test_degradation_marked_on_llm_failure():
    orch = DebateOrchestrator(use_llm=True, client=_BoomClient())
    bundle = EvidenceBundle(case_id="c", facts=[
        Fact(type="geoip", value={"distance_km": 9000, "countries_10min": 3}, provenance="case_input"),
    ])
    outputs = asyncio.run(orch.run(Case(intent="revoke_token", input={}), bundle))
    assert debate_degraded(outputs)


def test_stub_mode_is_not_degraded():
    orch = DebateOrchestrator(use_llm=False)
    bundle = EvidenceBundle(case_id="c", facts=[
        Fact(type="geoip", value={"distance_km": 9000, "countries_10min": 3}, provenance="case_input"),
    ])
    outputs = asyncio.run(orch.run(Case(intent="revoke_token", input={}), bundle))
    assert not debate_degraded(outputs)


@pytest.fixture
def _reset():
    yield
    cfg._settings = None
    deps.reset_all()


def test_gateway_escalates_allow_on_degraded_debate(monkeypatch, _reset):
    monkeypatch.setenv("MARSHALL_X_VAULT_PATH", ":memory:")
    cfg._settings = None
    deps.reset_all()
    # Force the debate dependency to a live-model orchestrator whose model is down.
    deps._debate = DebateOrchestrator(use_llm=True, client=_BoomClient())
    r = TestClient(app).post("/api/cases", json=_a1_case())
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["verdict"] == "ESCALATE"
    assert body["matched_rule"] == "llm_unavailable"
