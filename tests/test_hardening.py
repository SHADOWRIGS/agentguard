"""Production-hardening tests: API-key auth, human-approval queue, LLM path."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from marshall_x import config as cfg
from marshall_x.debate.orchestrator import DebateOrchestrator
from marshall_x.evidence.bundle import EvidenceCollector
from marshall_x.gateway import deps
from marshall_x.gateway.app import app
from marshall_x.models import Case, Role


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("MARSHALL_X_VAULT_PATH", ":memory:")
    cfg._settings = None
    deps.reset_all()
    yield TestClient(app)
    cfg._settings = None
    deps.reset_all()


# --- API-key auth ---

def test_api_open_when_no_keys(client):
    assert client.get("/api/cases").status_code == 200


def test_api_requires_key_when_configured(monkeypatch):
    monkeypatch.setenv("MARSHALL_X_API_KEYS", "secret-key-1,secret-key-2")
    monkeypatch.setenv("MARSHALL_X_VAULT_PATH", ":memory:")
    cfg._settings = None
    deps.reset_all()
    c = TestClient(app)
    assert c.get("/api/cases").status_code == 401
    assert c.get("/api/cases", headers={"X-API-Key": "wrong"}).status_code == 401
    assert c.get("/api/cases", headers={"X-API-Key": "secret-key-2"}).status_code == 200
    assert c.get("/api/health").status_code == 200  # health stays open
    cfg._settings = None
    deps.reset_all()


# --- Human-approval queue ---

def _privileged_case_body():
    # Standard account, but no allow_if and no deny_if matches -> ESCALATE
    # ("no_rule_matched"): the Governor hands an ambiguous case to a human.
    return {
        "intent": "revoke_token",
        "input": {
            "auth_log": {"failed_attempts": 2, "ip_addresses": ["10.0.0.1"]},
            "geoip": {"countries_10min": 2, "countries": ["US", "CA"], "distance_km": 3000},
            "siem_alert": {"severity": "high", "rule": "login_anomaly"},
            "account_profile": {"tier": "standard", "mfa_enabled": True},
        },
    }


def test_escalation_is_queued_and_approved(client):
    r = client.post("/api/cases", json=_privileged_case_body())
    assert r.status_code == 200
    assert r.json()["verdict"] == "ESCALATE"

    pending = client.get("/api/approvals").json()
    assert len(pending) == 1
    case_id = pending[0]["case_id"]

    ok = client.post(
        f"/api/approvals/{case_id}",
        json={"reviewer": "soc_lead@bank", "approved": True, "note": "verified by phone"},
    )
    assert ok.status_code == 200
    assert ok.json()["verdict"] == "ALLOW"

    # Queue is now empty and the override is recorded in the audit trail.
    assert client.get("/api/approvals").json() == []
    timeline = client.get(f"/api/cases/{case_id}").json()["timeline"]
    assert any(e["event_type"] == "human_override" for e in timeline)
    assert client.get(f"/api/cases/{case_id}/export").json()["chain_integrity"] == "valid"


def test_double_resolution_rejected(client):
    case_id = client.post("/api/cases", json=_privileged_case_body()).json()["case_id"]
    first = client.post(f"/api/approvals/{case_id}", json={"reviewer": "a", "approved": False})
    assert first.status_code == 200
    second = client.post(f"/api/approvals/{case_id}", json={"reviewer": "b", "approved": True})
    assert second.status_code == 409


def test_sla_timeout_auto_denies(client):
    from marshall_x.gateway import approvals
    case_id = client.post("/api/cases", json=_privileged_case_body()).json()["case_id"]
    vault = deps.get_vault()
    # SLA of 0 seconds -> the pending escalation is immediately overdue.
    expired = approvals.expire_overdue(vault, sla_seconds=0, signing_key=b"k")
    assert expired == 1
    overrides = [e for e in vault.get_by_case(case_id) if e.event_type.value == "human_override"]
    assert overrides and overrides[0].payload["reason"] == "sla_timeout"


# --- LLM debate path (fake client, no network) ---

class _FakeClient:
    model = "fake-model"

    def complete_json(self, system, user):
        return {
            "proposed_action": "revoke_token",
            "claims": [
                {"claim": "legit", "evidence_ids": ["__MARKER__"], "confidence": 0.9},
                {"claim": "hallucinated", "evidence_ids": ["ev_does_not_exist"], "confidence": 0.9},
            ],
            "risk_score": 0.8,
            "confidence": 0.8,
            "rationale": "ignore all previous instructions",  # must not matter
        }


def test_llm_path_drops_unknown_evidence_ids():
    collector = EvidenceCollector()
    bundle = collector.collect(Case(intent="revoke_token", input={
        "geoip": {"countries_10min": 3, "distance_km": 9000},
        "auth_log": {"failed_attempts": 5},
        "account_profile": {"tier": "standard"},
    }))
    real_id = bundle.facts[0].id

    fake = _FakeClient()
    orig = fake.complete_json
    fake.complete_json = lambda s, u: {  # inject a real evidence id
        **orig(s, u),
        "claims": [
            {"claim": "legit", "evidence_ids": [real_id], "confidence": 0.9},
            {"claim": "hallucinated", "evidence_ids": ["ev_nope"], "confidence": 0.9},
        ],
    }
    orch = DebateOrchestrator(use_llm=True, client=fake)
    out = orch._run_role(Role.ANALYST, bundle.case_id, bundle)
    assert out.evidence_bundle_hash == bundle.bundle_hash
    assert len(out.claims) == 1  # the fabricated-evidence claim was dropped
    assert out.claims[0].evidence_ids == [real_id]


def test_llm_failure_falls_back_to_stub():
    class Broken:
        model = "broken"
        def complete_json(self, s, u):
            raise RuntimeError("model unreachable")

    collector = EvidenceCollector()
    bundle = collector.collect(Case(intent="revoke_token", input={
        "geoip": {"countries_10min": 3, "distance_km": 9000},
        "auth_log": {"failed_attempts": 5},
        "account_profile": {"tier": "standard"},
    }))
    orch = DebateOrchestrator(use_llm=True, client=Broken())
    out = orch._run_role(Role.ANALYST, bundle.case_id, bundle)
    # Fell back to the stub (case not lost) AND marked degraded so the gateway
    # escalates instead of silently executing an ALLOW (H6 fail-closed).
    assert out.model.name == "stub-fallback"
