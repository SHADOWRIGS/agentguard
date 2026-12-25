"""Tests for the FastAPI gateway endpoints."""

from fastapi.testclient import TestClient

from agentguard.gateway.app import app

client = TestClient(app)


def test_health():
    resp = client.get("/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "ok"
    assert data["version"] == "0.1.0"


def test_create_case():
    resp = client.post(
        "/cases",
        json={
            "intent": "iam.revoke_token",
            "tenant_id": "test_bank",
            "input": {
                "user_id": "usr_42",
                "token_id": "tok_abc",
                "alert_severity": "critical",
                "alert_type": "impossible_travel",
                "source_ip": "1.2.3.4",
                "source_ips": ["1.2.3.4", "5.6.7.8"],
                "countries": ["DE", "US"],
                "countries_10min": 3,
                "distance_km": 8000,
                "failed_attempts": 7,
                "account_tier": "standard",
            },
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["case_id"].startswith("case_")
    assert data["verdict"] in ("ALLOW", "DENY", "ESCALATE", "REQUIRE_MORE_EVIDENCE")
    assert data["decision_id"] != ""


def test_get_case_404():
    resp = client.get("/cases/nonexistent_case")
    assert resp.status_code == 404


def test_replay_case_404():
    resp = client.get("/cases/nonexistent_case/replay")
    assert resp.status_code == 404


def test_export_case_404():
    resp = client.get("/cases/nonexistent_case/export")
    assert resp.status_code == 404


def test_create_then_get_case():
    resp = client.post(
        "/cases",
        json={
            "intent": "iam.revoke_token",
            "input": {
                "user_id": "usr_99",
                "token_id": "tok_xyz",
                "alert_severity": "critical",
                "countries_10min": 3,
                "distance_km": 8000,
                "failed_attempts": 7,
                "account_tier": "standard",
            },
        },
    )
    assert resp.status_code == 200
    case_id = resp.json()["case_id"]

    detail = client.get(f"/cases/{case_id}")
    assert detail.status_code == 200
    body = detail.json()
    assert body["case_id"] == case_id
    assert body["chain_valid"] is True
    assert len(body["entries"]) >= 4


def test_create_then_export_case():
    resp = client.post(
        "/cases",
        json={
            "intent": "iam.revoke_token",
            "input": {
                "user_id": "usr_77",
                "token_id": "tok_777",
                "alert_severity": "critical",
                "countries_10min": 3,
                "distance_km": 8000,
                "failed_attempts": 7,
                "account_tier": "standard",
            },
        },
    )
    assert resp.status_code == 200
    case_id = resp.json()["case_id"]

    export = client.get(f"/cases/{case_id}/export")
    assert export.status_code == 200
    body = export.json()
    assert body["case_id"] == case_id
    assert body["chain_valid"] is True
    assert body["entry_count"] >= 4
