"""Per-agent activity, behaviour drift and the policies view behind the console."""

import asyncio

from fastapi.testclient import TestClient

from marshall_x.gateway import app as gateway
from marshall_x.gateway import deps

ALLOW = {"user_id": "u1", "auth_log": {"failed_attempts": 7}, "geoip": {"countries_10min": 4, "distance_km": 9000},
         "siem_alert": {"severity": "high"}, "account_profile": {"tier": "standard"}}


def _run(intent, data, agent):
    # A private loop: asyncio.run() would leave no current loop for later tests.
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(gateway._process_case(intent, data, tenant_id="default", agent_id=agent))
    finally:
        loop.close()


def test_drift_needs_enough_history():
    assert gateway._drift([{"intent": "a", "tools": [], "verdict": "ALLOW"}] * 10) == []


def test_drift_flags_new_intent_new_tool_and_more_stops():
    before = [{"intent": "revoke_token", "tools": ["okta.revoke"], "verdict": "ALLOW"}] * 30
    recent = [{"intent": "export_data", "tools": ["s3.copy"], "verdict": "DENY"}] * 20
    kinds = {d["kind"]: d for d in gateway._drift(before + recent)}
    assert kinds["new_intent"]["items"] == ["export_data"]
    assert kinds["new_tool"]["items"] == ["s3.copy"]
    assert kinds["stop_rate_up"]["before"] == 0 and kinds["stop_rate_up"]["now"] == 1


def test_steady_agent_shows_no_drift():
    same = [{"intent": "revoke_token", "tools": ["okta.revoke"], "verdict": "ALLOW"}] * 50
    assert gateway._drift(same) == []


def test_activity_and_policies_through_the_api():
    deps.reset_all()
    try:
        for _ in range(20):
            _run("revoke_token", ALLOW, "iam-responder")
        for _ in range(20):
            _run("export_data", {"rows": 10}, "iam-responder")
        _run("revoke_token", ALLOW, "other-bot")
        client = TestClient(gateway.app)
        agents = {a["agent_id"]: a for a in client.get("/api/activity").json()}
        bot = agents["iam-responder"]
        assert bot["cases"] == 40 and bot["allowed"] >= 20
        assert {d["kind"] for d in bot["drift"]} >= {"new_intent", "stop_rate_up"}
        assert agents["other-bot"]["drift"] == []
        policies = {p["policy_id"]: p for p in client.get("/api/policies").json()}
        iam = policies["POL-IAM-007"]
        assert iam["mode"] == "enforce"
        assert next(r for r in iam["rules"] if r["id"] == "A1")["decided"] == 21
    finally:
        deps.reset_all()


def test_new_routes_need_a_key(monkeypatch):
    from marshall_x.config import Settings
    from marshall_x.gateway import auth
    value = Settings(api_keys=("k1",))
    monkeypatch.setattr(auth, "get_settings", lambda: value)
    monkeypatch.setattr(gateway, "get_settings", lambda: value)
    deps.reset_all()
    client = TestClient(gateway.app)
    for path in ("/api/activity", "/api/policies"):
        assert client.get(path).status_code == 401
    deps.reset_all()
