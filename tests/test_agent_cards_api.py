"""Agent passport in the console: GET /api/agent-cards compares each owner's card with
what the gateway permits and what the agent actually asked for in the vault.

Real code: gateway app, card checker, vault (SQLite :memory: via deps), pipeline in dry-run.
"""

import asyncio
import dataclasses

import pytest
from fastapi.testclient import TestClient

from marshall_x.config import Settings
from marshall_x.gateway import app as gateway
from marshall_x.gateway import auth, deps

CARDS = """
cards:
  - id: pay-bot
    name: Payments bot
    owner: payments-team
    purpose: Pays approved supplier invoices
    declared:
      intents: [payment.authorize]
"""
ALLOW = {"user_id": "u1", "auth_log": {"failed_attempts": 7}, "geoip": {"countries_10min": 4, "distance_km": 9000},
         "siem_alert": {"severity": "high"}, "account_profile": {"tier": "standard"}}


def _run(intent, data, agent):
    loop = asyncio.new_event_loop()  # asyncio.run() would leave no current loop for later tests
    try:
        return loop.run_until_complete(gateway._process_case(intent, data, tenant_id="default", agent_id=agent))
    finally:
        loop.close()


@pytest.fixture
def use(monkeypatch, tmp_path):
    def configure(cards_text=None, **settings):
        if cards_text is not None:
            path = tmp_path / "cards.yaml"
            path.write_text(cards_text, encoding="utf-8")
            settings["agent_cards_path"] = str(path)
        value = dataclasses.replace(Settings(), **settings)
        monkeypatch.setattr(auth, "get_settings", lambda: value)
        monkeypatch.setattr(gateway, "get_settings", lambda: value)
        deps.reset_all()
        return TestClient(gateway.app)
    yield configure
    deps.reset_all()


def test_needs_a_key(use):
    client = use(CARDS, api_keys=("k1",))
    assert client.get("/api/agent-cards").status_code == 401


def test_not_configured_says_so(use):
    assert use().get("/api/agent-cards").json() == {"available": False}


def test_use_outside_the_card_is_a_high_mismatch(use):
    client = use(CARDS)
    _run("revoke_token", ALLOW, "pay-bot")  # pay-bot asks for something its card does not declare
    data = client.get("/api/agent-cards").json()
    assert data["available"] is True
    check = next(c for c in data["checks"] if c["card_id"] == "pay-bot")
    kinds = {m["kind"]: m["severity"] for m in check["mismatches"]}
    assert kinds.get("used_beyond_card") == "high"
    assert check["used"] == {"revoke_token": 1}


def test_agent_without_a_card_is_reported(use):
    client = use(CARDS)
    _run("revoke_token", ALLOW, "ghost-bot")
    warnings = client.get("/api/agent-cards").json()["warnings"]
    assert any("ghost-bot" in w for w in warnings)


def test_broken_card_file_fails_closed(use):
    client = use("cards: [ {id: 1, oops", )
    assert client.get("/api/agent-cards").status_code == 500


def test_tenant_scoped_key_does_not_see_company_cards(use):
    client = use(CARDS, api_keys=("k1",), tenant_keys={"k1": "t1"})
    assert client.get("/api/agent-cards", headers={"X-API-Key": "k1"}).json() == {"available": False}
