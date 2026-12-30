"""Agent Card: declared purpose against permitted scope, observed reach and used intents."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

import pytest
import yaml

from marshall_x.discovery.__main__ import main
from marshall_x.discovery.card import (
    AgentCard,
    Severity,
    card_hash,
    check_card,
    check_cards,
    load_cards,
    parse_permitted,
    used_intents,
)
from marshall_x.discovery.inventory import build_inventory
from marshall_x.discovery.models import Agent, Category, Inventory, Trait
from marshall_x.models import VaultEntry, VaultEventType
from marshall_x.vault.store import VaultStore

CARD = {
    "id": "claims-bot", "name": "Claims assistant", "owner": "claims-team",
    "purpose": "Triage incoming claims", "identities": ["svc-claims"],
    "declared": {"intents": ["claims.triage"], "providers": ["openai"], "hosts": ["app01"], "broad_access": False},
}


def _card(**over) -> AgentCard:
    data = json.loads(json.dumps(CARD))
    for k, v in over.items():
        if k in data["declared"]:
            data["declared"][k] = v
        else:
            data[k] = v
    return AgentCard.model_validate(data)


def _agent(**over) -> Agent:
    base = {"name": "svc-claims", "category": Category.LIKELY_AGENT, "confidence": 0.8,
                "identities": ["svc-claims", "/opt/bot/main.py on app01"], "sources": ["endpoint", "proxy_log"],
                "reasons": ["x"], "providers": ["openai"]}
    base.update(over)
    return Agent(**base)


def _kinds(check) -> set[str]:
    return {m.kind for m in check.mismatches}


def test_agent_that_matches_its_card_has_no_mismatch():
    check = check_card(_card(), _agent(), ["claims.triage"], Counter({"claims.triage": 4}))
    assert check.mismatches == [] and check.worst is None
    assert check.observed_hosts == ["app01"] and check.used == {"claims.triage": 4}


def test_intents_used_outside_the_purpose_are_drift():
    check = check_card(_card(), _agent(), ["claims.triage", "payment.authorize"],
                       Counter({"claims.triage": 4, "payment.authorize": 1}))
    assert check.worst == Severity.HIGH
    assert {"used_beyond_card", "permitted_beyond_card"} <= _kinds(check)
    assert "payment.authorize (1x)" in next(m.detail for m in check.mismatches if m.kind == "used_beyond_card")


def test_gateway_that_allows_anything_is_a_high_risk():
    for permitted in (["*"], []):
        check = check_card(_card(), _agent(), permitted, None)
        assert "permitted_any_intent" in _kinds(check) and check.worst == Severity.HIGH


def test_observed_reach_beyond_the_card():
    agent = _agent(providers=["openai", "deepseek"], traits=[Trait.BROAD_ACCESS],
                   identities=["svc-claims", "/opt/bot/main.py on db07"])
    kinds = _kinds(check_card(_card(), agent, None, None))
    assert {"undeclared_provider", "undeclared_host", "undeclared_broad_access"} <= kinds
    assert "undeclared_broad_access" not in _kinds(check_card(_card(broad_access=True), agent, None, None))


def test_card_without_owner_or_intents_is_flagged():
    kinds = _kinds(check_card(_card(owner="", intents=[]), _agent(), None, None))
    assert {"no_owner", "no_declared_intents"} <= kinds


def test_card_hash_changes_with_the_declaration():
    assert card_hash(_card()) == card_hash(_card())
    assert card_hash(_card()) != card_hash(_card(intents=["claims.triage", "claims.close"]))


def test_report_links_cards_to_inventory_and_lists_strays():
    inv = Inventory(agents=[_agent(), _agent(name="shadow-bot", identities=["shadow-bot"])])
    report = check_cards([_card(), _card(id="ghost", name="Ghost", identities=["ghost"])], inv,
                         permitted={"claims-bot": ["claims.triage"]},
                         used={"claims-bot": Counter({"claims.triage": 1}), "rogue": Counter({"x": 1})})
    by_id = {c.card_id: c for c in report.checks}
    assert by_id["claims-bot"].matched_agent == "svc-claims"
    assert "not_seen" in _kinds(by_id["ghost"])
    # Not in the gateway allowlist means any intent is allowed.
    assert "permitted_any_intent" in _kinds(by_id["ghost"])
    assert report.agents_without_card == ["shadow-bot"]
    assert any("rogue" in w for w in report.warnings)
    assert report.checks[0].card_id == "ghost"  # worst first


def test_a_card_matching_two_agents_is_not_compared():
    inv = Inventory(agents=[_agent(), _agent(name="other", identities=["svc-claims"])])
    report = check_cards([_card()], inv)
    assert report.checks[0].matched_agent == "" and "matches 2 agents" in report.warnings[0]


def test_used_intents_come_from_case_opened_only():
    entries = [
        VaultEntry(event_type=VaultEventType.CASE_OPENED, case_id="c1", payload={"agent_id": "a", "intent": "x"}),
        VaultEntry(event_type=VaultEventType.CASE_OPENED, case_id="c2", payload={"agent_id": "a", "intent": "x"}),
        VaultEntry(event_type=VaultEventType.CASE_OPENED, case_id="c3", payload={"intent": "y"}),
        VaultEntry(event_type=VaultEventType.EVIDENCE_FIXED, case_id="c1", payload={"agent_id": "a", "intent": "z"}),
    ]
    assert used_intents(entries) == {"a": Counter({"x": 2})}


def test_permitted_parses_the_gateway_format():
    assert parse_permitted("a:x|y, b:*,bad, :z") == {"a": ["x", "y"], "b": ["*"]}


def test_bad_card_files_are_refused(tmp_path):
    path = tmp_path / "cards.yaml"
    path.write_text(yaml.safe_dump({"cards": [CARD, CARD]}), encoding="utf-8")
    with pytest.raises(ValueError, match="used twice"):
        load_cards(path)
    path.write_text(yaml.safe_dump({"cards": [{**CARD, "scopes": ["all"]}]}), encoding="utf-8")
    with pytest.raises(ValueError):
        load_cards(path)  # an unknown field would silently declare nothing


def _write_cards(tmp_path: Path) -> Path:
    path = tmp_path / "cards.yaml"
    path.write_text(yaml.safe_dump({"agent_cards": 1, "cards": [CARD]}), encoding="utf-8")
    return path


def test_cli_reads_the_vault_without_writing_to_it(tmp_path, capsys):
    vault_path = tmp_path / "vault.db"
    store = VaultStore(str(vault_path))
    store.append(VaultEventType.CASE_OPENED, "c1", {"agent_id": "claims-bot", "intent": "payment.authorize"})
    store._conn.close()
    before = (vault_path.read_bytes(), Path(str(vault_path) + ".checkpoint").read_bytes())
    proxy = tmp_path / "proxy.jsonl"
    proxy.write_text(json.dumps({"timestamp": "2026-12-03T10:00:00Z", "user": "svc-claims",
                                 "url": "https://api.openai.com/v1/x", "user_agent": "OpenAI/Python 1"}) + "\n")
    out_json = tmp_path / "cards.json"
    code = main(["--proxy-log", str(proxy), "--cards", str(_write_cards(tmp_path)), "--vault", str(vault_path),
                 "--permitted-intents", "claims-bot:claims.triage", "--cards-json", str(out_json)])
    assert code == 0
    out = capsys.readouterr().out
    assert "Agent cards" in out and "payment.authorize (1x)" in out
    assert json.loads(out_json.read_text())["checks"][0]["matched_agent"] == "svc-claims"
    assert (vault_path.read_bytes(), Path(str(vault_path) + ".checkpoint").read_bytes()) == before


def test_cli_cards_alone_and_missing_vault(tmp_path, capsys):
    cards = _write_cards(tmp_path)
    assert main(["--cards", str(cards)]) == 0
    assert "not seen" not in capsys.readouterr().out  # nothing was searched, so nothing is missing
    assert main(["--cards", str(cards), "--vault", str(tmp_path / "nope.db")]) == 2
    assert not (tmp_path / "nope.db").exists()


def test_card_matches_an_inventory_built_from_logs(tmp_path):
    proxy = tmp_path / "proxy.jsonl"
    proxy.write_text(json.dumps({"timestamp": "2026-12-03T10:00:00Z", "user": "SVC-Claims",
                                 "url": "https://api.deepseek.com/v1/x", "user_agent": "OpenAI/Python 1"}) + "\n")
    report = check_cards([_card()], build_inventory(proxy_logs=[proxy]))
    assert "undeclared_provider" in _kinds(report.checks[0])
