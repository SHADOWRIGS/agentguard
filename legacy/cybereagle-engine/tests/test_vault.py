"""Tests for the Evidence Vault."""

import json

from agentguard.models import VaultEventType
from agentguard.vault.anchor import AnchorService
from agentguard.vault.export import ExportService
from agentguard.vault.store import VaultStore


def test_vault_append_and_retrieve():
    store = VaultStore()
    ref = store.append(VaultEventType.CASE_OPENED, "case_1", {"intent": "iam.revoke_token"})
    assert ref != ""

    entries = store.get_entries("case_1")
    assert len(entries) == 1
    assert entries[0].event_type == VaultEventType.CASE_OPENED
    assert entries[0].data["intent"] == "iam.revoke_token"


def test_vault_hash_chain():
    store = VaultStore()
    store.append(VaultEventType.CASE_OPENED, "c1", {"a": 1})
    store.append(VaultEventType.EVIDENCE_FIXED, "c1", {"b": 2})
    store.append(VaultEventType.DECISION, "c1", {"c": 3})

    assert store.verify_chain()
    assert len(store.entries) == 3
    assert store.entries[0].prev_hash == ""
    assert store.entries[1].prev_hash == store.entries[0].entry_hash
    assert store.entries[2].prev_hash == store.entries[1].entry_hash


def test_vault_chain_tamper_detection():
    store = VaultStore()
    store.append(VaultEventType.CASE_OPENED, "c1", {"a": 1})
    store.append(VaultEventType.DECISION, "c1", {"b": 2})

    assert store.verify_chain()

    store.entries[0].data["a"] = 999
    store.entries[0].compute_hash()
    assert not store.verify_chain()


def test_vault_empty_chain_valid():
    store = VaultStore()
    assert store.verify_chain()


def test_vault_get_entry():
    store = VaultStore()
    store.append(VaultEventType.CASE_OPENED, "c1", {"x": 1})
    entry_id = store.entries[0].entry_id
    found = store.get_entry(entry_id)
    assert found is not None
    assert found.entry_id == entry_id


def test_vault_get_entry_not_found():
    store = VaultStore()
    assert store.get_entry("nonexistent") is None


def test_anchor_service():
    store = VaultStore()
    anchor_svc = AnchorService()

    for i in range(5):
        store.append(VaultEventType.CASE_OPENED, f"c{i}", {"i": i})

    assert not anchor_svc.should_anchor(store)

    for i in range(95):
        store.append(VaultEventType.CASE_OPENED, f"c{i + 5}", {"i": i})

    assert anchor_svc.should_anchor(store)

    anchor = anchor_svc.create_anchor(store)
    assert "anchor_hash" in anchor
    assert anchor["entry_count"] == 100


def test_export_service():
    store = VaultStore()
    store.append(VaultEventType.CASE_OPENED, "c1", {"intent": "test"})
    store.append(VaultEventType.DECISION, "c1", {"verdict": "ALLOW"})

    export_svc = ExportService()
    raw = export_svc.export_case("c1", store, fmt="json")
    data = json.loads(raw)

    assert data["case_id"] == "c1"
    assert data["chain_valid"] is True
    assert len(data["entries"]) == 2


def test_export_empty_case():
    store = VaultStore()
    export_svc = ExportService()
    raw = export_svc.export_case("nonexistent", store)
    data = json.loads(raw)
    assert data["entries"] == []
