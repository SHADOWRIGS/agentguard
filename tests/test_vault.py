"""Vault store unit tests — append-only hash-chain integrity."""

from __future__ import annotations

from agentguard.models import VaultEventType
from agentguard.vault.export import export_case
from agentguard.vault.store import VaultStore


def test_append_and_retrieve():
    vault = VaultStore()
    entry = vault.append(VaultEventType.CASE_OPENED, "case-1", {"intent": "test"})
    assert entry.entry_hash
    assert entry.prev_hash == ""
    assert vault.get(entry.entry_id) is entry


def test_hash_chain():
    vault = VaultStore()
    e1 = vault.append(VaultEventType.CASE_OPENED, "case-1", {"intent": "test"})
    e2 = vault.append(VaultEventType.EVIDENCE_FIXED, "case-1", {"bundle": "hash123"})
    e3 = vault.append(VaultEventType.DECISION, "case-1", {"verdict": "ALLOW"})

    assert e2.prev_hash == e1.entry_hash
    assert e3.prev_hash == e2.entry_hash
    assert vault.verify_chain()


def test_chain_integrity_broken():
    vault = VaultStore()
    vault.append(VaultEventType.CASE_OPENED, "case-1", {"intent": "test"})
    vault.append(VaultEventType.DECISION, "case-1", {"verdict": "ALLOW"})

    vault._entries[0].entry_hash = "tampered"
    assert not vault.verify_chain()


def test_get_by_case():
    vault = VaultStore()
    vault.append(VaultEventType.CASE_OPENED, "case-1", {"intent": "a"})
    vault.append(VaultEventType.CASE_OPENED, "case-2", {"intent": "b"})
    vault.append(VaultEventType.DECISION, "case-1", {"verdict": "ALLOW"})

    entries = vault.get_by_case("case-1")
    assert len(entries) == 2
    assert all(e.case_id == "case-1" for e in entries)


def test_export_case():
    vault = VaultStore()
    vault.append(VaultEventType.CASE_OPENED, "case-1", {"intent": "test"})
    vault.append(VaultEventType.EVIDENCE_FIXED, "case-1", {"bundle_hash": "abc"})
    vault.append(VaultEventType.DECISION, "case-1", {"verdict": "ALLOW"})

    package = export_case(vault, "case-1")
    assert package["case_id"] == "case-1"
    assert package["chain_verified"] is True
    assert len(package["timeline"]) == 3
    assert package["evidence"] == {"bundle_hash": "abc"}
    assert package["decision"] == {"verdict": "ALLOW"}


def test_export_missing_case():
    vault = VaultStore()
    result = export_case(vault, "nonexistent")
    assert "error" in result
