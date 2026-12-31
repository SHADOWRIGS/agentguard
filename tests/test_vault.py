"""Vault store unit tests — append-only hash-chain integrity + persistence."""

from __future__ import annotations

import sqlite3

import pytest

from marshall_x.models import VaultEventType
from marshall_x.vault.export import export_case
from marshall_x.vault.store import VaultStore


def test_append_and_retrieve():
    vault = VaultStore()
    entry = vault.append(VaultEventType.CASE_OPENED, "case-1", {"intent": "test"})
    assert entry.entry_hash
    assert entry.prev_hash == ""
    fetched = vault.get(entry.entry_id)
    assert fetched is not None
    assert fetched.entry_hash == entry.entry_hash
    assert fetched.payload == {"intent": "test"}


def test_hash_chain():
    vault = VaultStore()
    e1 = vault.append(VaultEventType.CASE_OPENED, "case-1", {"intent": "test"})
    e2 = vault.append(VaultEventType.EVIDENCE_FIXED, "case-1", {"bundle": "hash123"})
    e3 = vault.append(VaultEventType.DECISION, "case-1", {"verdict": "ALLOW"})

    assert e2.prev_hash == e1.entry_hash
    assert e3.prev_hash == e2.entry_hash
    assert vault.verify_chain()


def test_update_blocked_and_tamper_still_detected():
    """A direct edit is rejected by the append-only trigger; and if an attacker
    bypasses the trigger, verification still breaks from that point on."""
    vault = VaultStore()
    e1 = vault.append(VaultEventType.CASE_OPENED, "case-1", {"intent": "test"})
    vault.append(VaultEventType.DECISION, "case-1", {"verdict": "ALLOW"})

    # The append-only trigger blocks a direct edit outright.
    with pytest.raises(sqlite3.Error):
        vault._conn.execute(
            "UPDATE vault SET payload=? WHERE entry_id=?",
            ('{"intent":"HACKED"}', e1.entry_id),
        )
        vault._conn.commit()
    vault._conn.rollback()
    assert vault.verify_chain()  # nothing changed

    # Attacker who drops the trigger and edits anyway: the hash chain catches it.
    vault._conn.execute("DROP TRIGGER vault_no_update")
    vault._conn.execute(
        "UPDATE vault SET payload=? WHERE entry_id=?",
        ('{"intent":"HACKED"}', e1.entry_id),
    )
    vault._conn.commit()
    assert not vault.verify_chain()


def test_get_by_case():
    vault = VaultStore()
    vault.append(VaultEventType.CASE_OPENED, "case-1", {"intent": "a"})
    vault.append(VaultEventType.CASE_OPENED, "case-2", {"intent": "b"})
    vault.append(VaultEventType.DECISION, "case-1", {"verdict": "ALLOW"})

    entries = vault.get_by_case("case-1")
    assert len(entries) == 2
    assert all(e.case_id == "case-1" for e in entries)


def test_persistence_across_restart(tmp_path):
    """The whole product rests on this: the trail survives a restart."""
    db = str(tmp_path / "vault.db")
    v1 = VaultStore(db)
    v1.append(VaultEventType.CASE_OPENED, "case-1", {"intent": "test"})
    v1.append(VaultEventType.DECISION, "case-1", {"verdict": "ALLOW"})
    assert len(v1) == 2

    # Reopen as a fresh process would.
    v2 = VaultStore(db)
    assert len(v2) == 2
    assert v2.verify_chain()
    assert v2.get_by_case("case-1")[1].payload == {"verdict": "ALLOW"}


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
