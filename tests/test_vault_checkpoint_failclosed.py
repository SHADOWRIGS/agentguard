"""Audit 2026-12-28 SEC-02: a cut tail must never be accepted as the whole trail.

Before the fix, deleting the sidecar .checkpoint after truncating the SQLite
tail made the vault silently re-baseline from the shortened table, and
verify_chain() returned True.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest

from marshall_x.models import VaultEventType
from marshall_x.vault.store import VaultIntegrityError, VaultStore, _main


def _filled(db: Path, n: int = 6) -> VaultStore:
    v = VaultStore(str(db))
    for i in range(n):
        v.append(VaultEventType.DECISION, f"case-{i}", {"verdict": "ALLOW", "i": i})
    assert v.verify_chain()
    return v


def _cut_tail_at_rest(db: Path, rows: int) -> None:
    """What an attacker with file access does: bypass the trigger, drop rows."""
    con = sqlite3.connect(str(db))
    con.execute("DROP TRIGGER vault_no_delete")
    con.execute(
        "DELETE FROM vault WHERE seq IN (SELECT seq FROM vault ORDER BY seq DESC LIMIT ?)",
        (rows,),
    )
    con.commit()
    con.close()


def _checkpoint(db: Path) -> Path:
    return Path(str(db.resolve()) + ".checkpoint")


def test_truncate_three_rows_and_delete_checkpoint_refuses_to_open(tmp_path):
    db = tmp_path / "vault.db"
    v = _filled(db)
    v._conn.close()
    _cut_tail_at_rest(db, 3)
    _checkpoint(db).unlink()
    with pytest.raises(VaultIntegrityError, match="checkpoint"):
        VaultStore(str(db))
    # and the refusal does not quietly write a fresh baseline behind our back
    assert not _checkpoint(db).exists()


def test_corrupt_checkpoint_refuses_to_open(tmp_path):
    db = tmp_path / "vault.db"
    _filled(db)._conn.close()
    _cut_tail_at_rest(db, 3)
    _checkpoint(db).write_text("{not json")
    with pytest.raises(VaultIntegrityError):
        VaultStore(str(db))


@pytest.mark.parametrize("bad", [
    {},                                                    # empty object
    {"count": "6", "last_hash": "x", "genesis": ""},       # count as string
    {"count": True, "last_hash": "x", "genesis": ""},      # bool is not a count
    {"count": -1, "last_hash": "x", "genesis": ""},
    {"count": 3, "genesis": ""},                           # missing last_hash
])
def test_malformed_checkpoint_refuses_to_open(tmp_path, bad):
    db = tmp_path / "vault.db"
    _filled(db)._conn.close()
    _checkpoint(db).write_text(json.dumps(bad))
    with pytest.raises(VaultIntegrityError):
        VaultStore(str(db))


def test_truncation_with_checkpoint_kept_is_detected(tmp_path):
    db = tmp_path / "vault.db"
    _filled(db)._conn.close()
    _cut_tail_at_rest(db, 3)
    v = VaultStore(str(db))
    assert v.verify_chain() is False


def test_checkpoint_deleted_while_running_fails_verification(tmp_path):
    db = tmp_path / "vault.db"
    v = _filled(db)
    _checkpoint(db).unlink()
    assert v.verify_chain() is False


def test_new_and_empty_vaults_still_open(tmp_path):
    db = tmp_path / "fresh.db"
    v = VaultStore(str(db))
    assert v.verify_chain() and len(v) == 0
    # empty DB whose checkpoint was lost: nothing to cut, safe to baseline
    v._conn.close()
    _checkpoint(db).unlink()
    assert VaultStore(str(db)).verify_chain()


def test_reopen_with_valid_checkpoint_is_unchanged(tmp_path):
    db = tmp_path / "vault.db"
    _filled(db)._conn.close()
    v = VaultStore(str(db))
    assert len(v) == 6 and v.verify_chain()


def test_explicit_rebaseline_is_the_only_way_back_and_is_marked(tmp_path, capsys):
    db = tmp_path / "vault.db"
    _filled(db)._conn.close()
    _checkpoint(db).unlink()
    assert _main([str(db)]) == 2
    assert "REFUSED" in capsys.readouterr().out
    assert _main([str(db), "--rebaseline"]) == 0
    cp = json.loads(_checkpoint(db).read_text())
    assert cp["count"] == 6 and "rebaselined_at" in cp
    assert VaultStore(str(db)).verify_chain()


def test_memory_vault_unaffected():
    v = VaultStore()
    v.append(VaultEventType.CASE_OPENED, "c", {})
    assert v.verify_chain()
