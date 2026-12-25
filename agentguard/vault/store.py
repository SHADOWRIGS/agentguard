"""Append-only evidence vault with hash-chain integrity.

Backed by SQLite so the audit trail survives restarts: the whole point of
the product is that a decision can be replayed and proven months later, which
an in-memory log cannot do. Set ``AGENTGUARD_VAULT_PATH`` to a file path for a
durable vault, or ``:memory:`` (the default, used by the test suite) for an
isolated in-process vault.

The hash chain is unchanged by the storage backend: every row stores the
SHA-256 of the previous row, so editing, deleting or reordering any past
record breaks ``verify_chain`` from that point on.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path

from agentguard.models import VaultEntry, VaultEventType


class VaultStore:
    """Append-only, hash-chained vault persisted in SQLite."""

    def __init__(self, path: str = ":memory:") -> None:
        self.path = path
        self._lock = threading.Lock()
        if path != ":memory:":
            Path(path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
        # check_same_thread=False: a single connection shared under self._lock,
        # safe because every access is serialized by the lock.
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS vault (
                seq        INTEGER PRIMARY KEY AUTOINCREMENT,
                entry_id   TEXT NOT NULL UNIQUE,
                event_type TEXT NOT NULL,
                case_id    TEXT NOT NULL,
                payload    TEXT NOT NULL,
                timestamp  TEXT NOT NULL,
                prev_hash  TEXT NOT NULL,
                entry_hash TEXT NOT NULL
            )
            """
        )
        self._conn.execute("CREATE INDEX IF NOT EXISTS idx_vault_case ON vault(case_id);")
        self._conn.commit()

    # --- writes ---

    def append(
        self,
        event_type: VaultEventType | str,
        case_id: str,
        payload: dict,
    ) -> VaultEntry:
        """Append one record, chaining it to the current chain head.

        Write-ahead: the record is committed before the caller acts on it, so
        there is never an action without a matching audit record.
        """
        with self._lock:
            entry = VaultEntry(
                event_type=VaultEventType(event_type),
                case_id=case_id,
                payload=payload,
                prev_hash=self._last_hash_locked(),
            )
            entry.compute_hash()
            self._conn.execute(
                "INSERT INTO vault "
                "(entry_id, event_type, case_id, payload, timestamp, prev_hash, entry_hash) "
                "VALUES (?,?,?,?,?,?,?)",
                (
                    entry.entry_id,
                    entry.event_type.value,
                    entry.case_id,
                    json.dumps(payload, sort_keys=True, ensure_ascii=True),
                    entry.timestamp.isoformat(),
                    entry.prev_hash,
                    entry.entry_hash,
                ),
            )
            self._conn.commit()
            return entry

    # --- reads ---

    def _row_to_entry(self, row: sqlite3.Row | tuple) -> VaultEntry:
        _seq, entry_id, event_type, case_id, payload, ts, prev_hash, entry_hash = row
        return VaultEntry(
            entry_id=entry_id,
            event_type=VaultEventType(event_type),
            case_id=case_id,
            payload=json.loads(payload),
            timestamp=ts,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )

    def get(self, entry_id: str) -> VaultEntry | None:
        with self._lock:
            cur = self._conn.execute("SELECT * FROM vault WHERE entry_id=?", (entry_id,))
            row = cur.fetchone()
        return self._row_to_entry(row) if row else None

    def get_by_case(self, case_id: str) -> list[VaultEntry]:
        with self._lock:
            cur = self._conn.execute(
                "SELECT * FROM vault WHERE case_id=? ORDER BY seq", (case_id,)
            )
            rows = cur.fetchall()
        return [self._row_to_entry(r) for r in rows]

    def all_entries(self) -> list[VaultEntry]:
        with self._lock:
            cur = self._conn.execute("SELECT * FROM vault ORDER BY seq")
            rows = cur.fetchall()
        return [self._row_to_entry(r) for r in rows]

    def verify_chain(self) -> bool:
        """Recompute the chain end to end; any tampering returns False."""
        prev = ""
        for entry in self.all_entries():
            recomputed = VaultEntry(
                entry_id=entry.entry_id,
                event_type=entry.event_type,
                case_id=entry.case_id,
                payload=entry.payload,
                timestamp=entry.timestamp,
                prev_hash=entry.prev_hash,
            )
            if entry.prev_hash != prev:
                return False
            if recomputed.compute_hash() != entry.entry_hash:
                return False
            prev = entry.entry_hash
        return True

    def _last_hash_locked(self) -> str:
        cur = self._conn.execute("SELECT entry_hash FROM vault ORDER BY seq DESC LIMIT 1")
        row = cur.fetchone()
        return row[0] if row else ""

    def last_hash(self) -> str:
        with self._lock:
            return self._last_hash_locked()

    def __len__(self) -> int:
        with self._lock:
            cur = self._conn.execute("SELECT COUNT(*) FROM vault")
            return int(cur.fetchone()[0])
