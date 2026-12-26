"""Append-only evidence vault with hash-chain integrity.

Backed by SQLite so the audit trail survives restarts: the whole point of
the product is that a decision can be replayed and proven months later, which
an in-memory log cannot do. Set ``MARSHALIX_VAULT_PATH`` to a file path for a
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

from marshalix.models import VaultEntry, VaultEventType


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
        self._conn.execute("CREATE INDEX IF NOT EXISTS idx_vault_type ON vault(event_type, seq);")
        # Append-only at the database level: BEFORE UPDATE/DELETE triggers abort
        # any edit or removal of a past record, on this connection AND on any
        # other connection that opens the file (triggers live in the schema). A
        # SQL truncation like "DELETE FROM vault WHERE seq > 100" is rejected.
        self._conn.execute(
            "CREATE TRIGGER IF NOT EXISTS vault_no_update BEFORE UPDATE ON vault "
            "BEGIN SELECT RAISE(ABORT, 'vault is append-only'); END;"
        )
        self._conn.execute(
            "CREATE TRIGGER IF NOT EXISTS vault_no_delete BEFORE DELETE ON vault "
            "BEGIN SELECT RAISE(ABORT, 'vault is append-only'); END;"
        )
        self._conn.commit()

        # External integrity checkpoint (genesis, row count, last hash) kept
        # OUTSIDE the vault table. Truncation leaves the surviving rows 1..N
        # internally consistent, so the hash chain alone cannot see that the tail
        # was cut — but the checkpoint remembers how many rows there were and the
        # last hash, so verify_chain() catches a shortened or diverged chain even
        # if the table is edited at rest (triggers dropped, file swapped). In
        # production this checkpoint should be anchored externally (S3 Object
        # Lock, a separate host, or an RFC 3161 timestamp); here it is a sidecar.
        self._checkpoint_path = (
            None if path == ":memory:"
            else str(Path(path).expanduser().resolve()) + ".checkpoint"
        )
        self._checkpoint = self._load_or_init_checkpoint()

    # --- integrity checkpoint ---

    def _db_tail_locked(self) -> tuple[int, str]:
        cur = self._conn.execute("SELECT COUNT(*), COALESCE(MAX(seq), 0) FROM vault")
        count, _maxseq = cur.fetchone()
        return int(count), self._last_hash_locked()

    def _load_or_init_checkpoint(self) -> dict:
        if self._checkpoint_path and Path(self._checkpoint_path).exists():
            try:
                with open(self._checkpoint_path) as f:
                    return json.load(f)
            except (OSError, ValueError):
                pass
        # No sidecar (or unreadable): baseline from the current DB state. This
        # cannot detect truncation that happened before first run, but every
        # append from now on is anchored.
        count, last_hash = self._db_tail_locked()
        genesis_row = self._conn.execute(
            "SELECT prev_hash FROM vault ORDER BY seq ASC LIMIT 1"
        ).fetchone()
        cp = {"genesis": genesis_row[0] if genesis_row else "", "count": count, "last_hash": last_hash}
        self._write_checkpoint(cp)
        return cp

    def _write_checkpoint(self, cp: dict) -> None:
        if not self._checkpoint_path:
            return
        tmp = self._checkpoint_path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(cp, f)
        Path(tmp).replace(self._checkpoint_path)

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
            genesis = entry.prev_hash if self._checkpoint.get("count", 0) == 0 else self._checkpoint.get("genesis", "")
            self._checkpoint = {
                "genesis": genesis,
                "count": self._checkpoint.get("count", 0) + 1,
                "last_hash": entry.entry_hash,
            }
            self._write_checkpoint(self._checkpoint)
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

    def latest_by_type(self, event_type: VaultEventType | str) -> VaultEntry | None:
        """Most recent record of one event type, via the (event_type, seq) index.

        Hot-path reads (e.g. the kill-switch check on every ALLOW) must not scan
        the whole journal: a full scan grows linearly with the vault and turned
        an ~15 ms decision into ~250 ms after a few thousand cases."""
        with self._lock:
            cur = self._conn.execute(
                "SELECT * FROM vault WHERE event_type=? ORDER BY seq DESC LIMIT 1",
                (VaultEventType(event_type).value,),
            )
            row = cur.fetchone()
        return self._row_to_entry(row) if row else None

    def all_entries(self) -> list[VaultEntry]:
        with self._lock:
            cur = self._conn.execute("SELECT * FROM vault ORDER BY seq")
            rows = cur.fetchall()
        return [self._row_to_entry(r) for r in rows]

    def verify_chain(self) -> bool:
        """Recompute the chain end to end and check it against the external
        checkpoint. Returns False on any tampering, including tail-truncation
        (which leaves the surviving rows internally consistent) and forged rows
        appended out of band."""
        prev = ""
        entries = self.all_entries()
        for entry in entries:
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

        # External checkpoint: the hash chain alone cannot see that the tail was
        # cut (rows 1..N stay consistent). The checkpoint remembers the real row
        # count and last hash, so a shortened, lengthened or diverged chain is
        # caught even when the table was edited at rest.
        cp = self._checkpoint
        if cp.get("count", 0):
            if len(entries) != cp["count"]:
                return False
            if entries and cp.get("last_hash") and entries[-1].entry_hash != cp["last_hash"]:
                return False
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
