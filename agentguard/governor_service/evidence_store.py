"""Facts pushed by trusted connectors (SIEM, IAM, GeoIP), keyed by subject.

Agents never write here. The newest fact of each type wins, and facts older
than the TTL are ignored, so yesterday's alert cannot authorise today's action.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from agentguard.models import Fact


class EvidenceStore:
    def __init__(self, path: str = ":memory:", ttl_seconds: int = 900) -> None:
        self._ttl = timedelta(seconds=ttl_seconds)
        self._lock = threading.Lock()
        if path != ":memory:":
            Path(path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(path, check_same_thread=False)
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS evidence (
                subject     TEXT NOT NULL,
                type        TEXT NOT NULL,
                value       TEXT NOT NULL,
                source      TEXT NOT NULL,
                received_at TEXT NOT NULL,
                PRIMARY KEY (subject, type)
            )
            """
        )
        self._conn.commit()

    def put(self, subject: str, fact_type: str, value: dict[str, Any], source: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO evidence VALUES (?,?,?,?,?)",
                (subject, fact_type, json.dumps(value), source, datetime.now(UTC).isoformat()),
            )
            self._conn.commit()

    def facts_about(self, subject: str) -> list[Fact]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT type, value, source, received_at FROM evidence "
                "WHERE subject=? ORDER BY type",
                (subject,),
            ).fetchall()
        oldest = datetime.now(UTC) - self._ttl
        return [
            Fact(type=t, value=json.loads(v), timestamp=ts, provenance=f"connector:{source}")
            for t, v, source, ts in rows
            if datetime.fromisoformat(ts) >= oldest
        ]
