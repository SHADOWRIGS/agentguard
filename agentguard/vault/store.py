"""Append-only evidence vault with hash-chain integrity."""

from __future__ import annotations

import threading

from agentguard.models import VaultEntry, VaultEventType


class VaultStore:
    """In-memory append-only vault (MVP; Postgres backend later)."""

    def __init__(self) -> None:
        self._entries: list[VaultEntry] = []
        self._lock = threading.Lock()

    def append(
        self,
        event_type: VaultEventType | str,
        case_id: str,
        payload: dict,
    ) -> VaultEntry:
        with self._lock:
            entry = VaultEntry(
                event_type=VaultEventType(event_type),
                case_id=case_id,
                payload=payload,
                prev_hash=self.last_hash(),
            )
            entry.compute_hash()
            self._entries.append(entry)
            return entry

    def get(self, entry_id: str) -> VaultEntry | None:
        for e in self._entries:
            if e.entry_id == entry_id:
                return e
        return None

    def get_by_case(self, case_id: str) -> list[VaultEntry]:
        return [e for e in self._entries if e.case_id == case_id]

    def verify_chain(self) -> bool:
        prev = ""
        for entry in self._entries:
            if entry.prev_hash != prev:
                return False
            prev = entry.entry_hash
        return True

    def last_hash(self) -> str:
        if not self._entries:
            return ""
        return self._entries[-1].entry_hash

    def all_entries(self) -> list[VaultEntry]:
        return list(self._entries)

    def __len__(self) -> int:
        return len(self._entries)
