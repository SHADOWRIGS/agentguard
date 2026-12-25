"""Append-only hash-chain vault store (in-memory MVP)."""

from __future__ import annotations

from typing import Any

from agentguard.models import VaultEntry, VaultEventType


class VaultStore:
    def __init__(self) -> None:
        self._entries: list[VaultEntry] = []

    def append(self, event_type: VaultEventType, case_id: str, data: dict[str, Any]) -> VaultEntry:
        entry = VaultEntry(
            event_type=event_type,
            case_id=case_id,
            data=data,
            prev_hash=self.get_last_hash(),
        )
        entry.compute_hash()
        self._entries.append(entry)
        return entry

    def get_entries(self, case_id: str) -> list[VaultEntry]:
        return [e for e in self._entries if e.case_id == case_id]

    def get_entry(self, entry_id: str) -> VaultEntry | None:
        for e in self._entries:
            if e.entry_id == entry_id:
                return e
        return None

    def get_last_hash(self) -> str:
        if not self._entries:
            return ""
        return self._entries[-1].entry_hash

    def verify_chain(self) -> bool:
        prev_hash = ""
        for entry in self._entries:
            if entry.prev_hash != prev_hash:
                return False
            prev_hash = entry.entry_hash
        return True

    @property
    def entry_count(self) -> int:
        return len(self._entries)

    @property
    def entries(self) -> list[VaultEntry]:
        return list(self._entries)
