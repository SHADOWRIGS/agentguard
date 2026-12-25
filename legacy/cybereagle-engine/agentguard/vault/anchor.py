"""Periodic anchoring of vault chain to external WORM storage."""

from __future__ import annotations

from agentguard.config import settings
from agentguard.models import canonical_json, sha256_hex, utcnow
from agentguard.vault.store import VaultStore


class AnchorService:
    def __init__(self, interval: int | None = None) -> None:
        self._interval = interval if interval is not None else settings.anchor_interval
        self._last_anchor_count = 0

    def should_anchor(self, store: VaultStore) -> bool:
        entries_since = store.entry_count - self._last_anchor_count
        return entries_since >= self._interval

    def create_anchor(self, store: VaultStore) -> dict:
        all_hashes = [e.entry_hash for e in store.entries]
        anchor_hash = sha256_hex(canonical_json(all_hashes))
        self._last_anchor_count = store.entry_count
        return {
            "anchor_hash": anchor_hash,
            "entry_count": store.entry_count,
            "timestamp": utcnow().isoformat(),
            "chain_valid": store.verify_chain(),
        }
