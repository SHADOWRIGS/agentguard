"""Export vault evidence for a case as JSON (PDF stubbed for MVP)."""

from __future__ import annotations

import json

from agentguard.models import utcnow
from agentguard.vault.store import VaultStore


class ExportService:
    def export_case(self, case_id: str, store: VaultStore, fmt: str = "json") -> str:
        entries = store.get_entries(case_id)

        timeline = {
            "case_id": case_id,
            "exported_at": utcnow().isoformat(),
            "format": fmt,
            "chain_valid": store.verify_chain(),
            "entry_count": len(entries),
            "entries": [e.model_dump(mode="json") for e in entries],
        }

        if fmt == "pdf":
            timeline["_note"] = "PDF export not yet implemented; returning JSON representation"

        return json.dumps(timeline, indent=2, default=str)
