"""Export a case from the vault as a structured audit package."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from agentguard.models import VaultEventType

if TYPE_CHECKING:
    from agentguard.vault.store import VaultStore


def export_case(vault: VaultStore, case_id: str) -> dict[str, Any]:
    entries = vault.get_by_case(case_id)
    if not entries:
        return {"error": f"no entries for case {case_id}"}

    package: dict[str, Any] = {
        "case_id": case_id,
        "timeline": [],
        "evidence": None,
        "debate_outputs": [],
        "decision": None,
        "human_override": None,
        "execution": [],
        "chain_verified": vault.verify_chain(),
    }

    for entry in entries:
        timeline_item = {
            "entry_id": entry.entry_id,
            "event_type": entry.event_type.value,
            "timestamp": entry.timestamp.isoformat(),
            "entry_hash": entry.entry_hash,
        }
        package["timeline"].append(timeline_item)

        match entry.event_type:
            case VaultEventType.EVIDENCE_FIXED:
                package["evidence"] = entry.payload
            case VaultEventType.DEBATE_OUTPUT:
                package["debate_outputs"].append(entry.payload)
            case VaultEventType.DECISION:
                package["decision"] = entry.payload
            case VaultEventType.HUMAN_OVERRIDE:
                package["human_override"] = entry.payload
            case VaultEventType.EXECUTION_STEP | VaultEventType.EXECUTION_RESULT:
                package["execution"].append(entry.payload)

    return package
