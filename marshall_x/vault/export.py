"""Export a case from the vault as a structured audit package."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from marshall_x.models import VaultEventType

if TYPE_CHECKING:
    from marshall_x.vault.store import VaultStore


def export_case(vault: VaultStore, case_id: str) -> dict[str, Any]:
    entries = vault.get_by_case(case_id)
    if not entries:
        return {"error": f"no entries for case {case_id}"}

    # Audit 2026-12-28 SEC-09: a case can hold several decisions (the original
    # ESCALATE, then the ALLOW built after approval) and several human records
    # (first and final approval under four-eyes). Single-value fields overwrote
    # each other, so the package lost the escalation and the first approval.
    # Every record is now kept, in order, in "decisions" / "human_overrides",
    # and "events" carries the full signed records (the same shape as the API
    # export, so verify_offline --export can check this package too).
    # "decision" and "human_override" stay as the LAST of each, for old readers.
    package: dict[str, Any] = {
        "case_id": case_id,
        "timeline": [],
        "evidence": None,
        "debate_outputs": [],
        "decisions": [],
        "human_overrides": [],
        "decision": None,
        "human_override": None,
        "execution": [],
        "events": [e.model_dump(mode="json") for e in entries],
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
                package["decisions"].append(entry.payload)
                package["decision"] = entry.payload
            case VaultEventType.HUMAN_OVERRIDE:
                package["human_overrides"].append(entry.payload)
                package["human_override"] = entry.payload
            case VaultEventType.EXECUTION_STEP | VaultEventType.EXECUTION_RESULT:
                package["execution"].append(entry.payload)

    return package
