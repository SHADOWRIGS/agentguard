"""Replay a past decision to verify determinism."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from agentguard.models import (
    DebateOutput,
    EvidenceBundle,
    Fact,
    VaultEventType,
)

if TYPE_CHECKING:
    from agentguard.governor.dsl import Policy
    from agentguard.governor.engine import GovernorEngine
    from agentguard.vault.store import VaultStore


def replay_decision(
    vault: VaultStore,
    decision_id: str,
    governor_engine: GovernorEngine,
) -> dict[str, Any]:
    entries = vault.all_entries()

    decision_entry = None
    for e in entries:
        if (
            e.event_type == VaultEventType.DECISION
            and e.payload.get("decision_id") == decision_id
        ):
            decision_entry = e
            break

    if decision_entry is None:
        return {"error": f"decision {decision_id} not found in vault"}

    case_id = decision_entry.case_id
    original_verdict = decision_entry.payload.get("verdict", "")
    policy_id = decision_entry.payload.get("policy_id", "")
    policy_version = decision_entry.payload.get("policy_version")

    case_entries = vault.get_by_case(case_id)

    bundle: EvidenceBundle | None = None
    for e in case_entries:
        if e.event_type == VaultEventType.EVIDENCE_FIXED:
            bundle = EvidenceBundle(
                bundle_id=e.payload.get("bundle_id", ""),
                case_id=case_id,
                facts=[Fact(**f) for f in e.payload.get("facts", [])],
                redactions=e.payload.get("redactions", []),
                bundle_hash=e.payload.get("bundle_hash", ""),
            )
            break

    if bundle is None:
        return {"error": "evidence bundle not found for case"}

    debate_outputs: list[DebateOutput] = []
    for e in case_entries:
        if e.event_type == VaultEventType.DEBATE_OUTPUT:
            debate_outputs.append(DebateOutput(**e.payload))

    policy: Policy | None = None
    if policy_id in governor_engine.policies:
        p = governor_engine.policies[policy_id]
        if policy_version is not None and p.version == policy_version:
            policy = p
        elif policy_version is None:
            policy = p

    if policy is None:
        return {"error": f"policy {policy_id} v{policy_version} not loaded in engine"}

    replayed = governor_engine.govern(bundle, debate_outputs, policy)

    return {
        "original_verdict": original_verdict,
        "replay_verdict": replayed.verdict.value,
        "match": original_verdict == replayed.verdict.value,
        "original_rule": decision_entry.payload.get("matched_rule", ""),
        "replay_rule": replayed.matched_rule,
        "decision_id": decision_id,
        "case_id": case_id,
    }
