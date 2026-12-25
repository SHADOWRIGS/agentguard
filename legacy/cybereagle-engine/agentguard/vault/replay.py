"""Replay a past decision to verify determinism."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from pydantic import BaseModel

from agentguard.models import (
    DebateOutput,
    EvidenceBundle,
    VaultEventType,
    Verdict,
)
from agentguard.vault.store import VaultStore

if TYPE_CHECKING:
    from agentguard.governor.engine import GovernorEngine
    from agentguard.governor.policy_store import PolicyStore


class ReplayResult(BaseModel):
    decision_id: str
    original_verdict: Verdict
    replayed_verdict: Verdict
    match: bool
    details: dict[str, Any] = {}


class ReplayService:
    def replay(
        self,
        decision_id: str,
        store: VaultStore,
        governor_engine: GovernorEngine,
        policy_store: PolicyStore,
    ) -> ReplayResult:
        decision_entry = self._find_decision(decision_id, store)
        if decision_entry is None:
            raise ValueError(f"Decision {decision_id} not found in vault")

        case_id = decision_entry.case_id
        original_verdict = Verdict(decision_entry.data["verdict"])
        policy_id = decision_entry.data["policy_id"]
        policy_version = decision_entry.data["policy_version"]

        bundle = self._reconstruct_bundle(case_id, store)
        debate_outputs = self._reconstruct_debate(case_id, store)
        policy = policy_store.get_policy(policy_id, policy_version)

        replayed = governor_engine.govern(bundle, debate_outputs, policy)

        return ReplayResult(
            decision_id=decision_id,
            original_verdict=original_verdict,
            replayed_verdict=replayed.verdict,
            match=original_verdict == replayed.verdict,
            details={
                "original_rule": decision_entry.data.get("matched_rule", ""),
                "replayed_rule": replayed.matched_rule,
            },
        )

    def _find_decision(self, decision_id: str, store: VaultStore) -> Any | None:
        for entry in store.entries:
            if (
                entry.event_type == VaultEventType.DECISION
                and entry.data.get("decision_id") == decision_id
            ):
                return entry
        return None

    def _reconstruct_bundle(self, case_id: str, store: VaultStore) -> EvidenceBundle:
        for entry in store.get_entries(case_id):
            if entry.event_type == VaultEventType.EVIDENCE_FIXED:
                return EvidenceBundle.model_validate(entry.data)
        raise ValueError(f"No evidence bundle found for case {case_id}")

    def _reconstruct_debate(self, case_id: str, store: VaultStore) -> list[DebateOutput]:
        outputs: list[DebateOutput] = []
        for entry in store.get_entries(case_id):
            if entry.event_type == VaultEventType.DEBATE_OUTPUT:
                outputs.append(DebateOutput.model_validate(entry.data))
        return outputs
