"""Debate -> Governor -> Execution -> Vault, wired together."""
from __future__ import annotations

from collections import Counter
from typing import Any

from .debate import DEFAULT_REVIEWERS, FraudAgent, Proposer, Reviewer, SecurityAgent, run_debate
from .execution import Executor
from .governor import Governor, Policy
from .models import ALLOW, Event
from .vault import Vault

PROPOSERS: dict[str, Proposer] = {
    "credential_alert": SecurityAgent(),
    "fraud_alert": FraudAgent(),
}


class AgentGuard:
    def __init__(self, policy: Policy, vault: Vault, reviewers: list[Reviewer] | None = None):
        self.governor = Governor(policy)
        self.vault = vault
        self.executor = Executor()
        self.reviewers = reviewers if reviewers is not None else DEFAULT_REVIEWERS
        self._executed: Counter[str] = Counter()  # MVP: per-process stand-in for a 1h window

    def handle(self, event: Event) -> dict[str, Any]:
        proposer = PROPOSERS.get(event.kind)
        if proposer is None:
            raise ValueError(f"no agent handles event kind '{event.kind}'")
        debate = run_debate(event, proposer, self.reviewers)
        decision = self.governor.decide(debate, {"executed_last_hour": dict(self._executed)})
        result = self.executor.execute(debate.proposal, decision)
        if result.executed and decision.verdict == ALLOW:
            self._executed[debate.proposal.action] += 1
        return self.vault.append(
            {
                "event": event.to_dict(),
                "debate": debate.to_dict(),
                "decision": decision.to_dict(),
                "execution": result.to_dict(),
            }
        )
