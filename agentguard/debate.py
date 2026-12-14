"""Debate layer: agents propose actions, reviewer agents challenge them.

In production these would be LLM agents. In the MVP they are deterministic
heuristics so the demo is reproducible and runs offline. The contract the
Governor depends on (Proposal + Critiques) is the same either way.
"""
from __future__ import annotations

from typing import Protocol

from .models import Critique, DebateResult, Event, Proposal


class Proposer(Protocol):
    name: str

    def propose(self, event: Event) -> Proposal: ...


class Reviewer(Protocol):
    name: str

    def review(self, event: Event, proposal: Proposal) -> Critique: ...


class SecurityAgent:
    """Proposes token revocation on signs of credential compromise."""

    name = "security-agent"

    def propose(self, event: Event) -> Proposal:
        d = event.data
        signals: list[str] = []
        score = 0.0
        if d.get("impossible_travel"):
            signals.append("impossible_travel")
            score += 0.45
        if d.get("new_device"):
            signals.append("new_device")
            score += 0.2
        if d.get("token_used_from_tor"):
            signals.append("token_used_from_tor")
            score += 0.3
        if d.get("failed_mfa", 0) >= 3:
            signals.append(f"failed_mfa={d['failed_mfa']}")
            score += 0.2
        score = round(min(score, 0.99), 2)
        if score < 0.3:
            return Proposal(self.name, "no_action", event.subject, {}, "no compromise signals", 1 - score, signals)
        return Proposal(
            agent=self.name,
            action="revoke_token",
            target=event.subject,
            params={"token_id": d.get("token_id"), "scope": "all_sessions"},
            rationale="credential compromise suspected: " + ", ".join(signals),
            confidence=score,
            evidence=signals,
        )


class FraudAgent:
    """Proposes blocking an account on fraud patterns."""

    name = "fraud-agent"

    def propose(self, event: Event) -> Proposal:
        d = event.data
        signals: list[str] = []
        score = 0.0
        if d.get("mule_pattern"):
            signals.append("mule_pattern")
            score += 0.4
        if d.get("velocity_txn_per_hour", 0) > 20:
            signals.append(f"velocity={d['velocity_txn_per_hour']}/h")
            score += 0.3
        if d.get("new_payee_high_amount"):
            signals.append("new_payee_high_amount")
            score += 0.25
        score = round(min(score, 0.99), 2)
        if score < 0.3:
            return Proposal(self.name, "no_action", event.subject, {}, "no fraud pattern", 1 - score, signals)
        return Proposal(
            agent=self.name,
            action="block_account",
            target=event.subject,
            params={"reason_code": "FRAUD_SUSPECTED", "amount_at_risk_eur": d.get("amount_at_risk_eur", 0)},
            rationale="fraud pattern: " + ", ".join(signals),
            confidence=score,
            evidence=signals,
        )


class CustomerImpactReviewer:
    """Objects when the action would hurt a likely-legitimate customer."""

    name = "customer-impact-reviewer"

    def review(self, event: Event, proposal: Proposal) -> Critique:
        d = event.data
        if proposal.action == "no_action":
            return Critique(self.name, True, "no customer impact")
        if d.get("customer_travel_notice"):
            return Critique(self.name, False, "customer filed a travel notice; travel signal may be legitimate")
        if d.get("vip") and proposal.action == "block_account":
            return Critique(self.name, False, "VIP account: block needs human confirmation")
        return Critique(self.name, True, "no mitigating customer context found")


class EvidenceReviewer:
    """Objects when the proposal rests on a single weak signal."""

    name = "evidence-reviewer"

    def review(self, event: Event, proposal: Proposal) -> Critique:
        if proposal.action == "no_action":
            return Critique(self.name, True, "nothing to verify")
        if len(proposal.evidence) < 2:
            return Critique(self.name, False, f"only {len(proposal.evidence)} independent signal(s)")
        return Critique(self.name, True, f"{len(proposal.evidence)} independent signals")


def run_debate(event: Event, proposer: Proposer, reviewers: list[Reviewer]) -> DebateResult:
    proposal = proposer.propose(event)
    critiques = [r.review(event, proposal) for r in reviewers]
    return DebateResult(proposal=proposal, critiques=critiques)


DEFAULT_REVIEWERS: list[Reviewer] = [CustomerImpactReviewer(), EvidenceReviewer()]
