"""Deterministic Governor: the only component allowed to say yes.

Rules are data (JSON policy), evaluated in a fixed order. Same input + same
policy => same decision, every time. The policy hash goes into every audit
record so an auditor can tell exactly which rules were in force.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .models import ALLOW, DENY, ESCALATE, Decision, DebateResult, sha256_of


class Policy:
    def __init__(self, data: dict[str, Any]):
        self.data = data
        self.policy_id: str = data["policy_id"]
        self.hash = sha256_of(data)

    @classmethod
    def load(cls, path: str | Path) -> "Policy":
        return cls(json.loads(Path(path).read_text(encoding="utf-8")))

    def action_rules(self, action: str) -> dict[str, Any] | None:
        return self.data.get("actions", {}).get(action)


class Governor:
    def __init__(self, policy: Policy):
        self.policy = policy

    def decide(self, debate: DebateResult, context: dict[str, Any] | None = None) -> Decision:
        context = context or {}
        p = debate.proposal
        fired: list[str] = []
        reasons: list[str] = []

        def out(verdict: str) -> Decision:
            return Decision(verdict, fired, reasons, self.policy.policy_id, self.policy.hash)

        if p.action == "no_action":
            fired.append("R0_no_action")
            reasons.append("agent proposed no action; nothing to execute")
            return out(DENY)

        rules = self.policy.action_rules(p.action)
        if rules is None:
            fired.append("R1_action_not_allowlisted")
            reasons.append(f"action '{p.action}' is not in the policy allowlist")
            return out(DENY)

        allowed_agents = rules.get("allowed_agents")
        if allowed_agents is not None and p.agent not in allowed_agents:
            fired.append("R2_agent_not_authorized")
            reasons.append(f"agent '{p.agent}' may not perform '{p.action}'")
            return out(DENY)

        if p.target in self.policy.data.get("protected_targets", []):
            fired.append("R3_protected_target")
            reasons.append(f"target '{p.target}' is protected; human approval required")
            return out(ESCALATE)

        min_conf = rules.get("min_confidence", 0.0)
        if p.confidence < min_conf:
            fired.append("R4_confidence_below_threshold")
            reasons.append(f"confidence {p.confidence} < required {min_conf}")
            return out(DENY)

        min_support = rules.get("min_support", 1)
        if debate.support_count < min_support:
            fired.append("R5_insufficient_support")
            reasons.append(f"support {debate.support_count} < required {min_support}")
            return out(ESCALATE)

        max_obj = rules.get("max_objections", 0)
        if debate.objection_count > max_obj:
            fired.append("R6_unresolved_objections")
            objections = [c.reason for c in debate.critiques if not c.supports]
            reasons.append(f"{debate.objection_count} objection(s) > allowed {max_obj}: " + "; ".join(objections))
            return out(ESCALATE)

        amount_param = rules.get("human_above_param")
        limit = rules.get("human_above")
        if amount_param and limit is not None and p.params.get(amount_param, 0) > limit:
            fired.append("R7_amount_requires_human")
            reasons.append(f"{amount_param}={p.params.get(amount_param)} > {limit}; human approval required")
            return out(ESCALATE)

        max_per_hour = rules.get("max_per_hour")
        if max_per_hour is not None and context.get("executed_last_hour", {}).get(p.action, 0) >= max_per_hour:
            fired.append("R8_rate_limit")
            reasons.append(f"rate limit reached: {max_per_hour}/h for '{p.action}'")
            return out(ESCALATE)

        fired.append("R9_all_checks_passed")
        reasons.append("all policy checks passed")
        return out(ALLOW)
