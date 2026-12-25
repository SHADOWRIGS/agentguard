"""GovernorEngine — deterministic policy evaluation.

Same input always produces the same verdict. No LLM, no randomness,
no time/network calls. Time comes from the evidence bundle.
"""

from __future__ import annotations

from typing import Any

from agentguard.config import settings
from agentguard.models import (
    ActionPlan,
    ActionStep,
    DebateOutput,
    DebateRole,
    Decision,
    EvidenceBundle,
    Verdict,
)

from .dsl import Policy, evaluate_condition

# Map intent scopes to default tool actions for ALLOW plans
_ACTION_TEMPLATES: dict[str, list[dict[str, Any]]] = {
    "action.revoke_token": [
        {"tool": "revoke_token", "args": {"target": "{account_id}"}, "timeout": 30},
    ],
    "action.block_account": [
        {"tool": "block_account", "args": {"target": "{account_id}"}, "timeout": 30},
    ],
}


class GovernorError(Exception):
    pass


class GovernorEngine:
    """Deterministic policy engine — the heart of AgentGuard."""

    def __init__(self, conflict_threshold: float | None = None) -> None:
        self._conflict_threshold = (
            conflict_threshold
            if conflict_threshold is not None
            else settings.debate_conflict_threshold
        )

    def govern(
        self,
        bundle: EvidenceBundle,
        debate_outputs: list[DebateOutput],
        policy: Policy,
    ) -> Decision:
        case_id = bundle.case_id

        # 1. Assert evidence hash consistency
        for output in debate_outputs:
            if output.evidence_bundle_hash != bundle.bundle_hash:
                raise GovernorError(
                    f"Evidence hash mismatch for role {output.role}: "
                    f"debate={output.evidence_bundle_hash}, bundle={bundle.bundle_hash}"
                )

        # 2. Check policy is active
        if policy.status != "ACTIVE":
            raise GovernorError(f"Policy {policy.id} v{policy.version} is not ACTIVE")

        # 3. Check required evidence types
        bundle_types = {f.type for f in bundle.facts}
        missing = set(policy.required_evidence) - bundle_types
        if missing:
            return Decision(
                case_id=case_id,
                policy_id=policy.id,
                policy_version=policy.version,
                verdict=Verdict.REQUIRE_MORE_EVIDENCE,
                matched_rule=f"missing_evidence:{','.join(sorted(missing))}",
            )

        # 4. Extract facts into flat context
        context = self._build_context(bundle, debate_outputs)

        # 5. Validate claims — drop any referencing nonexistent evidence
        valid_ids = bundle.fact_ids()
        validated_outputs = self._validate_claims(debate_outputs, valid_ids)

        # 6. Inject validated claim data into context
        self._inject_claims(context, validated_outputs)

        # 7. Evaluate deny_if first (deny always beats allow)
        for rule in policy.deny_if:
            if evaluate_condition(rule.when, context):
                return Decision(
                    case_id=case_id,
                    policy_id=policy.id,
                    policy_version=policy.version,
                    verdict=Verdict.DENY,
                    matched_rule=rule.id,
                )

        # 8. Evaluate allow_if
        for rule in policy.allow_if:
            if evaluate_condition(rule.when, context):
                plan = self._build_action_plan(policy.scope, context)
                tools = [s.tool for s in plan.steps]
                return Decision(
                    case_id=case_id,
                    policy_id=policy.id,
                    policy_version=policy.version,
                    verdict=Verdict.ALLOW,
                    matched_rule=rule.id,
                    allowed_tools=tools,
                    action_plan=plan,
                )

        # 9. Role conflict check — if Analyst and Adversary diverge strongly, escalate
        analyst_score = self._role_score(validated_outputs, DebateRole.ANALYST)
        adversary_score = self._role_score(validated_outputs, DebateRole.ADVERSARY)
        if analyst_score is not None and adversary_score is not None:
            if abs(analyst_score - adversary_score) > self._conflict_threshold:
                return Decision(
                    case_id=case_id,
                    policy_id=policy.id,
                    policy_version=policy.version,
                    verdict=Verdict.ESCALATE,
                    matched_rule=f"role_conflict:analyst={analyst_score},adversary={adversary_score}",
                )

        # 10. No rule matched — escalate
        return Decision(
            case_id=case_id,
            policy_id=policy.id,
            policy_version=policy.version,
            verdict=Verdict.ESCALATE,
            matched_rule="no_rule_matched",
        )

    @staticmethod
    def _build_context(
        bundle: EvidenceBundle, debate_outputs: list[DebateOutput]
    ) -> dict[str, Any]:
        """Flatten evidence facts into a dotted-path context dict."""
        ctx: dict[str, Any] = {}

        for fact in bundle.facts:
            prefix = fact.type
            if isinstance(fact.value, dict):
                for k, v in fact.value.items():
                    ctx[f"{prefix}.{k}"] = v
            ctx[prefix] = fact.value

        # Alias common fact types so policy rules like "account.tier" resolve
        _ALIASES = {
            "account_profile": "account",
            "siem_alert": "siem",
        }
        _KEY_ALIASES = {
            "account_tier": "tier",
            "alert_severity": "alert_severity",
        }
        for fact in bundle.facts:
            alias = _ALIASES.get(fact.type)
            if alias and isinstance(fact.value, dict):
                for k, v in fact.value.items():
                    ctx.setdefault(f"{alias}.{k}", v)
                    short_key = _KEY_ALIASES.get(k)
                    if short_key:
                        ctx.setdefault(f"{alias}.{short_key}", v)

        # Also inject top-level input values for direct key access
        # (e.g. input.user_id for action plans)
        evidence_types = {f.type for f in bundle.facts}
        ctx["evidence"] = evidence_types

        return ctx

    @staticmethod
    def _validate_claims(outputs: list[DebateOutput], valid_ids: set[str]) -> list[DebateOutput]:
        """Return copies with claims that reference nonexistent evidence dropped."""
        validated = []
        for out in outputs:
            good_claims = [c for c in out.claims if all(eid in valid_ids for eid in c.evidence_ids)]
            copy = out.model_copy(update={"claims": good_claims})
            validated.append(copy)
        return validated

    @staticmethod
    def _inject_claims(ctx: dict[str, Any], outputs: list[DebateOutput]) -> None:
        """Add debate-derived data into the context for rule evaluation."""
        for out in outputs:
            role = out.role.value
            ctx[f"claims.{role}.risk_flags"] = out.risk_flags
            ctx[f"claims.{role}.risk_score"] = out.risk_score
            ctx[f"claims.{role}.confidence"] = out.confidence
            ctx[f"claims.{role}.proposed_action"] = out.proposed_action
            for claim in out.claims:
                for eid in claim.evidence_ids:
                    ctx.setdefault(f"claims.{role}.evidence_ids", []).append(eid)

    @staticmethod
    def _role_score(outputs: list[DebateOutput], role: DebateRole) -> float | None:
        for out in outputs:
            if out.role == role:
                return out.risk_score
        return None

    @staticmethod
    def _build_action_plan(scope: str, context: dict[str, Any]) -> ActionPlan:
        """Build an action plan from a template based on the policy scope."""
        templates = _ACTION_TEMPLATES.get(scope, [])
        if not templates:
            return ActionPlan(steps=[])

        steps = []
        for tmpl in templates:
            args = {}
            for k, v in tmpl.get("args", {}).items():
                if isinstance(v, str) and v.startswith("{") and v.endswith("}"):
                    key = v[1:-1]
                    args[k] = context.get(key, context.get(f"account_profile.{key}", ""))
                else:
                    args[k] = v
            steps.append(
                ActionStep(
                    tool=tmpl["tool"],
                    args=args,
                    timeout=tmpl.get("timeout", 30),
                    on_fail=tmpl.get("on_fail", "STOP"),
                )
            )
        return ActionPlan(steps=steps)
