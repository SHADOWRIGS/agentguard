"""Deterministic Governor engine — no LLM, no randomness, no network."""

from __future__ import annotations

import ast
import operator
from typing import Any

from agentguard.governor.dsl import Policy
from agentguard.models import (
    ActionPlan,
    ActionStep,
    DebateOutput,
    Decision,
    EvidenceBundle,
    Role,
    Verdict,
)

# --- Safe expression evaluator (AST-based, no eval) ---

_CMP_OPS: dict[type, Any] = {
    ast.Eq: operator.eq,
    ast.NotEq: operator.ne,
    ast.Lt: operator.lt,
    ast.LtE: operator.le,
    ast.Gt: operator.gt,
    ast.GtE: operator.ge,
}

_BOOL_OPS: dict[type, Any] = {
    ast.And: all,
    ast.Or: any,
}


class _SafeEvaluator:
    """Evaluate a simple boolean expression against a flat context dict.

    Allowed nodes: Compare, BoolOp (and/or), UnaryOp (not), Name, Constant,
    and the ``in`` / ``not in`` containment operators.
    """

    def __init__(self, context: dict[str, Any]) -> None:
        self.ctx = context

    def evaluate(self, expr: str) -> bool:
        tree = ast.parse(expr.strip(), mode="eval")
        return bool(self._visit(tree.body))

    def _visit(self, node: ast.AST) -> Any:
        match node:
            case ast.Expression(body=body):
                return self._visit(body)
            case ast.BoolOp(op=op, values=values):
                fn = _BOOL_OPS.get(type(op))
                if fn is None:
                    raise ValueError(f"unsupported bool op: {type(op).__name__}")
                return fn(self._visit(v) for v in values)
            case ast.UnaryOp(op=ast.Not(), operand=operand):
                return not self._visit(operand)
            case ast.Compare(left=left, ops=ops, comparators=comparators):
                return self._eval_compare(left, ops, comparators)
            case ast.Name(id=name):
                return self.ctx.get(name, False)
            case ast.Constant(value=value):
                return value
            case ast.Attribute(value=val, attr=attr):
                obj = self._visit(val)
                if isinstance(obj, dict):
                    return obj.get(attr, False)
                return getattr(obj, attr, False)
            case _:
                raise ValueError(f"unsupported AST node: {type(node).__name__}")

    def _eval_compare(
        self,
        left: ast.AST,
        ops: list[ast.cmpop],
        comparators: list[ast.AST],
    ) -> bool:
        left_val = self._visit(left)
        for op_node, comp_node in zip(ops, comparators):
            right_val = self._visit(comp_node)
            match op_node:
                case ast.In():
                    if not hasattr(right_val, "__contains__"):
                        return False
                    if left_val not in right_val:
                        return False
                case ast.NotIn():
                    if not hasattr(right_val, "__contains__"):
                        return True
                    if left_val in right_val:
                        return False
                case _:
                    fn = _CMP_OPS.get(type(op_node))
                    if fn is None:
                        raise ValueError(f"unsupported compare op: {type(op_node).__name__}")
                    if not fn(left_val, right_val):
                        return False
            left_val = right_val
        return True


def safe_eval(expr: str, context: dict[str, Any]) -> bool:
    return _SafeEvaluator(context).evaluate(expr)


# --- Governor ---


def _build_context(
    bundle: EvidenceBundle,
    debate_outputs: list[DebateOutput],
) -> dict[str, Any]:
    """Flatten evidence facts and validated debate claims into a dict."""
    ctx: dict[str, Any] = {}

    # Whole facts first, flattened fields second: a fact *named*
    # "account_profile_tier" must not shadow the tier inside account_profile.
    for fact in bundle.facts:
        # Collectors wrap scalars as {"raw": x}. Unwrap, otherwise a fact whose
        # value is False would read as true (a non-empty dict) in a rule.
        is_scalar = isinstance(fact.value, dict) and set(fact.value) == {"raw"}
        ctx[fact.type] = fact.value["raw"] if is_scalar else fact.value
    for fact in bundle.facts:
        if isinstance(fact.value, dict):
            for k, v in fact.value.items():
                ctx[f"{fact.type}_{k}"] = v

    valid_evidence_ids = {f.id for f in bundle.facts}

    for out in debate_outputs:
        role = out.role.value
        ctx[f"{role}_proposed_action"] = out.proposed_action
        ctx[f"{role}_risk_score"] = out.risk_score
        ctx[f"{role}_confidence"] = out.confidence

        for flag in out.risk_flags:
            ctx[f"{role}_risk_flag_{flag}"] = True

        for claim in out.claims:
            if all(eid in valid_evidence_ids for eid in claim.evidence_ids):
                for eid in claim.evidence_ids:
                    ctx[f"claim_{eid}_{claim.claim}"] = claim.confidence

    return ctx


# A malformed rule or a value of an unexpected type.
_RULE_ERRORS = (ValueError, SyntaxError, TypeError, RecursionError)

# Most restrictive first.
_STRICTNESS = [
    Verdict.DENY,
    Verdict.REQUIRE_MORE_EVIDENCE,
    Verdict.ESCALATE,
    Verdict.ALLOW,
]


def strictest(*decisions: Decision) -> Decision:
    """The most restrictive decision; the first one wins a tie."""
    return min(decisions, key=lambda d: _STRICTNESS.index(d.verdict))


def _build_action_plan(
    policy: Policy, decision_verdict: Verdict, args: dict[str, Any] | None = None
) -> ActionPlan:
    if decision_verdict != Verdict.ALLOW:
        return ActionPlan()
    scope = policy.scope
    if scope.startswith("action."):
        tool_name = scope.removeprefix("action.")
        return ActionPlan(steps=[ActionStep(tool=tool_name, args=dict(args or {}))])
    return ActionPlan()


class GovernorEngine:
    def __init__(
        self,
        policies: dict[str, Policy] | None = None,
        policies_dir: str | None = None,
    ) -> None:
        self.policies: dict[str, Policy] = policies or {}
        if policies_dir:
            from agentguard.governor.dsl import load_policies_dir
            self.policies.update(load_policies_dir(policies_dir))

    def find_policy(self, intent: str) -> Policy | None:
        tool_name = intent.split(".")[-1] if "." in intent else intent
        for policy in self.policies.values():
            scope_tool = policy.scope.removeprefix("action.")
            if scope_tool == tool_name:
                return policy
        # No near matches and no default policy: an intent nobody wrote a policy
        # for must not be judged by somebody else's rules.
        return None

    def govern(
        self,
        bundle: EvidenceBundle,
        debate_outputs: list[DebateOutput],
        policy: Policy | None = None,
        args: dict[str, Any] | None = None,
    ) -> Decision:
        if policy is None:
            if not self.policies:
                return Decision(
                    case_id=bundle.case_id,
                    policy_id="none",
                    policy_version=0,
                    verdict=Verdict.ESCALATE,
                    matched_rule="no_policy_loaded",
                )
            return Decision(
                case_id=bundle.case_id,
                policy_id="none",
                policy_version=0,
                verdict=Verdict.DENY,
                matched_rule="no_policy_for_intent",
            )
        base = {
            "case_id": bundle.case_id,
            "policy_id": policy.policy_id,
            "policy_version": policy.version,
        }

        present_types = {f.type for f in bundle.facts}
        missing = [t for t in policy.required_evidence if t not in present_types]
        if missing:
            return Decision(
                **base,
                verdict=Verdict.REQUIRE_MORE_EVIDENCE,
                matched_rule=f"missing:{','.join(missing)}",
            )

        ctx = _build_context(bundle, debate_outputs)

        for rule in policy.deny_if:
            try:
                if safe_eval(rule.when, ctx):
                    return Decision(**base, verdict=Verdict.DENY, matched_rule=rule.id)
            except _RULE_ERRORS:
                # A deny rule that cannot be evaluated has not been passed.
                return Decision(
                    **base,
                    verdict=Verdict.ESCALATE,
                    matched_rule=f"rule_error:{rule.id}",
                )

        analyst_score: float | None = None
        adversary_score: float | None = None
        for out in debate_outputs:
            if out.role == Role.ANALYST:
                analyst_score = out.risk_score
            elif out.role == Role.ADVERSARY:
                adversary_score = out.risk_score
        if (
            analyst_score is not None
            and adversary_score is not None
            and abs(analyst_score - adversary_score) > 0.5
        ):
            return Decision(
                **base,
                verdict=Verdict.ESCALATE,
                matched_rule="role_conflict",
            )

        for rule in policy.allow_if:
            try:
                if safe_eval(rule.when, ctx):
                    plan = _build_action_plan(policy, Verdict.ALLOW, args)
                    tool_names = [s.tool for s in plan.steps]
                    return Decision(
                        **base,
                        verdict=Verdict.ALLOW,
                        matched_rule=rule.id,
                        allowed_tools=tool_names,
                        action_plan=plan,
                    )
            except _RULE_ERRORS:
                continue

        return Decision(
            **base,
            verdict=Verdict.ESCALATE,
            matched_rule="no_rule_matched",
        )
