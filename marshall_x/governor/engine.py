"""Deterministic Governor engine — no LLM, no randomness, no network."""

from __future__ import annotations

import ast
import operator
from typing import Any

from marshall_x.governor.dsl import Policy
from marshall_x.models import (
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


def _truth(value: Any) -> bool:
    """Strict truth value (MARSHALL_X_RULES.md section 2: no silent coercion).

    Only a real boolean may stand where a rule expects one. Python would read
    the string "false", "NO" or "0" as True, so ``not dual_control`` with
    ``dual_control="false"`` used to skip the deny rule. A missing field is
    already False (deny rules) or an error (allow rules) before it gets here.
    Anything else raises, and the Governor fails closed on a rule it cannot
    evaluate (deny/steer -> rule_error, allow -> no match)."""
    if isinstance(value, bool):
        return value
    raise TypeError(f"non-boolean value in a boolean position: {type(value).__name__}")


class _SafeEvaluator:
    """Evaluate a simple boolean expression against a flat context dict.

    Allowed nodes: Compare, BoolOp (and/or), UnaryOp (not), Name, Constant,
    and the ``in`` / ``not in`` containment operators.
    """

    def __init__(self, context: dict[str, Any], *, strict_missing: bool = False) -> None:
        self.ctx = context
        # strict_missing: a name that is not in the evidence is an error, not
        # False. Used for allow rules (2026-12-29 stand): "x == False" or
        # "x >= 0" must never be satisfied by a field that is simply absent.
        self.strict_missing = strict_missing

    def evaluate(self, expr: str) -> bool:
        tree = ast.parse(expr.strip(), mode="eval")
        return _truth(self._visit(tree.body))

    def _visit(self, node: ast.AST) -> Any:
        match node:
            case ast.Expression(body=body):
                return self._visit(body)
            case ast.BoolOp(op=op, values=values):
                fn = _BOOL_OPS.get(type(op))
                if fn is None:
                    raise ValueError(f"unsupported bool op: {type(op).__name__}")
                return fn(_truth(self._visit(v)) for v in values)
            case ast.UnaryOp(op=ast.Not(), operand=operand):
                return not _truth(self._visit(operand))
            case ast.Compare(left=left, ops=ops, comparators=comparators):
                return self._eval_compare(left, ops, comparators)
            case ast.Name(id=name):
                if name not in self.ctx and name not in ("True", "False", "None"):
                    if self.strict_missing:
                        raise ValueError(f"missing evidence field: {name}")
                    return False
                return self.ctx.get(name, False)
            case ast.Constant(value=value):
                return value
            case ast.List(elts=elts) | ast.Tuple(elts=elts) | ast.Set(elts=elts):
                # literal collections for `x in [...]`; only constants inside
                if len(elts) > 256 or not all(isinstance(e, ast.Constant) for e in elts):
                    raise ValueError("a list in a rule may hold up to 256 constants only")
                return tuple(e.value for e in elts)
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
                    # Allow rules are type-strict: Python lets False <= 1 and
                    # True == 1 hold, so a boolean sent where a count or amount
                    # belongs would satisfy "changes_30d <= 1". Found by the
                    # differential check against Cedar (audit/interop_diff.py).
                    if self.strict_missing and isinstance(left_val, bool) != isinstance(right_val, bool):
                        raise TypeError("boolean compared with a non-boolean in an allow rule")
                    if not fn(left_val, right_val):
                        return False
            left_val = right_val
        return True


def safe_eval(expr: str, context: dict[str, Any], *, strict_missing: bool = False) -> bool:
    return _SafeEvaluator(context, strict_missing=strict_missing).evaluate(expr)


# --- Governor ---


# Most restrictive first. Used by ``strictest`` to combine several decisions
# (e.g. the Governor's own verdict with an outside reviewer's) so the strictest
# always wins — a permissive verdict can never override a restrictive one.
_STRICTNESS = [
    Verdict.DENY,
    Verdict.STEER,  # nothing runs, the agent has to change its request
    Verdict.REQUIRE_MORE_EVIDENCE,
    Verdict.ESCALATE,
    Verdict.CONFIRM,  # nothing runs until the requester confirms this exact plan
    Verdict.ALLOW,
]


def strictest(*decisions: Decision) -> Decision:
    """Return the most restrictive decision; on a tie the first one wins."""
    if not decisions:
        raise ValueError("strictest() needs at least one decision")
    return min(decisions, key=lambda d: _STRICTNESS.index(d.verdict))


# Tiers that are explicitly recognized as low-risk (non-privileged). Anything
# else — a different string, a wrong type (dict/list/int), a typo, or a missing
# value — is treated as privileged, so a high-risk account cannot dodge a
# privilege deny rule via type confusion (e.g. tier={"$ne":"privileged"}).
_KNOWN_NON_PRIVILEGED_TIERS = {"standard", "basic", "free", "trial"}


def _derive_signals(ctx: dict[str, Any]) -> None:
    """Compute deterministic, Governor-owned signals from structured facts.
    These are the only travel/risk signals a policy may base a decision on."""
    dist = ctx.get("geoip_distance_km")
    if dist is None:
        dist = ctx.get("geoip_max_distance_km")
    countries = ctx.get("geoip_countries_10min")
    if dist is not None:
        try:
            plausible = float(dist) < 500 and (countries is None or float(countries) <= 2)
        except (TypeError, ValueError):
            plausible = False
        ctx["derived_travel_plausible"] = plausible

    # Fail-closed privilege signal (closes a type-confusion policy bypass): a
    # privilege deny rule written as `tier == 'privileged'` is dodged by sending
    # a non-string tier. The Governor decides "is this account privileged?"
    # ITSELF: an account is non-privileged ONLY when its tier is a recognized
    # low-risk scalar string; every other value is privileged. Policies compare
    # against this derived signal instead of the raw, attacker-shaped tier.
    if "account_profile" in ctx or "account_profile_tier" in ctx:
        tier = ctx.get("account_profile_tier")
        ctx["account_tier_privileged"] = not (
            isinstance(tier, str) and tier.strip().lower() in _KNOWN_NON_PRIVILEGED_TIERS
        )


def _build_context(
    bundle: EvidenceBundle,
    debate_outputs: list[DebateOutput] | None = None,
) -> dict[str, Any]:
    """The context policy rules are evaluated against: evidence facts and the
    signals the Governor derives from them, and nothing else.

    Debate outputs are deliberately NOT part of it (audit 2026-12-28 SEC-04):
    model risk scores, flags and claims go to :func:`advisory_context`, which is
    shown to people and recorded, but never decides a verdict. The parameter is
    kept for call-site compatibility and ignored.
    """
    del debate_outputs
    ctx: dict[str, Any] = {}

    for fact in bundle.facts:
        prefix = fact.type
        value = fact.value
        # Collectors wrap a scalar fact as {"raw": x}. Expose BOTH the flattened
        # "<type>_raw" key the policies read AND the bare "<type>" name as the
        # scalar itself — otherwise a rule reading the bare name would get a
        # non-empty {"raw": False} dict and read it as TRUE (a silent bypass).
        if isinstance(value, dict) and set(value) == {"raw"}:
            scalar = value["raw"]
            ctx[f"{prefix}_raw"] = scalar
            ctx[prefix] = scalar
            continue
        if isinstance(value, dict):
            for k, v in value.items():
                ctx[f"{prefix}_{k}"] = v
        ctx[prefix] = value

    # Deterministic signals the Governor derives ITSELF from structured facts
    # (H4 / audit F-04). Policies base allow/deny on these; LLM-produced
    # risk_flags stay advisory only (exposed below for visibility, never as the
    # basis of a rule) so a manipulated model cannot flip a security decision.
    _derive_signals(ctx)
    return ctx


def advisory_context(
    bundle: EvidenceBundle,
    debate_outputs: list[DebateOutput],
    role_conflict_threshold: float = 0.5,
) -> dict[str, Any]:
    """What the debate models said, for reviewers and the audit trail.

    Never passed to policy rules. ``role_conflict`` marks a strong disagreement
    between analyst and adversary so the console can point a person at it; it
    does not move the verdict, so a prompt injection that makes the models
    disagree cannot flood the human queue.
    """
    adv: dict[str, Any] = {}
    valid_evidence_ids = {f.id for f in bundle.facts}
    scores: dict[str, float] = {}
    for out in debate_outputs:
        role = out.role.value
        adv[f"{role}_proposed_action"] = out.proposed_action
        adv[f"{role}_risk_score"] = out.risk_score
        adv[f"{role}_confidence"] = out.confidence
        scores[role] = out.risk_score
        for flag in out.risk_flags:
            adv[f"{role}_risk_flag_{flag}"] = True
        for claim in out.claims:
            if all(eid in valid_evidence_ids for eid in claim.evidence_ids):
                for eid in claim.evidence_ids:
                    adv[f"claim_{eid}_{claim.claim}"] = claim.confidence
    a, b = scores.get(Role.ANALYST.value), scores.get(Role.ADVERSARY.value)
    if a is not None and b is not None:
        spread = abs(a - b)
        adv["role_conflict_spread"] = round(spread, 4)
        adv["role_conflict"] = spread > role_conflict_threshold
    return adv


def _build_action_plan(
    policy: Policy,
    decision_verdict: Verdict,
    context: dict[str, Any] | None = None,
) -> ActionPlan:
    if decision_verdict != Verdict.ALLOW:
        return ActionPlan()
    scope = policy.scope
    if scope.startswith("action."):
        tool_name = scope.removeprefix("action.")
        ctx = context or {}
        args = {arg: ctx[name] for arg, name in policy.args_from.items() if name in ctx}
        return ActionPlan(steps=[ActionStep(tool=tool_name, args=args)])
    return ActionPlan()


def _confirm_rule(policy: Policy, ctx: dict[str, Any]) -> dict[str, Any] | None:
    """Verdict fields when an allowed action must wait for the requester, else None.

    The plan stays on the decision, signed, so the person confirms exactly what will run.
    A confirm rule that cannot be evaluated sends the case to a human: fail closed.
    """
    for rule in policy.confirm_if:
        try:
            if safe_eval(rule.when, ctx):
                return {"verdict": Verdict.CONFIRM, "matched_rule": rule.id, "guidance": rule.guidance}
        except (ValueError, SyntaxError, TypeError):
            return {"verdict": Verdict.ESCALATE, "matched_rule": f"rule_error:{rule.id}"}
    return None


class GovernorEngine:
    def __init__(
        self,
        policies: dict[str, Policy] | None = None,
        policies_dir: str | None = None,
        role_conflict_threshold: float = 0.5,
    ) -> None:
        self.role_conflict_threshold = role_conflict_threshold
        self.policies: dict[str, Policy] = policies or {}
        if policies_dir:
            from marshall_x.governor.dsl import load_policies_dir
            self.policies.update(load_policies_dir(policies_dir))

    def find_policy(self, intent: str) -> Policy | None:
        """Match an intent to its policy. Unknown intents get None, never a guess."""
        tool_name = intent.split(".")[-1]
        for policy in self.policies.values():
            if intent in policy.intents:
                return policy
        for policy in self.policies.values():
            scope_tool = policy.scope.removeprefix("action.")
            if scope_tool == tool_name:
                return policy
        return None

    def govern(
        self,
        bundle: EvidenceBundle,
        debate_outputs: list[DebateOutput],
        policy: Policy | None = None,
    ) -> Decision:
        if policy is None:
            return Decision(
                case_id=bundle.case_id,
                policy_id="none",
                policy_version=0,
                verdict=Verdict.ESCALATE,
                matched_rule="no_matching_policy" if self.policies else "no_policy_loaded",
            )
        base = {
            "case_id": bundle.case_id,
            "policy_id": policy.policy_id,
            "policy_version": policy.version,
            "evidence_bundle_hash": bundle.bundle_hash,
        }

        present_types = {f.type for f in bundle.facts}
        missing = [t for t in policy.required_evidence if t not in present_types]
        if missing:
            return Decision(
                **base,
                verdict=Verdict.REQUIRE_MORE_EVIDENCE,
                matched_rule=f"missing:{','.join(missing)}",
            )

        ctx = _build_context(bundle)
        base["advisory"] = advisory_context(
            bundle, debate_outputs, self.role_conflict_threshold
        )

        for rule in policy.deny_if:
            try:
                if safe_eval(rule.when, ctx):
                    return Decision(**base, verdict=Verdict.DENY, matched_rule=rule.id)
            except (ValueError, SyntaxError, TypeError):
                # A deny rule we cannot evaluate must not be skipped: fail closed.
                return Decision(
                    **base,
                    verdict=Verdict.ESCALATE,
                    matched_rule=f"rule_error:{rule.id}",
                )

        for rule in policy.steer_if:
            try:
                if safe_eval(rule.when, ctx):
                    return Decision(**base, verdict=Verdict.STEER, matched_rule=rule.id,
                                    guidance=rule.guidance)
            except (ValueError, SyntaxError, TypeError):
                # Steer is a restriction: one we cannot evaluate fails closed like a deny rule.
                return Decision(**base, verdict=Verdict.ESCALATE, matched_rule=f"rule_error:{rule.id}")

        # Model disagreement (role_conflict) used to force ESCALATE here, which
        # let injected text in the evidence push any case into the human queue.
        # It is now advisory only: see advisory_context() and Decision.advisory.

        for rule in policy.allow_if:
            try:
                # An allow rule only matches on evidence that is present: a
                # missing field never reads as False / 0 (fail closed).
                if safe_eval(rule.when, ctx, strict_missing=True):
                    plan = _build_action_plan(policy, Verdict.ALLOW, ctx)
                    tool_names = [s.tool for s in plan.steps]
                    held = _confirm_rule(policy, ctx)
                    if held is not None and held["verdict"] == Verdict.ESCALATE:
                        return Decision(**base, **held)
                    if held is not None:
                        return Decision(**base, **held, allowed_tools=tool_names, action_plan=plan)
                    return Decision(
                        **base,
                        verdict=Verdict.ALLOW,
                        matched_rule=rule.id,
                        allowed_tools=tool_names,
                        action_plan=plan,
                    )
            except (ValueError, SyntaxError, TypeError):
                continue

        # Nothing matched: fail through to the policy's configured default.
        # "deny" fails fully closed; "escalate" (default) sends it to a human.
        if policy.default == "deny":
            return Decision(
                **base,
                verdict=Verdict.DENY,
                matched_rule="default_deny",
            )
        return Decision(
            **base,
            verdict=Verdict.ESCALATE,
            matched_rule="no_rule_matched",
        )
