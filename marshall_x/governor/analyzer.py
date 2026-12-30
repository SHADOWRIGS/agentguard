"""Policy analyzer — catch policy misconfigurations before they ship.

A policy is the security boundary. A typo'd rule, a duplicate id, or an allow
rule that can never be reached because an earlier deny already covers it is a
silent hole: the author thinks a case is governed one way, the engine decides
another. This module inspects a :class:`~marshall_x.governor.dsl.Policy` and
reports such problems.

Two severities:
  * ``error``   — a definite bug (unparseable rule expression, duplicate rule id,
                  invalid ``default``). ``load_policy`` refuses to load it.
  * ``warning`` — a likely mistake (a rule shadowed/unreachable, a redundant
                  duplicate expression, or — in strict mode — a policy whose
                  fail-through default is not ``deny``). Logged; in strict mode
                  (``MARSHALL_X_POLICY_STRICT``) it is promoted to a hard refusal.

The analyzer never evaluates a rule against live data — it reasons structurally,
so it is deterministic and side-effect free.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass

from marshall_x.governor.dsl import Policy

VALID_DEFAULTS = {"deny", "escalate"}


@dataclass(frozen=True)
class PolicyIssue:
    severity: str  # "error" | "warning"
    code: str
    message: str


class PolicyError(ValueError):
    """Raised when a policy has one or more blocking issues."""


def _parses(expr: str) -> bool:
    try:
        ast.parse(expr.strip(), mode="eval")
        return True
    except SyntaxError:
        return False


_ADVISORY_ROLE_PREFIXES = ("analyst_", "adversary_", "compliance_")
_ADVISORY_ROLE_SUFFIXES = ("_risk_score", "_confidence", "_proposed_action")


def is_advisory_name(name: str) -> bool:
    """True for context names produced by the debate models, never by evidence."""
    if name.startswith("claim_") or "_risk_flag_" in name:
        return True
    return name.startswith(_ADVISORY_ROLE_PREFIXES) and name.endswith(_ADVISORY_ROLE_SUFFIXES)


def _names(expr: str) -> set[str]:
    try:
        tree = ast.parse(expr, mode="eval")
    except SyntaxError:
        return set()
    return {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}


def _norm(expr: str) -> str:
    """Normalize a rule expression for shadow comparison (whitespace only — we
    deliberately do NOT reorder operands, to avoid false positives)."""
    return " ".join(expr.split())


def analyze_policy(policy: Policy, *, require_default_deny: bool = False) -> list[PolicyIssue]:
    issues: list[PolicyIssue] = []

    # 1. default must be a known value.
    if policy.default not in VALID_DEFAULTS:
        issues.append(PolicyIssue(
            "error", "bad_default",
            f"default must be one of {sorted(VALID_DEFAULTS)}, got {policy.default!r}",
        ))

    all_rules = [("deny_if", r) for r in policy.deny_if] + \
                [("steer_if", r) for r in policy.steer_if] + \
                [("allow_if", r) for r in policy.allow_if] + \
                [("confirm_if", r) for r in policy.confirm_if]

    # 2. duplicate rule ids (a dup makes audit references ambiguous).
    seen_ids: set[str] = set()
    for _list, rule in all_rules:
        if rule.id in seen_ids:
            issues.append(PolicyIssue(
                "error", "duplicate_rule_id", f"rule id {rule.id!r} is used more than once",
            ))
        seen_ids.add(rule.id)

    # 3. every rule expression must parse.
    for _list, rule in all_rules:
        if not _parses(rule.when):
            issues.append(PolicyIssue(
                "error", "unparseable_rule",
                f"rule {rule.id!r} has an unparseable 'when' expression",
            ))

    # 3b. steer and confirm rules exist to tell someone something: without
    #     guidance a STEER is a DENY with no reason and a CONFIRM asks a blank question.
    for list_name, rule in all_rules:
        if list_name in ("steer_if", "confirm_if") and not rule.guidance.strip():
            issues.append(PolicyIssue(
                "error", "missing_guidance",
                f"{list_name} rule {rule.id!r} needs 'guidance': the text shown to the agent or the person",
            ))
    if policy.confirm_if and not policy.allow_if:
        issues.append(PolicyIssue(
            "warning", "unreachable_confirm",
            "confirm_if rules are checked only after an allow rule matched, and this policy has none",
        ))

    # 3c. rules may read evidence only (audit 2026-12-28 SEC-04). Names that
    #     come from the debate models (risk scores, flags, claims, proposed
    #     actions) are advisory: a rule built on them would let a manipulated or
    #     prompt-injected model change a security verdict.
    for list_name, rule in all_rules:
        for name in sorted(_names(rule.when)):
            if is_advisory_name(name):
                issues.append(PolicyIssue(
                    "error", "advisory_signal_in_rule",
                    f"{list_name} rule {rule.id!r} reads {name!r}, a model-produced "
                    "advisory signal; rules may only read evidence",
                ))

    # 4. shadowing / unreachability.
    #    - deny is evaluated before allow, so an allow rule whose expression is
    #      identical to a deny rule can never fire → unreachable.
    #    - a later rule in the SAME list with an identical expression is redundant.
    deny_exprs = {_norm(r.when): r.id for r in policy.deny_if}
    for rule in policy.allow_if:
        key = _norm(rule.when)
        if key in deny_exprs:
            issues.append(PolicyIssue(
                "warning", "unreachable_allow",
                f"allow rule {rule.id!r} is shadowed by deny rule "
                f"{deny_exprs[key]!r} (identical condition) and can never fire",
            ))
    for rule in policy.steer_if:
        key = _norm(rule.when)
        if key in deny_exprs:
            issues.append(PolicyIssue(
                "warning", "unreachable_steer",
                f"steer rule {rule.id!r} is shadowed by deny rule {deny_exprs[key]!r} and can never fire",
            ))
    for name, rules in (("deny_if", policy.deny_if), ("steer_if", policy.steer_if),
                        ("allow_if", policy.allow_if), ("confirm_if", policy.confirm_if)):
        seen: dict[str, str] = {}
        for rule in rules:
            key = _norm(rule.when)
            if key in seen:
                issues.append(PolicyIssue(
                    "warning", "redundant_rule",
                    f"{name} rule {rule.id!r} duplicates the condition of "
                    f"{seen[key]!r}; the later one is unreachable",
                ))
            else:
                seen[key] = rule.id

    # 5. fail-closed posture (strict mode): a policy should deny, not merely
    #    escalate, when nothing matches.
    if require_default_deny and policy.default != "deny":
        issues.append(PolicyIssue(
            "warning", "default_not_deny",
            f"policy {policy.policy_id!r} fails through to {policy.default!r}; "
            "strict mode requires default: deny",
        ))

    return issues


def errors(issues: list[PolicyIssue]) -> list[PolicyIssue]:
    return [i for i in issues if i.severity == "error"]


def warnings(issues: list[PolicyIssue]) -> list[PolicyIssue]:
    return [i for i in issues if i.severity == "warning"]
