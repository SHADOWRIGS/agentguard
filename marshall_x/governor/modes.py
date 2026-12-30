"""Intervention modes: how a policy's verdict is applied.

The Governor decides; the mode only says what happens with that decision. A mode can
make the outcome stricter (confirm), add advice (guide) or mark a trial (monitor). It
never turns a DENY or an ESCALATE into an ALLOW, so no mode opens a path the rules
closed. ``monitor`` exists for trial runs: when actions really execute it is applied
as ``enforce``.
"""

from __future__ import annotations

from marshall_x.governor.dsl import Policy
from marshall_x.models import ActionPlan, Decision, Verdict

ENFORCE, CONFIRM, GUIDE, MONITOR = "enforce", "confirm", "guide", "monitor"


def apply_mode(decision: Decision, policy: Policy | None, *, dry_run: bool) -> dict[str, str]:
    """Apply ``policy.mode`` to ``decision`` in place, before it is signed.

    Returns what goes into the vault beside the decision: the mode that was in effect
    and, for ``guide``, the approved alternative to show the agent and the operator."""
    mode = policy.mode if policy is not None else ENFORCE
    if mode == MONITOR and not dry_run:
        mode = ENFORCE  # live actions are never left unblocked
    info: dict[str, str] = {"mode": mode}

    if mode == CONFIRM and decision.verdict == Verdict.ALLOW:
        decision.verdict = Verdict.ESCALATE
        decision.matched_rule = f"mode_confirm:{decision.matched_rule}"
        decision.allowed_tools = []
        decision.action_plan = ActionPlan()
    elif mode == GUIDE and decision.verdict != Verdict.ALLOW and policy is not None and policy.guide_to:
        info["guidance"] = policy.guide_to
    return info
