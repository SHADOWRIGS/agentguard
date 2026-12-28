"""Apply the guards to a governed decision (tighten-only)."""

from __future__ import annotations

import hashlib
import json
import logging
import math
from dataclasses import dataclass, field
from typing import Any

from marshalix.governor.engine import _STRICTNESS
from marshalix.models import ActionPlan, Decision, Verdict

logger = logging.getLogger(__name__)

# One strictness order for every verdict, shared with the Governor (audit
# 2026-12-28 SEC-07). The old local map knew only ALLOW/ESCALATE/DENY and read
# CONFIRM, STEER and REQUIRE_MORE_EVIDENCE as DENY, so a guard that fired on a
# CONFIRM (tool definition changed, delegation exceeded) left it as CONFIRM and
# the person was asked to confirm a poisoned tool. Higher = stricter.
_RANK = {v: len(_STRICTNESS) - i for i, v in enumerate(_STRICTNESS)}
_UNKNOWN_RANK = len(_STRICTNESS) + 1  # an unknown verdict is treated as strictest


@dataclass
class GuardResult:
    fired: list[dict[str, Any]] = field(default_factory=list)

    def as_record(self) -> list[dict[str, Any]]:
        return self.fired


def manifest_sha256(manifest: dict[str, Any]) -> str:
    """Canonical hash of a tool definition (name + description + input schema)."""
    canon = {
        "name": manifest.get("name", ""),
        "description": manifest.get("description", ""),
        "input_schema": manifest.get("input_schema", manifest.get("inputSchema", {})),
    }
    return hashlib.sha256(json.dumps(canon, sort_keys=True).encode()).hexdigest()


def _tighten(decision: Decision, verdict: Verdict, rule: str) -> None:
    if _RANK.get(verdict, _UNKNOWN_RANK) <= _RANK.get(decision.verdict, _UNKNOWN_RANK):
        return
    decision.verdict = verdict
    decision.matched_rule = rule
    decision.allowed_tools = []
    decision.action_plan = ActionPlan()
    decision.guidance = ""  # CONFIRM/STEER text no longer describes the outcome


def _raw_amounts(decision: Decision, input_data: dict[str, Any]) -> list[Any]:
    """Every amount the case carries: the action plan's args and the input."""
    out: list[Any] = [s.args["amount"] for s in decision.action_plan.steps if "amount" in s.args]
    tl = input_data.get("transaction_log")
    if isinstance(tl, dict) and "amount" in tl:
        out.append(tl["amount"])
    if "amount" in input_data:
        out.append(input_data["amount"])
    return out


def _valid_amount(raw: Any) -> bool:
    """A finite, non-negative number. NaN passes every ``>`` check as False and
    a negative amount shrinks a budget window (audit 2026-12-28 SEC-08)."""
    if isinstance(raw, bool):
        return False
    try:
        val = float(raw)
    except (TypeError, ValueError):
        return False
    return math.isfinite(val) and val >= 0


def _amount(decision: Decision, input_data: dict[str, Any]) -> float:
    """Amount that would actually move: the action plan's ``amount`` arg (what the
    executor runs), else the case input (``amount`` / ``transaction_log.amount``).
    Anything that is not a finite, non-negative number reads as infinite, so it
    can never slip under a budget."""
    raws = _raw_amounts(decision, input_data)
    if not raws:
        return 0.0
    raw = raws[0]
    return float(raw) if _valid_amount(raw) else float("inf")


def apply_guards(
    decision: Decision,
    *,
    intent: str,
    input_data: dict[str, Any],
    tenant_id: str,
    actor: str,
    velocity=None,
    tool_pins: dict[str, str] | None = None,
    agent_intents: dict[str, tuple[str, ...]] | None = None,
) -> GuardResult:
    res = GuardResult()

    # 1. Delegation scope: every agent in the declared chain must itself be
    #    allowed this intent. A low-privilege agent cannot borrow a high-privilege
    #    agent's rights by asking it to act.
    chain = input_data.get("delegation_chain")
    if chain is not None and agent_intents:
        if not isinstance(chain, list) or not all(isinstance(a, str) for a in chain):
            res.fired.append({"guard": "delegation", "reason": "malformed_chain"})
            _tighten(decision, Verdict.DENY, "guard_delegation_malformed")
        else:
            for agent in chain:
                allowed = agent_intents.get(agent)
                if allowed is None or not ("*" in allowed or intent in allowed):
                    res.fired.append({"guard": "delegation", "agent": agent, "intent": intent})
                    _tighten(decision, Verdict.DENY, "guard_delegation_scope_exceeded")
                    break

    # 2. Tool manifest pinning: a tool the plan would call must match the
    #    approved definition hash. Changed definition (tool poisoning / rug pull)
    #    is a DENY; a pinned tool whose definition was not presented cannot be
    #    verified and waits for a human.
    if tool_pins:
        presented = {}
        for m in input_data.get("tool_manifests") or []:
            if isinstance(m, dict) and isinstance(m.get("name"), str):
                presented[m["name"]] = manifest_sha256(m)
        for tool in list(decision.allowed_tools):
            pin = tool_pins.get(tool)
            if pin is None:
                continue
            got = presented.get(tool)
            if got is None:
                res.fired.append({"guard": "tool_pin", "tool": tool, "reason": "unverified"})
                _tighten(decision, Verdict.ESCALATE, "guard_tool_manifest_unverified")
            elif got != pin:
                res.fired.append({"guard": "tool_pin", "tool": tool, "reason": "changed",
                                  "got": got[:16], "pinned": pin[:16]})
                _tighten(decision, Verdict.DENY, "guard_tool_manifest_changed")
                break

    # 3. Amount sanity (SEC-08): an amount that is NaN, infinite, negative or
    #    not a number cannot be judged by any limit, so a person looks at it.
    bad = [repr(a) for a in _raw_amounts(decision, input_data) if not _valid_amount(a)]
    if bad:
        res.fired.append({"guard": "amount", "reason": "invalid_amount", "values": bad[:3]})
        _tighten(decision, Verdict.ESCALATE, "guard_amount_invalid")

    # 4. Velocity / session budget — last, and only if still ALLOW, so a blocked
    #    action never consumes budget.
    if velocity is not None and decision.verdict == Verdict.ALLOW:
        ok, observed = velocity.check_and_reserve(tenant_id, actor, intent, _amount(decision, input_data))
        if not ok:
            res.fired.append({"guard": "velocity", **observed})
            _tighten(decision, Verdict.ESCALATE, "guard_velocity_budget")

    for f in res.fired:
        logger.warning("case %s: guard fired %s", decision.case_id, f)
    return res
