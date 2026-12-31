"""Cost and value intelligence for agents, computed from the vault.

For each agent and intent the report gives: calls, model/tool spend the agent
declared (``estimated_cost_usd``), how many actions ran automatically, how much
human time those saved (minutes per intent, configurable), how much money at
stake was stopped by a DENY, and the ratio of value to spend.

Inputs are only what the vault records, so the numbers can be re-derived by an
auditor. Minutes saved and the hourly rate are the customer's own assumptions
(``MARSHALL_X_VALUE_MINUTES`` as ``intent_prefix=minutes,...`` and
``MARSHALL_X_VALUE_HOURLY_USD``); the report prints them next to the result.
"""

from __future__ import annotations

import math
import os
from collections import defaultdict
from typing import Any

DEFAULT_MINUTES = {"payment": 6.0, "fin": 6.0, "iam": 10.0, "support": 4.0, "travel": 8.0,
                   "scm": 5.0, "mcp": 2.0, "": 3.0}


def amount_at_stake(args: dict[str, Any]) -> float | None:
    """The largest finite ``amount`` found one or two levels deep (``x.amount``)."""
    best = None
    for k, v in (args or {}).items():
        vals = [v] if k == "amount" else ([v.get("amount")] if isinstance(v, dict) else [])
        for a in vals:
            if isinstance(a, (int, float)) and not isinstance(a, bool) and math.isfinite(a) and a > 0:
                best = a if best is None else max(best, a)
    return float(best) if best is not None else None


def _minutes_table() -> dict[str, float]:
    table = dict(DEFAULT_MINUTES)
    for part in os.environ.get("MARSHALL_X_VALUE_MINUTES", "").split(","):
        k, sep, v = part.partition("=")
        try:
            if sep:
                table[k.strip().lower()] = max(0.0, float(v))
        except ValueError:
            continue
    return table


def _minutes_for(intent: str, table: dict[str, float]) -> float:
    best = ""
    for prefix in table:
        if prefix and (intent == prefix or intent.startswith(prefix + ".")) and len(prefix) > len(best):
            best = prefix
    return table[best]


def cost_value_report(vault, tenant: str = "default") -> dict[str, Any]:
    table = _minutes_table()
    try:
        hourly = max(0.0, float(os.environ.get("MARSHALL_X_VALUE_HOURLY_USD", "45")))
    except ValueError:
        hourly = 45.0
    rows: dict[tuple[str, str], dict[str, float]] = defaultdict(lambda: defaultdict(float))
    for e in vault.all_entries():
        if str(getattr(e.event_type, "value", e.event_type)) != "decision":
            continue
        p = e.payload
        if p.get("tenant_id", "default") != tenant or "agent_id" not in p:
            continue
        r = rows[(str(p["agent_id"]), str(p.get("intent", "")))]
        r["calls"] += 1
        r["spend_usd"] += float(p.get("call_cost_usd") or 0.0)
        v = p.get("verdict")
        if v == "ALLOW" and p.get("enforced", True):
            r["automated"] += 1
        elif v == "DENY":
            r["denied"] += 1
            r["blocked_exposure"] += float(p.get("amount_at_stake") or 0.0)
        elif v == "ESCALATE":
            r["escalated"] += 1
    out, agents = [], defaultdict(lambda: defaultdict(float))
    for (agent, intent), r in sorted(rows.items()):
        minutes = _minutes_for(intent, table)
        value = r["automated"] * minutes / 60.0 * hourly
        row = {"agent_id": agent, "intent": intent, **{k: round(v, 4) for k, v in r.items()},
               "minutes_per_action": minutes, "time_saved_hours": round(r["automated"] * minutes / 60.0, 2),
               "value_usd": round(value, 2)}
        row["value_to_spend"] = round(value / r["spend_usd"], 1) if r["spend_usd"] > 0 else None
        out.append(row)
        a = agents[agent]
        for k in ("calls", "spend_usd", "automated", "denied", "escalated", "blocked_exposure", "value_usd"):
            a[k] += row.get(k, 0.0) or 0.0
    by_agent = [{"agent_id": k, **{m: round(v, 2) for m, v in a.items()},
                 "value_to_spend": round(a["value_usd"] / a["spend_usd"], 1) if a["spend_usd"] > 0 else None}
                for k, a in sorted(agents.items(), key=lambda kv: -kv[1]["value_usd"])]
    totals = {k: round(sum(a[k] for a in by_agent), 2)
              for k in ("calls", "spend_usd", "automated", "denied", "escalated", "blocked_exposure", "value_usd")}
    return {"tenant_id": tenant, "assumptions": {"hourly_usd": hourly, "minutes_per_action": table},
            "totals": totals, "by_agent": by_agent, "by_intent": out}
