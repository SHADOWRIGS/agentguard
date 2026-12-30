"""48-hour Shadow Scan: what Marshall X *would* have blocked, without stopping anything.

During a pilot the agents run through the middleware in ``mode="shadow"``: every
tool call is evaluated by the real governor and guards and written to the vault,
but the call always goes ahead. After the window this module reads those
decisions back and reports, per tenant: how many calls, how many would have been
blocked or sent to a person, which agents use which tools, which tools and rules
fire most. Agents seen in the vault but not in a known inventory are flagged as
shadow (unregistered) agents.

    python -m marshall_x.discovery.shadow_scan --vault /data/marshall_x.db --tenant bank-a [--hours 48] [--json]
"""

from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from marshall_x.models import VaultEventType

ESCALATION_VERDICTS = ("ESCALATE", "REQUIRE_HUMAN", "REQUIRE_MORE_EVIDENCE", "CONFIRM")


@dataclass
class ShadowSummary:
    tenant_id: str
    window_hours: float = 0.0
    total_calls: int = 0
    would_block: int = 0
    would_escalate: int = 0
    would_allow: int = 0
    agents: dict[str, list[str]] = field(default_factory=dict)
    top_blocked_tools: list[tuple[str, int]] = field(default_factory=list)
    top_escalated_tools: list[tuple[str, int]] = field(default_factory=list)
    top_rules: list[tuple[str, int]] = field(default_factory=list)
    unregistered_agents: list[str] = field(default_factory=list)
    examples: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def build_shadow_report(tenant_id: str, events: list[dict[str, Any]], *,
                        known_agents: set[str] | None = None, examples: int = 10) -> ShadowSummary:
    """Summarise shadow-mode decisions of one tenant (the user's logic, on gateway events:
    ``intent`` is the tool; ``action`` is accepted for older events)."""
    summary = ShadowSummary(tenant_id=tenant_id)
    blocked: Counter[str] = Counter()
    escalated: Counter[str] = Counter()
    rules: Counter[str] = Counter()
    agent_tools: dict[str, set[str]] = defaultdict(set)

    for ev in events:
        if ev.get("tenant_id", "default") != tenant_id or ev.get("mode") != "shadow":
            continue
        summary.total_calls += 1
        agent_id = str(ev.get("agent_id") or "unknown")
        tool = str(ev.get("intent") or ev.get("action") or "unknown")
        agent_tools[agent_id].add(tool)
        verdict = ev.get("verdict")
        rule = str(ev.get("matched_rule") or "")
        if verdict == "DENY":
            summary.would_block += 1
            blocked[tool] += 1
            rules[rule] += 1
        elif verdict in ESCALATION_VERDICTS:
            summary.would_escalate += 1
            escalated[tool] += 1
            rules[rule] += 1
        elif verdict == "ALLOW":
            summary.would_allow += 1
        if verdict != "ALLOW" and len(summary.examples) < examples:
            summary.examples.append({"case_id": ev.get("case_id"), "agent_id": agent_id, "tool": tool,
                                     "verdict": verdict, "rule": rule, "at": ev.get("at")})

    summary.agents = {k: sorted(v) for k, v in sorted(agent_tools.items())}
    summary.top_blocked_tools = blocked.most_common(10)
    summary.top_escalated_tools = escalated.most_common(10)
    summary.top_rules = rules.most_common(10)
    if known_agents is not None:
        summary.unregistered_agents = sorted(a for a in summary.agents if a not in known_agents)
    return summary


def events_from_vault(vault, *, since: datetime | None = None, until: datetime | None = None) -> list[dict[str, Any]]:
    """Decision records of the runtime gateway, as flat events."""
    out = []
    for e in vault.all_entries():
        if e.event_type != VaultEventType.DECISION or "verdict" not in e.payload:
            continue
        ts = e.timestamp if e.timestamp.tzinfo else e.timestamp.replace(tzinfo=UTC)
        if since and ts < since or until and ts > until:
            continue
        p = e.payload
        out.append({"case_id": e.case_id, "tenant_id": p.get("tenant_id", "default"),
                    "agent_id": p.get("agent_id", ""), "intent": p.get("intent", ""),
                    "verdict": p.get("verdict"), "matched_rule": p.get("matched_rule", ""),
                    "mode": p.get("mode", "enforce"), "at": ts.isoformat()})
    return out


def run_shadow_scan(vault, tenant_id: str, *, hours: float = 48, now: datetime | None = None,
                    known_agents: set[str] | None = None) -> ShadowSummary:
    now = now or datetime.now(UTC)
    s = build_shadow_report(tenant_id, events_from_vault(vault, since=now - timedelta(hours=hours), until=now),
                            known_agents=known_agents)
    s.window_hours = hours
    return s


def to_markdown(s: ShadowSummary) -> str:
    pct = (lambda n: f"{100 * n / s.total_calls:.1f}%") if s.total_calls else (lambda n: "0%")
    lines = [f"# Shadow Scan — tenant `{s.tenant_id}`, last {s.window_hours:g} h", "",
             f"- Calls seen: **{s.total_calls}**",
             f"- Would block (DENY): **{s.would_block}** ({pct(s.would_block)})",
             f"- Would send to a person: **{s.would_escalate}** ({pct(s.would_escalate)})",
             f"- Would allow: {s.would_allow}", "", "## Agents and the tools they called", ""]
    lines += [f"- `{a}`: {', '.join(t) or '-'}" for a, t in s.agents.items()] or ["- none"]
    if s.unregistered_agents:
        lines += ["", "## Agents not in the inventory (shadow agents)", ""]
        lines += [f"- `{a}`" for a in s.unregistered_agents]
    lines += ["", "## Tools that would be blocked most", ""]
    lines += [f"- `{t}`: {n}" for t, n in s.top_blocked_tools] or ["- none"]
    lines += ["", "## Rules that fired most", ""]
    lines += [f"- `{r or '-'}`: {n}" for r, n in s.top_rules] or ["- none"]
    lines += ["", "Nothing was stopped during the scan: every call ran. The numbers show what "
              "enforce mode would have done with the same policies."]
    return "\n".join(lines) + "\n"


def _main(argv: list[str] | None = None) -> int:
    from marshall_x.vault.store import VaultStore

    ap = argparse.ArgumentParser(prog="python -m marshall_x.discovery.shadow_scan")
    ap.add_argument("--vault", required=True)
    ap.add_argument("--tenant", default="default")
    ap.add_argument("--hours", type=float, default=48)
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    s = run_shadow_scan(VaultStore(a.vault), a.tenant, hours=a.hours)
    print(json.dumps(s.to_dict(), indent=2) if a.json else to_markdown(s))
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
