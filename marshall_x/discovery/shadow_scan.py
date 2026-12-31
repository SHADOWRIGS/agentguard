"""48-hour Shadow Scan: what Marshall X *would* have blocked, without stopping anything.

During a pilot the agents run through the middleware in ``mode="shadow"``: every
tool call is evaluated by the real governor and guards and written to the vault,
but the call always goes ahead. After the window this module reads those
decisions back and reports, per tenant: how many calls, how many would have been
blocked or sent to a person, which agents use which tools, which tools and rules
fire most. Agents seen in the vault but not in a known inventory are flagged as
shadow (unregistered) agents.

    python -m marshall_x.discovery.shadow_scan --vault /data/marshall_x.db --tenant bank-a [--hours 48] [--json]

The 48-hour window itself is a record in the vault (:class:`ShadowWindows`,
``POST /api/shadow/start``): it fixes when the pilot started and ends, the
report (``GET /api/shadow/report``) counts only shadow calls inside it, and the
report ends with a *proposed pack* — the tools seen with their fingerprints,
the hosts they reached and the peak call rate — ready to paste into
``policies/packs/agent-starter.yaml`` before switching to enforce.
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
    # ESCALATE split by cause: a would-be ALLOW only held back because the
    # evidence was not attested by a collector is not the same finding as a
    # policy that wants a person.
    escalate_reasons: list[tuple[str, int]] = field(default_factory=list)
    window: dict[str, Any] = field(default_factory=dict)
    proposed_pack: dict[str, Any] = field(default_factory=dict)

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
    esc_reasons: Counter[str] = Counter()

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
            for part in (rule or "-").split("+"):
                esc_reasons[part] += 1
        elif verdict == "ALLOW":
            summary.would_allow += 1
        if verdict != "ALLOW" and len(summary.examples) < examples:
            summary.examples.append({"case_id": ev.get("case_id"), "agent_id": agent_id, "tool": tool,
                                     "verdict": verdict, "rule": rule, "at": ev.get("at")})

    summary.agents = {k: sorted(v) for k, v in sorted(agent_tools.items())}
    summary.top_blocked_tools = blocked.most_common(10)
    summary.top_escalated_tools = escalated.most_common(10)
    summary.top_rules = rules.most_common(10)
    summary.escalate_reasons = esc_reasons.most_common(10)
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
                    "mode": p.get("mode", "enforce"), "at": ts.isoformat(),
                    "tool_schema_sha256": p.get("tool_schema_sha256", ""),
                    "egress_hosts": (p.get("agent_pack") or {}).get("egress_hosts", [])})
    return out


def propose_pack(tenant_id: str, events: list[dict[str, Any]]) -> dict[str, Any]:
    """What the shadow calls of one tenant say the pack should pin: each tool
    with its fingerprint (``*`` when none or several were seen), every host
    reached, and the peak number of calls in any 60 seconds per agent/tool.
    A proposal for a person to review, never applied by itself."""
    fps: dict[str, set[str]] = defaultdict(set)
    hosts: set[str] = set()
    times: dict[str, list[datetime]] = defaultdict(list)
    for ev in events:
        if ev.get("tenant_id", "default") != tenant_id or ev.get("mode") != "shadow":
            continue
        tool = str(ev.get("intent") or "unknown")
        fps[tool].add(str(ev.get("tool_schema_sha256") or ""))
        hosts.update(h for h in ev.get("egress_hosts") or [] if h)
        if ev.get("at"):
            times[f"{ev.get('agent_id')}/{tool}"].append(datetime.fromisoformat(ev["at"]))
    tools = {t: (next(iter(f)) if len(f) == 1 and "" not in f else "*") for t, f in sorted(fps.items())}
    peak = {}
    for key, ts in sorted(times.items()):
        ts.sort()
        best, lo = 0, 0
        for hi, t in enumerate(ts):
            while ts[lo] <= t - timedelta(seconds=60):
                lo += 1
            best = max(best, hi - lo + 1)
        peak[key] = best
    return {"tools": tools, "egress_hosts": sorted(hosts), "peak_calls_per_minute": peak,
            "changed_fingerprints": sorted(t for t, f in fps.items() if len(f - {""}) > 1)}


class ShadowWindowError(ValueError):
    pass


class ShadowWindows:
    """The pilot's shadow window, one per tenant at a time, kept in the vault."""

    MAX_HOURS = 24 * 14

    def __init__(self, vault) -> None:
        self.vault = vault

    @staticmethod
    def _case(tenant: str) -> str:
        return f"shadow_window_{tenant}"

    def _records(self, tenant: str) -> list[dict[str, Any]]:
        return [e.payload for e in self.vault.all_entries()
                if e.event_type == VaultEventType.SHADOW_WINDOW and e.payload.get("tenant_id") == tenant]

    def current(self, tenant: str, now: datetime | None = None) -> dict[str, Any] | None:
        now = now or datetime.now(UTC)
        recs = self._records(tenant)
        starts = [r for r in recs if r.get("action") == "start"]
        if not starts:
            return None
        w = dict(starts[-1])
        stop = next((r for r in reversed(recs) if r.get("action") == "stop"
                     and r.get("window_id") == w["window_id"]), None)
        end = datetime.fromisoformat(w["ends_at"])
        if stop is not None:
            end = min(end, datetime.fromisoformat(stop["at"]))
            w["stopped_at"] = stop["at"]
        w["effective_end"] = end.isoformat()
        w["status"] = "active" if now < end else "complete"
        w["remaining_hours"] = round(max(0.0, (end - now).total_seconds() / 3600), 2)
        return w

    def start(self, tenant: str, *, hours: float = 48, by: str = "", now: datetime | None = None) -> dict[str, Any]:
        if not (0 < hours <= self.MAX_HOURS):
            raise ShadowWindowError(f"hours must be in (0, {self.MAX_HOURS}]")
        now = now or datetime.now(UTC)
        cur = self.current(tenant, now)
        if cur is not None and cur["status"] == "active":
            raise ShadowWindowError("a shadow window is already running for this tenant")
        rec = {"tenant_id": tenant, "action": "start", "window_id": f"sw_{int(now.timestamp())}",
               "hours": hours, "started_at": now.isoformat(),
               "ends_at": (now + timedelta(hours=hours)).isoformat(), "by": by}
        self.vault.append(VaultEventType.SHADOW_WINDOW, self._case(tenant), rec)
        return self.current(tenant, now)

    def stop(self, tenant: str, *, by: str = "", now: datetime | None = None) -> dict[str, Any]:
        now = now or datetime.now(UTC)
        cur = self.current(tenant, now)
        if cur is None or cur["status"] != "active":
            raise ShadowWindowError("no shadow window is running for this tenant")
        self.vault.append(VaultEventType.SHADOW_WINDOW, self._case(tenant),
                          {"tenant_id": tenant, "action": "stop", "window_id": cur["window_id"],
                           "at": now.isoformat(), "by": by})
        return self.current(tenant, now)

    def report(self, tenant: str, *, now: datetime | None = None,
               known_agents: set[str] | None = None) -> ShadowSummary:
        now = now or datetime.now(UTC)
        w = self.current(tenant, now)
        if w is None:
            raise ShadowWindowError("no shadow window for this tenant")
        start = datetime.fromisoformat(w["started_at"])
        end = min(datetime.fromisoformat(w["effective_end"]), now)
        events = events_from_vault(self.vault, since=start, until=end)
        s = build_shadow_report(tenant, events, known_agents=known_agents)
        s.window_hours = round((end - start).total_seconds() / 3600, 2)
        s.window = {k: w[k] for k in ("window_id", "started_at", "ends_at", "status", "remaining_hours")}
        s.proposed_pack = propose_pack(tenant, events)
        return s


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
    if s.escalate_reasons:
        lines += ["", "## Why calls would go to a person", ""]
        lines += [f"- `{r}`: {n}" for r, n in s.escalate_reasons]
    if s.proposed_pack:
        p = s.proposed_pack
        lines += ["", "## Proposed pack (review, then put in policies/packs/agent-starter.yaml)", "",
                  "Tools to pin:", ""]
        lines += [f"- `{t}`: `{fp}`" for t, fp in p["tools"].items()] or ["- none"]
        lines += ["", "Hosts reached (egress allow-list candidates):", ""]
        lines += [f"- `{h}`" for h in p["egress_hosts"]] or ["- none seen"]
        lines += ["", "Peak calls in any minute (agent/tool):", ""]
        lines += [f"- `{k}`: {n}" for k, n in p["peak_calls_per_minute"].items()] or ["- none"]
        if p.get("changed_fingerprints"):
            lines += ["", "Tools whose schema changed during the window (check before pinning):", ""]
            lines += [f"- `{t}`" for t in p["changed_fingerprints"]]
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
