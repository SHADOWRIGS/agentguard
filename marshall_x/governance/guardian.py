"""Guardian agent: a deterministic watcher over every agent's decisions.

It reads the vault (never the agents' prompts) and looks for patterns that no
single decision shows:

* ``injection_burst`` — an agent tripped the injection detectors or rules
  ``MARSHALL_X_GUARDIAN_INJECTION_N`` times (default 3) within the window;
* ``deny_spike`` — at least 10 decisions in the window and more than half DENY;
* ``read_then_send`` — the agent read sensitive data (``db.``, ``crm.``,
  ``files.``, ``secrets.``, ``hr.``) and then tried to send something out
  (``email.``, ``http.``, ``slack.``, ``webhook.``, ``upload.``) within the window:
  the shape of an exfiltration chain;
* ``killed_still_calling`` — a stopped agent keeps calling.

What it may do is set by ``MARSHALL_X_GUARDIAN_ACTIONS``:

* ``alert`` (default) — report findings only;
* ``tighten`` — also move the agent to ``confirm`` mode (``read_then_send``,
  ``deny_spike``) or stop it (``injection_burst``). The guardian can only make
  things stricter: it never revives an agent, never loosens a mode, never
  grants a right. Every action is an ``agent_control`` record by
  ``guardian`` in the vault, so a person sees who did what and can undo it.
"""

from __future__ import annotations

import os
import time
from collections import defaultdict
from datetime import datetime
from typing import Any

from marshall_x.governance.agent_control import AgentControl

READ = ("db.", "crm.", "files.", "secrets.", "hr.")
SEND = ("email.", "http.", "slack.", "webhook.", "upload.")
INJECTION_RULES = ("ML_INJECTION", "PROMPT_INJECTION", "RAG_", "INJECTION")


def _ts(entry) -> float:
    t = getattr(entry, "timestamp", None)
    if isinstance(t, datetime):
        return t.timestamp()
    try:
        return datetime.fromisoformat(str(t)).timestamp()
    except ValueError:
        return 0.0


class Guardian:
    def __init__(self, vault, *, window_s: float = 900.0, clock=time.time) -> None:
        self.vault, self.window, self.clock = vault, window_s, clock
        self.control = AgentControl(vault, clock=clock)

    def scan(self, tenant: str = "default") -> list[dict[str, Any]]:
        since = self.clock() - self.window
        by_agent: dict[str, list[tuple[float, dict]]] = defaultdict(list)
        for e in self.vault.all_entries():
            if str(getattr(e.event_type, "value", e.event_type)) != "decision":
                continue
            p = e.payload
            if p.get("tenant_id", "default") != tenant or "agent_id" not in p:
                continue
            ts = _ts(e)
            if ts >= since:
                by_agent[str(p["agent_id"])].append((ts, p))
        n_inj = int(os.environ.get("MARSHALL_X_GUARDIAN_INJECTION_N", "3") or 3)
        findings = []
        for agent, rows in sorted(by_agent.items()):
            rows.sort(key=lambda r: r[0])
            rules = [str(p.get("matched_rule", "")) for _, p in rows]
            inj = sum(any(k in r for k in INJECTION_RULES) for r in rules)
            if inj >= n_inj:
                findings.append({"agent_id": agent, "kind": "injection_burst", "count": inj, "action": "kill"})
            deny = sum(p.get("verdict") == "DENY" for _, p in rows)
            if len(rows) >= 10 and deny * 2 > len(rows):
                findings.append({"agent_id": agent, "kind": "deny_spike", "count": deny, "of": len(rows),
                                 "action": "confirm"})
            read_at = None
            for ts, p in rows:
                intent = str(p.get("intent", ""))
                if intent.startswith(READ) and p.get("verdict") in ("ALLOW", "ESCALATE"):
                    read_at = ts
                elif intent.startswith(SEND) and read_at is not None:
                    findings.append({"agent_id": agent, "kind": "read_then_send", "send_intent": intent,
                                     "action": "confirm"})
                    break
            killed_calls = sum(r == "AGENT_KILLED" for r in rules)
            if killed_calls:
                findings.append({"agent_id": agent, "kind": "killed_still_calling", "count": killed_calls,
                                 "action": "alert"})
        return findings

    def run(self, tenant: str = "default") -> dict[str, Any]:
        mode = os.environ.get("MARSHALL_X_GUARDIAN_ACTIONS", "alert").lower()
        findings = self.scan(tenant)
        taken = []
        if mode == "tighten":
            for f in findings:
                st = self.control.state(tenant, f["agent_id"])
                if f["action"] == "kill" and not st.killed:
                    self.control.kill(tenant, f["agent_id"], f"guardian: {f['kind']}", "guardian")
                    taken.append({**f, "done": "killed"})
                elif f["action"] == "confirm" and not st.killed and st.mode != "confirm":
                    # confirm is the strictest mode (every ALLOW waits for a person)
                    self.control.set_mode(tenant, f["agent_id"], "confirm", "guardian")
                    taken.append({**f, "done": "mode=confirm"})
        return {"tenant_id": tenant, "actions_mode": mode, "findings": findings, "taken": taken}
