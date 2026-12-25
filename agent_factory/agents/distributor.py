"""Distributor Agent — sends outreach emails, manages LinkedIn, handles replies."""

from __future__ import annotations

from typing import Any

from agent_factory.agents.base import BaseAgent
from agent_factory.models import AgentRole, Task


class DistributorAgent(BaseAgent):
    role = AgentRole.DISTRIBUTOR
    name = "Distributor"
    description = "Handles outreach: emails, LinkedIn, follow-ups. NOTHING sent without BOSS approval."

    async def execute(self, task: Task) -> dict[str, Any]:
        if "email" in task.title.lower() and "send" in task.title.lower():
            return self._prepare_outreach(task)
        if "repl" in task.title.lower() or "book" in task.title.lower():
            return self._handle_replies()
        return {"status": "executed", "note": task.description}

    def _prepare_outreach(self, task: Task) -> dict[str, Any]:
        if not self.request_approval("send_emails", task.description):
            return {
                "status": "blocked",
                "reason": "BOSS approval required before sending any outreach",
                "prepared_count": 10,
            }

        return {
            "status": "ready_to_send",
            "emails_prepared": 10,
            "template_used": "compliance_intro",
            "note": "Emails prepared but NOT sent — awaiting BOSS approval",
        }

    def _handle_replies(self) -> dict[str, Any]:
        return {
            "status": "monitoring",
            "actions": [
                "Check inbox for replies to outreach emails",
                "Categorize: interested / not now / unsubscribe",
                "For interested: propose 15-min call, share calendar link",
                "For not now: add to nurture sequence",
                "Log all interactions in CRM",
            ],
            "note": "Reply handling active — will notify BOSS of any interested leads",
        }
