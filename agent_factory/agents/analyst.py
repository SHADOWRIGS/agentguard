"""Analyst Agent — tracks metrics, scores leads, generates reports."""

from __future__ import annotations

from typing import Any

from agent_factory.agents.base import BaseAgent
from agent_factory.models import AgentRole, DailyReport, Lead, Task


class AnalystAgent(BaseAgent):
    role = AgentRole.ANALYST
    name = "Analyst"
    description = "Tracks KPIs, scores leads, generates daily and weekly reports."

    async def execute(self, task: Task) -> dict[str, Any]:
        if "score" in task.title.lower() or "lead" in task.title.lower():
            return self._score_leads(task.output.get("leads", []))
        if "report" in task.title.lower() or "weekly" in task.title.lower():
            return self._weekly_report()
        return {"status": "executed", "note": task.description}

    def _score_leads(self, leads: list[dict[str, Any]]) -> dict[str, Any]:
        scored = []
        for lead_data in leads:
            lead = Lead(**lead_data) if isinstance(lead_data, dict) else lead_data
            score = 0
            if "ai-agents" in lead.tags:
                score += 30
            if "eu-hq" in lead.tags:
                score += 20
            if "series-b" in lead.tags or "series-c" in lead.tags:
                score += 15
            if lead.contact_email:
                score += 15
            if "compliance" in " ".join(lead.tags):
                score += 20
            lead.score = min(score, 100)
            scored.append(lead.model_dump())

        scored.sort(key=lambda x: x["score"], reverse=True)
        return {
            "scored_leads": scored,
            "total": len(scored),
            "high_priority": len([l for l in scored if l["score"] >= 60]),
        }

    def _weekly_report(self) -> dict[str, Any]:
        report = DailyReport(
            date="week_summary",
            next_actions=[
                "Review Pack sales on Gumroad",
                "Check email reply rate",
                "Identify top 3 leads for follow-up calls",
                "Plan next week content calendar",
            ],
        )

        kpi_framework = {
            "metrics": {
                "pack_sales": {"target": 3, "actual": 0, "unit": "sales"},
                "revenue": {"target": 237, "actual": 0, "unit": "EUR"},
                "emails_sent": {"target": 30, "actual": 0, "unit": "emails"},
                "reply_rate": {"target": 10, "actual": 0, "unit": "%"},
                "calls_booked": {"target": 2, "actual": 0, "unit": "calls"},
            },
            "funnel": {
                "leads_identified": 0,
                "leads_contacted": 0,
                "replies_received": 0,
                "calls_booked": 0,
                "pilots_started": 0,
            },
        }

        return {
            "report": report.model_dump(),
            "kpi_framework": kpi_framework,
            "status": "template_ready",
            "note": "Actual data populates as campaigns run",
        }
