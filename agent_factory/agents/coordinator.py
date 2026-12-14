"""Coordinator Agent — orchestrates all other agents, enforces BOSS approval."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from agent_factory.agents.base import BaseAgent
from agent_factory.models import (
    AgentRole,
    DailyReport,
    Task,
    TaskPriority,
    TaskStatus,
)


class CoordinatorAgent(BaseAgent):
    role = AgentRole.COORDINATOR
    name = "Coordinator"
    description = "Orchestrates the 7-agent pipeline. Nothing ships without BOSS approval."

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.tasks: list[Task] = []
        self.daily_reports: list[DailyReport] = []
        self.approvals: dict[str, bool] = {}

    async def execute(self, task: Task) -> dict[str, Any]:
        if task.title == "generate_daily_plan":
            return self._generate_daily_plan(task.output.get("day", 1))
        if task.title == "generate_report":
            return self._generate_report()
        return {"status": "unknown_task"}

    def _generate_daily_plan(self, day: int) -> dict[str, Any]:
        plans = {
            1: [
                Task(
                    title="Build EU AI Act Readiness Pack",
                    description="Compile governance templates, Annex IV mapping, DORA checklist from AgentGuard demo",
                    assigned_to=AgentRole.GENERATOR,
                    priority=TaskPriority.CRITICAL,
                ),
                Task(
                    title="Scout 30 EU fintechs using AI agents",
                    description="Find companies with AI agent products, extract contact info",
                    assigned_to=AgentRole.SCOUT,
                    priority=TaskPriority.HIGH,
                ),
            ],
            2: [
                Task(
                    title="Create Gumroad product listing",
                    description="Set up Pack on Gumroad at EUR 49-99, with preview and description",
                    assigned_to=AgentRole.MONETIZER,
                    priority=TaskPriority.CRITICAL,
                ),
                Task(
                    title="Create landing page section for Pack",
                    description="Add Pack section to agentguard landing page",
                    assigned_to=AgentRole.GENERATOR,
                    priority=TaskPriority.HIGH,
                ),
            ],
            3: [
                Task(
                    title="Draft outreach emails",
                    description="Write 3 email templates for fintech outreach (compliance angle)",
                    assigned_to=AgentRole.CONTENT,
                    priority=TaskPriority.CRITICAL,
                ),
                Task(
                    title="Prepare lead scoring model",
                    description="Score leads by: AI agent maturity, EU presence, funding stage",
                    assigned_to=AgentRole.ANALYST,
                    priority=TaskPriority.MEDIUM,
                ),
            ],
            4: [
                Task(
                    title="Send first 10 outreach emails",
                    description="REQUIRES BOSS APPROVAL. Send to top-scored leads.",
                    assigned_to=AgentRole.DISTRIBUTOR,
                    priority=TaskPriority.CRITICAL,
                ),
            ],
            5: [
                Task(
                    title="Create LinkedIn post",
                    description="EU AI Act + AI agents angle, link to Pack",
                    assigned_to=AgentRole.CONTENT,
                    priority=TaskPriority.HIGH,
                ),
                Task(
                    title="Send next 10 emails",
                    description="REQUIRES BOSS APPROVAL.",
                    assigned_to=AgentRole.DISTRIBUTOR,
                    priority=TaskPriority.HIGH,
                ),
            ],
            6: [
                Task(
                    title="Process replies and book calls",
                    description="Respond to email replies, schedule calls",
                    assigned_to=AgentRole.DISTRIBUTOR,
                    priority=TaskPriority.CRITICAL,
                ),
                Task(
                    title="Send remaining emails",
                    description="REQUIRES BOSS APPROVAL.",
                    assigned_to=AgentRole.DISTRIBUTOR,
                    priority=TaskPriority.MEDIUM,
                ),
            ],
            7: [
                Task(
                    title="Weekly report",
                    description="Compile: Pack sales, emails sent, replies, calls booked",
                    assigned_to=AgentRole.ANALYST,
                    priority=TaskPriority.CRITICAL,
                ),
            ],
        }

        day_tasks = plans.get(day, [])
        self.tasks.extend(day_tasks)
        return {
            "day": day,
            "tasks": [t.model_dump() for t in day_tasks],
            "count": len(day_tasks),
        }

    def _generate_report(self) -> dict[str, Any]:
        done = [t for t in self.tasks if t.status == TaskStatus.DONE]
        pending = [t for t in self.tasks if t.status == TaskStatus.PENDING]
        blocked = [t for t in self.tasks if t.status == TaskStatus.BLOCKED]
        failed = [t for t in self.tasks if t.status == TaskStatus.FAILED]

        report = DailyReport(
            date=datetime.now(timezone.utc).strftime("%Y-%m-%d"),
            tasks_completed=[t.title for t in done],
            blockers=[t.title for t in blocked],
            next_actions=[t.title for t in pending[:5]],
        )
        self.daily_reports.append(report)
        return report.model_dump()
