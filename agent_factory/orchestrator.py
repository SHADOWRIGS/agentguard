"""Orchestrator — runs the 7-agent pipeline."""

from __future__ import annotations

import asyncio
import logging
from typing import Any

from agent_factory.agents.analyst import AnalystAgent
from agent_factory.agents.base import BaseAgent
from agent_factory.agents.content import ContentAgent
from agent_factory.agents.coordinator import CoordinatorAgent
from agent_factory.agents.distributor import DistributorAgent
from agent_factory.agents.generator import GeneratorAgent
from agent_factory.agents.monetizer import MonetizerAgent
from agent_factory.agents.scout import ScoutAgent
from agent_factory.models import AgentRole, Task, TaskStatus

logger = logging.getLogger(__name__)


class Orchestrator:
    def __init__(self) -> None:
        self.agents: dict[AgentRole, BaseAgent] = {}
        self.task_history: list[Task] = []
        self._register_agents()

    def _register_agents(self) -> None:
        self.agents = {
            AgentRole.COORDINATOR: CoordinatorAgent(orchestrator=self),
            AgentRole.GENERATOR: GeneratorAgent(orchestrator=self),
            AgentRole.SCOUT: ScoutAgent(orchestrator=self),
            AgentRole.MONETIZER: MonetizerAgent(orchestrator=self),
            AgentRole.DISTRIBUTOR: DistributorAgent(orchestrator=self),
            AgentRole.CONTENT: ContentAgent(orchestrator=self),
            AgentRole.ANALYST: AnalystAgent(orchestrator=self),
        }

    async def run_task(self, task: Task) -> Task:
        agent = self.agents.get(task.assigned_to)
        if not agent:
            task.status = TaskStatus.FAILED
            task.output = {"error": f"No agent for role {task.assigned_to}"}
            return task

        if task.depends_on:
            unfinished = [
                dep for dep in task.depends_on
                if not any(
                    t.task_id == dep and t.status == TaskStatus.DONE
                    for t in self.task_history
                )
            ]
            if unfinished:
                task.status = TaskStatus.BLOCKED
                task.output = {"blocked_by": unfinished}
                return task

        result = await agent.run_task(task)
        self.task_history.append(result)
        return result

    async def run_day(self, day: int) -> dict[str, Any]:
        """Run all tasks for a given day of the 7-day plan."""
        coordinator = self.agents[AgentRole.COORDINATOR]
        assert isinstance(coordinator, CoordinatorAgent)

        plan_task = Task(
            title="generate_daily_plan",
            assigned_to=AgentRole.COORDINATOR,
            output={"day": day},
        )
        plan_result = await coordinator.run_task(plan_task)

        day_tasks = coordinator.tasks[-len(plan_result.output.get("tasks", [])):]
        results = []
        for task in day_tasks:
            result = await self.run_task(task)
            results.append(result)

        report_task = Task(
            title="generate_report",
            assigned_to=AgentRole.COORDINATOR,
        )
        report = await coordinator.run_task(report_task)

        return {
            "day": day,
            "tasks_run": len(results),
            "completed": len([r for r in results if r.status == TaskStatus.DONE]),
            "blocked": len([r for r in results if r.status == TaskStatus.BLOCKED]),
            "report": report.output,
        }

    async def run_full_week(self) -> list[dict[str, Any]]:
        """Run the complete 7-day plan."""
        results = []
        for day in range(1, 8):
            day_result = await self.run_day(day)
            results.append(day_result)
            logger.info("Day %d complete: %s", day, day_result)
        return results

    def status(self) -> dict[str, Any]:
        return {
            "agents": {
                role.value: {
                    "name": agent.name,
                    "description": agent.description,
                }
                for role, agent in self.agents.items()
            },
            "total_tasks": len(self.task_history),
            "completed": len([t for t in self.task_history if t.status == TaskStatus.DONE]),
            "blocked": len([t for t in self.task_history if t.status == TaskStatus.BLOCKED]),
            "failed": len([t for t in self.task_history if t.status == TaskStatus.FAILED]),
        }


async def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(name)s | %(message)s")
    orch = Orchestrator()

    print("Agent Factory — 7 Agents for AgentGuard")
    print("=" * 50)
    print()

    for role, agent in orch.agents.items():
        print(f"  [{role.value:>12}] {agent.name}: {agent.description}")
    print()

    print("Running Day 1...")
    result = await orch.run_day(1)
    print(f"  Tasks: {result['tasks_run']}, Completed: {result['completed']}")
    print(f"  Report: {result['report']}")
    print()

    status = orch.status()
    print(f"Status: {status['total_tasks']} tasks, {status['completed']} completed")


if __name__ == "__main__":
    asyncio.run(main())
