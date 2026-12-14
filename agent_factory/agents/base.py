"""Base agent class for all Agent Factory agents."""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from agent_factory.orchestrator import Orchestrator

from agent_factory.models import AgentRole, Task, TaskStatus

logger = logging.getLogger(__name__)


class BaseAgent(ABC):
    role: AgentRole
    name: str
    description: str

    def __init__(self, orchestrator: Orchestrator | None = None) -> None:
        self.orchestrator = orchestrator
        self.logger = logging.getLogger(f"agent_factory.{self.role.value}")

    @abstractmethod
    async def execute(self, task: Task) -> dict[str, Any]:
        """Execute a task and return results."""

    async def run_task(self, task: Task) -> Task:
        task.status = TaskStatus.IN_PROGRESS
        self.logger.info("Starting task: %s", task.title)
        try:
            result = await self.execute(task)
            task.output = result
            task.status = TaskStatus.DONE
            self.logger.info("Completed task: %s", task.title)
        except Exception as e:
            task.status = TaskStatus.FAILED
            task.output = {"error": str(e)}
            self.logger.error("Failed task %s: %s", task.title, e)
        return task

    def request_approval(self, action: str, details: str) -> bool:
        """All external actions require BOSS approval."""
        self.logger.info("APPROVAL REQUIRED: %s — %s", action, details)
        return False
