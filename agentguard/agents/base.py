"""Base agent interface for the Agent Factory."""
from __future__ import annotations

import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class AgentRole(str, Enum):
    BUILDER = "builder"
    TESTER = "tester"
    REVIEWER = "reviewer"
    DOCS = "docs"
    SALES = "sales"
    SUPPORT = "support"
    OPS = "ops"


@dataclass
class AgentConfig:
    role: AgentRole
    model: str = "claude-sonnet-4-20250514"
    temperature: float = 0.3
    max_tokens: int = 4096
    system_prompt: str = ""
    tools: list[str] = field(default_factory=list)


@dataclass
class AgentResult:
    agent_id: str
    role: AgentRole
    task: str
    output: Any
    artifacts: list[dict] = field(default_factory=list)
    metadata: dict = field(default_factory=dict)
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    success: bool = True
    error: str | None = None


class BaseAgent(ABC):
    """Base class for all AgentFactory agents."""

    def __init__(self, config: AgentConfig):
        self.agent_id = f"agent-{config.role.value}-{uuid.uuid4().hex[:8]}"
        self.config = config
        self._history: list[AgentResult] = []

    @property
    def role(self) -> AgentRole:
        return self.config.role

    @abstractmethod
    async def execute(self, task: str, context: dict | None = None) -> AgentResult:
        """Execute a task and return a result."""

    def _make_result(self, task: str, output: Any, **kwargs) -> AgentResult:
        result = AgentResult(
            agent_id=self.agent_id,
            role=self.role,
            task=task,
            output=output,
            **kwargs,
        )
        self._history.append(result)
        return result

    @property
    def history(self) -> list[AgentResult]:
        return list(self._history)
