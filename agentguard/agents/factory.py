"""Agent Factory — orchestrates all 7 agents for building, testing, and selling AgentGuard."""
from __future__ import annotations

from agentguard.agents.base import AgentResult, AgentRole, BaseAgent
from agentguard.agents.builder import BuilderAgent
from agentguard.agents.docs import DocsAgent
from agentguard.agents.ops import OpsAgent
from agentguard.agents.reviewer import ReviewerAgent
from agentguard.agents.sales import SalesAgent
from agentguard.agents.support import SupportAgent
from agentguard.agents.tester import TesterAgent


class AgentFactory:
    """Factory that creates and manages the 7 specialized agents.

    Usage:
        factory = AgentFactory()
        result = await factory.build("Create a new adapter for Slack notifications")
        result = await factory.test("Generate tests for the Slack adapter")
        result = await factory.review("Security review the new adapter")
        result = await factory.document("Write API docs for the Slack notification endpoint")
        result = await factory.sell("Create a pitch deck for fintech prospects")
        result = await factory.support("Troubleshoot vault chain verification failure")
        result = await factory.deploy("Deploy to production")

        # Or route automatically:
        result = await factory.route("Create tests for the evidence module")
    """

    def __init__(self):
        self._agents: dict[AgentRole, BaseAgent] = {
            AgentRole.BUILDER: BuilderAgent(),
            AgentRole.TESTER: TesterAgent(),
            AgentRole.REVIEWER: ReviewerAgent(),
            AgentRole.DOCS: DocsAgent(),
            AgentRole.SALES: SalesAgent(),
            AgentRole.SUPPORT: SupportAgent(),
            AgentRole.OPS: OpsAgent(),
        }

    def get_agent(self, role: AgentRole) -> BaseAgent:
        return self._agents[role]

    async def build(self, task: str, context: dict | None = None) -> AgentResult:
        return await self._agents[AgentRole.BUILDER].execute(task, context)

    async def test(self, task: str, context: dict | None = None) -> AgentResult:
        return await self._agents[AgentRole.TESTER].execute(task, context)

    async def review(self, task: str, context: dict | None = None) -> AgentResult:
        return await self._agents[AgentRole.REVIEWER].execute(task, context)

    async def document(self, task: str, context: dict | None = None) -> AgentResult:
        return await self._agents[AgentRole.DOCS].execute(task, context)

    async def sell(self, task: str, context: dict | None = None) -> AgentResult:
        return await self._agents[AgentRole.SALES].execute(task, context)

    async def support(self, task: str, context: dict | None = None) -> AgentResult:
        return await self._agents[AgentRole.SUPPORT].execute(task, context)

    async def deploy(self, task: str, context: dict | None = None) -> AgentResult:
        return await self._agents[AgentRole.OPS].execute(task, context)

    async def route(self, task: str, context: dict | None = None) -> AgentResult:
        """Auto-route a task to the most appropriate agent."""
        role = self._classify(task)
        return await self._agents[role].execute(task, context)

    def _classify(self, task: str) -> AgentRole:
        lower = task.lower()

        if any(w in lower for w in ["build", "create", "implement", "add", "generate code", "adapter", "endpoint"]):
            return AgentRole.BUILDER
        if any(w in lower for w in ["test", "coverage", "fixture", "pytest", "assert"]):
            return AgentRole.TESTER
        if any(w in lower for w in ["review", "audit", "check", "security review", "pr review"]):
            return AgentRole.REVIEWER
        if any(w in lower for w in ["document", "readme", "api docs", "guide", "runbook"]):
            return AgentRole.DOCS
        if any(w in lower for w in ["pitch", "sell", "marketing", "landing", "case study", "competitive"]):
            return AgentRole.SALES
        if any(w in lower for w in ["help", "troubleshoot", "error", "support", "faq", "onboard"]):
            return AgentRole.SUPPORT
        if any(w in lower for w in ["deploy", "monitor", "scale", "backup", "infrastructure", "ops"]):
            return AgentRole.OPS

        return AgentRole.BUILDER

    @property
    def agents(self) -> dict[AgentRole, BaseAgent]:
        return dict(self._agents)
