"""Agent Factory — 7 specialized agents for building, testing, and selling Marshall X."""

from team_agents.base import AgentConfig, AgentResult, BaseAgent
from team_agents.builder import BuilderAgent
from team_agents.docs import DocsAgent
from team_agents.factory import AgentFactory
from team_agents.ops import OpsAgent
from team_agents.reviewer import ReviewerAgent
from team_agents.sales import SalesAgent
from team_agents.support import SupportAgent
from team_agents.tester import TesterAgent

__all__ = [
    "AgentConfig",
    "AgentFactory",
    "AgentResult",
    "BaseAgent",
    "BuilderAgent",
    "DocsAgent",
    "OpsAgent",
    "ReviewerAgent",
    "SalesAgent",
    "SupportAgent",
    "TesterAgent",
]
