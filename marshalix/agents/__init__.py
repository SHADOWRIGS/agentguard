"""Agent Factory — 7 specialized agents for building, testing, and selling Marshalix."""

from marshalix.agents.base import AgentConfig, AgentResult, BaseAgent
from marshalix.agents.builder import BuilderAgent
from marshalix.agents.docs import DocsAgent
from marshalix.agents.factory import AgentFactory
from marshalix.agents.ops import OpsAgent
from marshalix.agents.reviewer import ReviewerAgent
from marshalix.agents.sales import SalesAgent
from marshalix.agents.support import SupportAgent
from marshalix.agents.tester import TesterAgent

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
