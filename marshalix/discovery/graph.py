from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class AgentEdge:
    agent_id: str
    llm_provider: str
    mcp_servers: list[str] = field(default_factory=list)
    tools: list[str] = field(default_factory=list)
    data_stores: list[str] = field(default_factory=list)
    owner: str = "unassigned"
    managed: bool = False


class AccessGraph:
    """Карта прав и подключений всех обнаруженных агентов."""

    def __init__(self) -> None:
        self._nodes: dict[str, AgentEdge] = {}

    def register(self, edge: AgentEdge) -> None:
        self._nodes[edge.agent_id] = edge

    def shadow_agents(self) -> list[AgentEdge]:
        return [n for n in self._nodes.values() if not n.managed]

    def who_can_use_tool(self, tool_name: str) -> list[str]:
        return [n.agent_id for n in self._nodes.values() if tool_name in n.tools]

    def to_dict(self) -> dict[str, dict]:
        return {k: v.__dict__ for k, v in self._nodes.items()}
