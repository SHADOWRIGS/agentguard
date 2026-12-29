"""Access graph: agent -> LLM -> MCP servers -> tools -> data stores."""

from __future__ import annotations

import threading
from dataclasses import asdict, dataclass, field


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
        self._lock = threading.Lock()

    def register(self, edge: AgentEdge) -> None:
        """Add an agent, or merge what was seen into the one already known."""
        with self._lock:
            known = self._nodes.get(edge.agent_id)
            if known is None:
                self._nodes[edge.agent_id] = edge
                return
            for attr in ("mcp_servers", "tools", "data_stores"):
                merged = getattr(known, attr)
                for item in getattr(edge, attr):
                    if item not in merged:
                        merged.append(item)
            known.managed = known.managed or edge.managed
            if edge.owner != "unassigned":
                known.owner = edge.owner

    def shadow_agents(self) -> list[AgentEdge]:
        return [n for n in self._nodes.values() if not n.managed]

    def who_can_use_tool(self, tool_name: str) -> list[str]:
        return [n.agent_id for n in self._nodes.values() if tool_name in n.tools]

    def to_dict(self) -> dict[str, dict]:
        return {k: asdict(v) for k, v in self._nodes.items()}
