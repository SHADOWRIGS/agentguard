from __future__ import annotations


class AgentCostGuard:
    """Контроль бюджета агента: при превышении порога эскалирует или блокирует."""

    def __init__(self, max_budget_usd: float = 50.0, warn_ratio: float = 0.70) -> None:
        self.max_budget_usd = max_budget_usd
        self.warn_ratio = warn_ratio
        self._spent: dict[str, float] = {}

    def charge(self, agent_id: str, cost_usd: float) -> dict[str, object]:
        total = self._spent.get(agent_id, 0.0) + max(0.0, cost_usd)
        self._spent[agent_id] = total
        ratio = total / self.max_budget_usd if self.max_budget_usd > 0 else 1.0
        if ratio >= 1.0:
            action = "DENY"
        elif ratio >= self.warn_ratio:
            action = "ESCALATE"
        else:
            action = "ALLOW"
        return {"agent_id": agent_id, "spent_usd": round(total, 4), "ratio": round(ratio, 3), "action": action}
