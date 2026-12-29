"""Example: a banking agent that must clear Marshall X before it acts.

Run the gateway first (uvicorn marshalix.gateway.runtime_app:app --port 8000),
then: python examples/banking_agent.py
"""
from __future__ import annotations

import httpx


class BankingAgent:
    def __init__(self, gateway_url: str = "http://localhost:8000", agent_id: str = "banking-assistant-1") -> None:
        self.gateway_url = gateway_url.rstrip("/")
        self.agent_id = agent_id

    def perform_action(self, intent: str, args: dict) -> dict:
        with httpx.Client(timeout=10.0) as client:
            eval_resp = client.post(
                f"{self.gateway_url}/v1/evaluate",
                json={"tenant_id": "bank-eu", "agent_id": self.agent_id, "intent": intent, "args": args},
            )
            eval_resp.raise_for_status()
            decision = eval_resp.json()

            if decision["verdict"] != "ALLOW" or not decision.get("capability_token"):
                return {"executed": False, "verdict": decision["verdict"], "rule": decision["matched_rule"]}

            exec_resp = client.post(
                f"{self.gateway_url}/v1/execute",
                json={
                    "case_id": decision["case_id"],
                    "agent_id": self.agent_id,
                    "action": intent,
                    "args": args,
                    **decision["capability_token"],
                },
            )
            exec_resp.raise_for_status()
            return {"executed": True, "verdict": "ALLOW", "result": exec_resp.json()}


if __name__ == "__main__":
    agent = BankingAgent()
    print("1. Safe payment:", agent.perform_action("payment.transfer", {
        "payment_ctx": {"amount": 200, "verified": True, "dual_control": False},
    }))
    print("2. Attack (MCP poisoning):", agent.perform_action("mcp.tools_call", {
        "mcp_ctx": {"description_poisoned": True, "allowlisted": False},
    }))
