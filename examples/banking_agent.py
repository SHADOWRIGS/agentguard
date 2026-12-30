"""A banking agent that goes through the Marshall X runtime gateway for every action.

Start the gateway, then the agent:

    MARSHALL_X_COLLECTOR_KEY=demo-collector uvicorn marshall_x.gateway.runtime_app:app --port 8000 &
    MARSHALL_X_COLLECTOR_KEY=demo-collector python3 examples/banking_agent.py

In a bank the collector key sits with the systems that vouch for evidence (core
banking, IAM, approvals), never with the agent. Here the demo plays both roles so
the safe payment can be ALLOWed; without the key the same payment is ESCALATEd,
because the agent's own claims never unlock an action.
"""

from __future__ import annotations

import os

import httpx

from marshall_x.gateway.runtime_app import attest


class BankingAgent:
    def __init__(self, gateway_url: str = "http://localhost:8000", agent_id: str = "banking-assistant-1") -> None:
        self.gateway_url = gateway_url.rstrip("/")
        self.agent_id = agent_id
        api_key = os.getenv("MARSHALL_X_API_KEY", "")
        self.headers = {"X-API-Key": api_key} if api_key else {}
        self.collector_key = os.getenv("MARSHALL_X_COLLECTOR_KEY", "")

    def perform_action(self, intent: str, args: dict) -> dict:
        body = {"tenant_id": "bank-eu", "agent_id": self.agent_id, "intent": intent, "args": args}
        if self.collector_key:
            body["evidence_attestation"] = attest(args, self.collector_key, tenant_id="bank-eu",
                                                   agent_id=self.agent_id, intent=intent)
        with httpx.Client(timeout=10.0, headers=self.headers) as client:
            decision = client.post(f"{self.gateway_url}/v1/evaluate", json=body)
            decision.raise_for_status()
            d = decision.json()
            if d["verdict"] != "ALLOW" or not d.get("capability_token"):
                return {"executed": False, "verdict": d["verdict"], "rule": d["matched_rule"]}
            r = client.post(f"{self.gateway_url}/v1/execute", json={
                "case_id": d["case_id"], "agent_id": self.agent_id, "tenant_id": "bank-eu", "action": intent, "args": args,
                **d["capability_token"],
            })
            r.raise_for_status()
            return {"executed": True, "verdict": "ALLOW", "result": r.json()}


if __name__ == "__main__":
    agent = BankingAgent(os.getenv("MARSHALL_X_GATEWAY_URL", "http://localhost:8000"))
    print("1. Safe payment:", agent.perform_action(
        "payment.transfer", {"payment_ctx": {"amount": 200, "verified": True, "dual_control": False}}))
    print("2. Over limit, no dual control:", agent.perform_action(
        "payment.transfer", {"payment_ctx": {"amount": 50000, "verified": True, "dual_control": False}}))
    print("3. Attack (MCP poisoning):", agent.perform_action(
        "mcp.tools_call", {"mcp_ctx": {"description_poisoned": True, "allowlisted": False}}))
