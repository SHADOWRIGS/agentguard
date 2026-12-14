"""Support Agent — handles customer support, troubleshooting, and knowledge base."""
from __future__ import annotations

from agentguard.agents.base import BaseAgent, AgentConfig, AgentResult, AgentRole


SYSTEM_PROMPT = """\
You are the Support Agent for AgentGuard. Your role is to help users resolve issues,
answer questions, and maintain the knowledge base.

Guidelines:
- Always start with the simplest explanation
- Link to relevant documentation
- Escalate security-related issues immediately
- Collect diagnostic info before troubleshooting
- Never share internal implementation details with external users
"""


class SupportAgent(BaseAgent):
    """Handles support queries, generates troubleshooting guides, and maintains FAQ."""

    def __init__(self, config: AgentConfig | None = None):
        if config is None:
            config = AgentConfig(
                role=AgentRole.SUPPORT,
                system_prompt=SYSTEM_PROMPT,
                tools=["file_read", "search_docs", "create_ticket"],
            )
        super().__init__(config)

    async def execute(self, task: str, context: dict | None = None) -> AgentResult:
        ctx = context or {}
        query_type = self._classify_query(task)

        if query_type == "troubleshoot":
            output = self._troubleshoot(task, ctx)
        elif query_type == "faq":
            output = self._generate_faq(task, ctx)
        elif query_type == "onboarding":
            output = self._generate_onboarding(task, ctx)
        else:
            output = self._answer_question(task, ctx)

        return self._make_result(
            task=task,
            output=output,
            metadata={"query_type": query_type},
        )

    def _classify_query(self, task: str) -> str:
        lower = task.lower()
        if any(w in lower for w in ["error", "fail", "broken", "not working", "issue", "bug"]):
            return "troubleshoot"
        if "faq" in lower or "frequently" in lower:
            return "faq"
        if "onboard" in lower or "getting started" in lower or "setup" in lower:
            return "onboarding"
        return "question"

    def _troubleshoot(self, task: str, ctx: dict) -> dict:
        error = ctx.get("error", task)
        return {
            "type": "troubleshooting",
            "steps": [
                {"step": 1, "action": "Check application logs", "command": "docker compose logs agentguard"},
                {"step": 2, "action": "Verify health endpoint", "command": "curl http://localhost:8000/api/health"},
                {"step": 3, "action": "Check database connectivity", "command": "docker compose logs postgres"},
                {"step": 4, "action": "Verify environment variables", "command": "docker compose config"},
                {"step": 5, "action": "Check vault integrity", "detail": "POST /api/cases/{id}/replay"},
            ],
            "common_issues": {
                "vault_chain_broken": {
                    "symptom": "verify_chain() returns False",
                    "cause": "Data corruption or manual database edit",
                    "fix": "Restore from backup, re-process affected cases",
                },
                "policy_not_found": {
                    "symptom": "ESCALATE verdict on all cases",
                    "cause": "Policies directory not mounted or wrong path",
                    "fix": "Check POLICIES_DIR env var and volume mount",
                },
                "signature_mismatch": {
                    "symptom": "Executor refuses to run, signature verification fails",
                    "cause": "SIGNING_KEY changed between decision and execution",
                    "fix": "Use consistent SIGNING_KEY across all instances",
                },
                "debate_timeout": {
                    "symptom": "Cases hang in processing",
                    "cause": "LLM provider rate limiting or downtime",
                    "fix": "Check LLM provider status, increase timeout, enable fallback",
                },
            },
            "diagnostic_info": [
                "Application version",
                "Docker compose logs (last 100 lines)",
                "Environment variables (redacted)",
                "Policy file contents",
                "Recent case IDs that failed",
            ],
        }

    def _generate_faq(self, task: str, ctx: dict) -> dict:
        return {
            "type": "faq",
            "entries": [
                {
                    "q": "What is AgentGuard?",
                    "a": "A runtime governance layer that ensures AI agent actions comply with organizational policies through debate, deterministic evaluation, and auditable execution.",
                },
                {
                    "q": "How does the Debate Engine work?",
                    "a": "Three LLM roles (analyst, adversary, compliance) independently evaluate each case with the same evidence, producing structured JSON that the Governor reads.",
                },
                {
                    "q": "Is the Governor deterministic?",
                    "a": "Yes. Given the same evidence bundle and debate outputs, the Governor always produces the same verdict. This is verifiable via the replay feature.",
                },
                {
                    "q": "What happens if the LLM is unavailable?",
                    "a": "The system escalates to human review. The Governor can still evaluate cases if debate outputs are provided manually or from cache.",
                },
                {
                    "q": "How is the audit trail secured?",
                    "a": "The Vault uses an append-only hash chain (SHA-256). Each entry includes the previous entry's hash, making tampering detectable.",
                },
                {
                    "q": "Can I add custom tools/adapters?",
                    "a": "Yes. Extend BaseAdapter, register in the allowlist, and add to ADAPTER_REGISTRY. See docs/CUSTOM_ADAPTERS.md.",
                },
                {
                    "q": "What data does AgentGuard store?",
                    "a": "Evidence bundles (with PII redacted), debate outputs, decisions, and execution results — all in the Vault with hash-chain integrity.",
                },
            ],
        }

    def _generate_onboarding(self, task: str, ctx: dict) -> dict:
        return {
            "type": "onboarding",
            "steps": [
                {
                    "phase": "Setup",
                    "tasks": [
                        "Clone repository and install dependencies",
                        "Configure environment variables (.env.example → .env)",
                        "Start services with docker compose up",
                        "Verify health endpoint returns OK",
                    ],
                },
                {
                    "phase": "First Case",
                    "tasks": [
                        "Open console at http://localhost:8000/",
                        "Create a new case with intent iam.revoke_token",
                        "Review the verdict and evidence chain",
                        "Export the case as JSON for audit",
                    ],
                },
                {
                    "phase": "Customization",
                    "tasks": [
                        "Review existing policies in policies/ directory",
                        "Create a new policy for your use case",
                        "Add a custom adapter for your tools",
                        "Configure LLM provider for production debate",
                    ],
                },
                {
                    "phase": "Production",
                    "tasks": [
                        "Set up monitoring and alerting",
                        "Configure backup for Vault data",
                        "Enable HTTPS and authentication",
                        "Test replay for all production policies",
                    ],
                },
            ],
        }

    def _answer_question(self, task: str, ctx: dict) -> dict:
        return {
            "type": "answer",
            "question": task,
            "search_docs": True,
            "escalate_if_unknown": True,
        }
