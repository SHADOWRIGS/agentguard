"""Docs Agent — generates documentation, READMEs, and API references."""
from __future__ import annotations

from agentguard.agents.base import BaseAgent, AgentConfig, AgentResult, AgentRole


SYSTEM_PROMPT = """\
You are the Docs Agent for AgentGuard. Your role is to produce clear, accurate,
and complete documentation.

Guidelines:
- Write for the target audience (developers, compliance officers, or end users)
- Include code examples that actually work
- Keep language concise and direct
- Use diagrams (Mermaid) for architecture and flows
- Always include prerequisites, setup steps, and troubleshooting
"""


class DocsAgent(BaseAgent):
    """Generates documentation: READMEs, API docs, architecture guides, and runbooks."""

    def __init__(self, config: AgentConfig | None = None):
        if config is None:
            config = AgentConfig(
                role=AgentRole.DOCS,
                system_prompt=SYSTEM_PROMPT,
                tools=["file_write", "file_read"],
            )
        super().__init__(config)

    async def execute(self, task: str, context: dict | None = None) -> AgentResult:
        ctx = context or {}
        doc_type = self._classify_doc(task)

        if doc_type == "readme":
            output = self._generate_readme(task, ctx)
        elif doc_type == "api":
            output = self._generate_api_docs(task, ctx)
        elif doc_type == "architecture":
            output = self._generate_architecture_doc(task, ctx)
        elif doc_type == "runbook":
            output = self._generate_runbook(task, ctx)
        else:
            output = self._generate_guide(task, ctx)

        return self._make_result(
            task=task,
            output=output,
            artifacts=[{"type": "documentation", "content": output}],
            metadata={"doc_type": doc_type},
        )

    def _classify_doc(self, task: str) -> str:
        lower = task.lower()
        if "readme" in lower:
            return "readme"
        if "api" in lower or "endpoint" in lower or "openapi" in lower:
            return "api"
        if "architecture" in lower or "design" in lower:
            return "architecture"
        if "runbook" in lower or "operations" in lower or "deploy" in lower:
            return "runbook"
        return "guide"

    def _generate_readme(self, task: str, ctx: dict) -> dict:
        return {
            "type": "readme",
            "sections": {
                "title": "AgentGuard",
                "tagline": "Runtime governance layer for AI agents in regulated industries",
                "badges": ["build", "coverage", "license", "python"],
                "overview": (
                    "AgentGuard ensures that AI agent actions in banking, fintech, and "
                    "regulated industries comply with organizational policies through a "
                    "three-layer architecture: Debate Engine (LLM-based multi-role analysis), "
                    "Governor (deterministic policy engine), and Execution Layer (sandboxed tools)."
                ),
                "quickstart": [
                    "git clone https://github.com/shadowrigs/agentguard",
                    "cd agentguard",
                    "pip install -e '.[dev]'",
                    "pytest",
                    "python -m agentguard",
                ],
                "architecture": "See docs/ARCHITECTURE.md",
                "api_reference": "See docs/API.md or visit http://localhost:8000/docs",
                "configuration": "See .env.example for environment variables",
                "license": "MIT",
            },
        }

    def _generate_api_docs(self, task: str, ctx: dict) -> dict:
        return {
            "type": "api_docs",
            "endpoints": {
                "POST /api/cases": {
                    "description": "Submit a new case for governance evaluation",
                    "request": {"intent": "str", "tenant_id": "str", "input": "dict"},
                    "response": {"case_id": "str", "verdict": "str", "execution": "dict"},
                },
                "GET /api/cases": {
                    "description": "List all processed cases",
                    "response": [{"case_id": "str", "verdict": "str", "timestamp": "str"}],
                },
                "GET /api/cases/{case_id}": {
                    "description": "Get case details with full timeline",
                    "response": {"case": "dict", "timeline": "list"},
                },
                "POST /api/cases/{case_id}/replay": {
                    "description": "Replay a decision for determinism verification",
                    "response": {"match": "bool", "original": "str", "replayed": "str"},
                },
                "GET /api/cases/{case_id}/export": {
                    "description": "Export case as auditable JSON bundle",
                    "response": {"timeline": "list", "chain_verified": "bool"},
                },
                "GET /api/health": {
                    "description": "Health check endpoint",
                    "response": {"status": "ok"},
                },
            },
        }

    def _generate_architecture_doc(self, task: str, ctx: dict) -> dict:
        return {
            "type": "architecture",
            "diagram": (
                "```mermaid\n"
                "graph LR\n"
                "    A[Request] --> B[Evidence Collector]\n"
                "    B --> C[Vault: append]\n"
                "    B --> D[Debate Engine]\n"
                "    D --> E[Governor]\n"
                "    E --> F[Executor]\n"
                "    F --> G[Vault: append]\n"
                "    E --> H[Vault: append]\n"
                "```"
            ),
            "layers": {
                "evidence": "Collects facts from input, redacts PII, creates hashed bundle",
                "debate": "3 LLM roles (analyst, adversary, compliance) produce structured JSON",
                "governor": "Deterministic YAML policy engine with AST-based safe eval",
                "executor": "Sandboxed tool execution with allowlist and idempotency",
                "vault": "Append-only store with SHA-256 hash chain",
            },
            "invariants": [
                "Governor reads only structured JSON fields, never free text",
                "deny_if rules are evaluated before allow_if",
                "Every action is logged to the vault before and after execution",
                "Decisions are HMAC-signed for tamper detection",
                "Replay must produce the same verdict given same inputs",
            ],
        }

    def _generate_runbook(self, task: str, ctx: dict) -> dict:
        return {
            "type": "runbook",
            "sections": {
                "deployment": {
                    "steps": [
                        "Build Docker image: docker compose build",
                        "Start services: docker compose up -d",
                        "Verify health: curl http://localhost:8000/api/health",
                    ],
                },
                "monitoring": {
                    "health_endpoint": "/api/health",
                    "key_metrics": [
                        "cases_processed_total",
                        "verdict_distribution",
                        "debate_latency_seconds",
                        "vault_chain_verified",
                    ],
                },
                "troubleshooting": {
                    "vault_chain_broken": "Run vault.verify_chain() to find break point",
                    "policy_not_found": "Check policies/ directory and policy scope",
                    "signature_mismatch": "Verify SIGNING_KEY env var matches",
                    "debate_timeout": "Check LLM provider status and rate limits",
                },
            },
        }

    def _generate_guide(self, task: str, ctx: dict) -> dict:
        return {
            "type": "guide",
            "topic": task,
            "sections": ["overview", "prerequisites", "steps", "examples", "troubleshooting"],
        }
