"""Reviewer Agent — performs code review and security analysis."""
from __future__ import annotations

from agentguard.agents.base import BaseAgent, AgentConfig, AgentResult, AgentRole


SYSTEM_PROMPT = """\
You are the Reviewer Agent for AgentGuard. Your role is to review code for correctness,
security, and adherence to project standards.

Review criteria:
- Security: input validation, injection prevention, auth checks, secrets handling
- Correctness: logic errors, edge cases, error handling, type safety
- Architecture: separation of concerns, dependency direction, testability
- Performance: N+1 queries, unnecessary allocations, blocking I/O in async
- Standards: naming conventions, docstrings, type annotations, test coverage
"""


class ReviewerAgent(BaseAgent):
    """Reviews code changes for security, correctness, and quality."""

    def __init__(self, config: AgentConfig | None = None):
        if config is None:
            config = AgentConfig(
                role=AgentRole.REVIEWER,
                system_prompt=SYSTEM_PROMPT,
                tools=["file_read", "grep", "git_diff"],
            )
        super().__init__(config)

    async def execute(self, task: str, context: dict | None = None) -> AgentResult:
        ctx = context or {}
        review_type = self._classify_review(task)

        if review_type == "security":
            output = self._security_review(task, ctx)
        elif review_type == "architecture":
            output = self._architecture_review(task, ctx)
        elif review_type == "pr":
            output = self._pr_review(task, ctx)
        else:
            output = self._general_review(task, ctx)

        return self._make_result(
            task=task,
            output=output,
            metadata={"review_type": review_type},
        )

    def _classify_review(self, task: str) -> str:
        lower = task.lower()
        if "security" in lower or "vuln" in lower:
            return "security"
        if "architecture" in lower or "design" in lower:
            return "architecture"
        if "pr" in lower or "pull request" in lower or "diff" in lower:
            return "pr"
        return "general"

    def _security_review(self, task: str, ctx: dict) -> dict:
        return {
            "type": "security_review",
            "checklist": {
                "input_validation": {
                    "description": "All external inputs are validated via Pydantic",
                    "checks": [
                        "API request bodies use Pydantic models",
                        "Path parameters are type-annotated",
                        "Query parameters have validators",
                        "File uploads are size-limited and type-checked",
                    ],
                },
                "injection_prevention": {
                    "description": "No injection vectors in queries or commands",
                    "checks": [
                        "SQL uses parameterized queries (SQLAlchemy ORM)",
                        "No shell command construction from user input",
                        "YAML parsing uses safe_load",
                        "JSON parsing uses standard library",
                    ],
                },
                "auth_and_access": {
                    "description": "Authentication and authorization enforced",
                    "checks": [
                        "API endpoints require authentication",
                        "Tenant isolation in data access",
                        "HMAC signatures verified on decisions",
                        "Role-based access on admin endpoints",
                    ],
                },
                "secrets": {
                    "description": "No secrets in code or logs",
                    "checks": [
                        "Signing keys from environment variables",
                        "No hardcoded credentials",
                        "PII redacted in vault entries",
                        "Logs don't contain sensitive data",
                    ],
                },
                "safe_eval": {
                    "description": "AST-based expression evaluator is safe",
                    "checks": [
                        "Only allowed AST node types",
                        "No function calls in expressions",
                        "No attribute access on mutable objects",
                        "Recursion depth limited",
                    ],
                },
            },
            "files": ctx.get("files", []),
        }

    def _architecture_review(self, task: str, ctx: dict) -> dict:
        return {
            "type": "architecture_review",
            "layers": {
                "gateway": "FastAPI routes, request/response handling",
                "evidence": "Data collection and PII redaction",
                "debate": "LLM orchestration with structured output",
                "governor": "Deterministic policy evaluation",
                "executor": "Sandboxed tool execution",
                "vault": "Immutable audit trail",
            },
            "principles": [
                "Data flows one direction: Request → Evidence → Debate → Governor → Execute → Audit",
                "Governor never reads LLM free text — only structured JSON fields",
                "Vault is append-only with hash chain",
                "Executor uses allowlisted tools only",
                "Each layer has its own models and interfaces",
            ],
            "anti_patterns": [
                "Direct database access from route handlers",
                "Business logic in Jinja templates",
                "Shared mutable state between requests",
                "Circular imports between layers",
            ],
        }

    def _pr_review(self, task: str, ctx: dict) -> dict:
        return {
            "type": "pr_review",
            "diff_files": ctx.get("files", []),
            "review_dimensions": [
                "correctness",
                "security",
                "test_coverage",
                "documentation",
                "backwards_compatibility",
            ],
            "template": {
                "summary": "Brief description of changes",
                "findings": [],
                "verdict": "approve | request_changes | comment",
            },
        }

    def _general_review(self, task: str, ctx: dict) -> dict:
        return {
            "type": "general_review",
            "scope": task,
            "dimensions": [
                "correctness",
                "readability",
                "performance",
                "security",
                "test_coverage",
            ],
        }
