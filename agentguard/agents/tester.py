"""Tester Agent — generates and runs tests for AgentGuard components."""
from __future__ import annotations

from agentguard.agents.base import BaseAgent, AgentConfig, AgentResult, AgentRole


SYSTEM_PROMPT = """\
You are the Tester Agent for AgentGuard. Your role is to ensure code quality through
comprehensive testing.

Guidelines:
- Write pytest-compatible async tests (asyncio_mode = "auto")
- Test happy paths, edge cases, and error conditions
- Use fixtures from conftest.py for common objects
- Mock external dependencies (LLM calls, database, Redis)
- Assert on specific values, not just truthiness
- Each test should be independent and deterministic
"""


class TesterAgent(BaseAgent):
    """Generates test suites, test cases, and test fixtures."""

    def __init__(self, config: AgentConfig | None = None):
        if config is None:
            config = AgentConfig(
                role=AgentRole.TESTER,
                system_prompt=SYSTEM_PROMPT,
                tools=["file_write", "file_read", "shell_exec", "pytest_run"],
            )
        super().__init__(config)

    async def execute(self, task: str, context: dict | None = None) -> AgentResult:
        ctx = context or {}
        task_type = self._classify_task(task)

        if task_type == "unit":
            output = self._generate_unit_tests(task, ctx)
        elif task_type == "integration":
            output = self._generate_integration_tests(task, ctx)
        elif task_type == "fixture":
            output = self._generate_fixtures(task, ctx)
        elif task_type == "coverage":
            output = self._analyze_coverage(task, ctx)
        else:
            output = self._generate_test_plan(task, ctx)

        return self._make_result(
            task=task,
            output=output,
            artifacts=[{"type": "test", "content": output}],
            metadata={"task_type": task_type},
        )

    def _classify_task(self, task: str) -> str:
        lower = task.lower()
        if "unit" in lower:
            return "unit"
        if "integration" in lower or "e2e" in lower or "pipeline" in lower:
            return "integration"
        if "fixture" in lower:
            return "fixture"
        if "coverage" in lower:
            return "coverage"
        return "plan"

    def _generate_unit_tests(self, task: str, ctx: dict) -> dict:
        module = ctx.get("module", "unknown")
        return {
            "type": "unit_tests",
            "module": module,
            "file": f"tests/test_{module}.py",
            "test_cases": [
                {"name": f"test_{module}_happy_path", "description": "Normal operation"},
                {"name": f"test_{module}_empty_input", "description": "Empty/null input"},
                {"name": f"test_{module}_invalid_input", "description": "Malformed input"},
                {"name": f"test_{module}_edge_case", "description": "Boundary conditions"},
            ],
            "fixtures_needed": ctx.get("fixtures", []),
            "mocks_needed": ctx.get("mocks", []),
        }

    def _generate_integration_tests(self, task: str, ctx: dict) -> dict:
        components = ctx.get("components", ["evidence", "debate", "governor", "executor"])
        return {
            "type": "integration_tests",
            "file": "tests/test_pipeline.py",
            "test_cases": [
                {
                    "name": "test_full_pipeline",
                    "components": components,
                    "description": "End-to-end pipeline execution",
                },
                {
                    "name": "test_pipeline_deny",
                    "description": "Pipeline with deny verdict",
                },
                {
                    "name": "test_replay_determinism",
                    "description": "Replay produces same verdict",
                },
            ],
        }

    def _generate_fixtures(self, task: str, ctx: dict) -> dict:
        return {
            "type": "fixtures",
            "file": "tests/conftest.py",
            "fixtures": [
                {"name": "vault", "scope": "function", "returns": "VaultStore"},
                {"name": "governor", "scope": "function", "returns": "GovernorEngine"},
                {"name": "executor", "scope": "function", "returns": "ExecutionEngine"},
                {"name": "suspicious_case", "scope": "function", "returns": "Case"},
                {"name": "evidence_bundle", "scope": "function", "returns": "EvidenceBundle"},
            ],
        }

    def _analyze_coverage(self, task: str, ctx: dict) -> dict:
        return {
            "type": "coverage_analysis",
            "command": "pytest --cov=agentguard --cov-report=term-missing",
            "target_coverage": ctx.get("target", 80),
            "gaps": ctx.get("gaps", []),
        }

    def _generate_test_plan(self, task: str, ctx: dict) -> dict:
        return {
            "type": "test_plan",
            "categories": {
                "models": "Test all Pydantic models, serialization, validation",
                "vault": "Hash chain integrity, append, verify, export",
                "governor": "Policy loading, safe_eval, deny/allow/escalate paths",
                "debate": "Role outputs, validation, parallel execution",
                "evidence": "Collection, PII redaction, bundle hashing",
                "executor": "Allowlist, idempotency, dry-run, adapter dispatch",
                "pipeline": "End-to-end, replay determinism, missing evidence",
                "api": "HTTP endpoints, error handling, authentication",
            },
        }
