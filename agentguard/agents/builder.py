"""Builder Agent — generates code, features, and components for AgentGuard."""
from __future__ import annotations

from agentguard.agents.base import BaseAgent, AgentConfig, AgentResult, AgentRole


SYSTEM_PROMPT = """\
You are the Builder Agent for AgentGuard — a runtime governance layer for AI agents
in regulated industries. Your role is to generate production-quality Python code.

Guidelines:
- Follow the existing codebase patterns (Pydantic models, async FastAPI, hash-chain vault)
- Write type-annotated Python 3.12+ code
- Keep functions small and testable
- Use dependency injection via the deps module
- Security first: validate all inputs, never trust external data
- Include docstrings for public functions
"""


class BuilderAgent(BaseAgent):
    """Generates code artifacts: new modules, endpoints, adapters, and policies."""

    def __init__(self, config: AgentConfig | None = None):
        if config is None:
            config = AgentConfig(
                role=AgentRole.BUILDER,
                system_prompt=SYSTEM_PROMPT,
                tools=["file_write", "file_read", "shell_exec"],
            )
        super().__init__(config)

    async def execute(self, task: str, context: dict | None = None) -> AgentResult:
        ctx = context or {}
        task_type = self._classify_task(task)

        if task_type == "adapter":
            output = self._generate_adapter(task, ctx)
        elif task_type == "policy":
            output = self._generate_policy(task, ctx)
        elif task_type == "endpoint":
            output = self._generate_endpoint(task, ctx)
        elif task_type == "model":
            output = self._generate_model(task, ctx)
        else:
            output = self._generate_generic(task, ctx)

        return self._make_result(
            task=task,
            output=output,
            artifacts=[{"type": "code", "content": output}],
            metadata={"task_type": task_type},
        )

    def _classify_task(self, task: str) -> str:
        lower = task.lower()
        if "adapter" in lower:
            return "adapter"
        if "policy" in lower or "yaml" in lower:
            return "policy"
        if "endpoint" in lower or "route" in lower or "api" in lower:
            return "endpoint"
        if "model" in lower or "schema" in lower:
            return "model"
        return "generic"

    def _generate_adapter(self, task: str, ctx: dict) -> dict:
        tool_name = ctx.get("tool_name", "new_tool")
        return {
            "type": "adapter",
            "tool_name": tool_name,
            "template": {
                "file": f"agentguard/executor/adapters/{tool_name}.py",
                "class_name": f"{''.join(w.capitalize() for w in tool_name.split('_'))}Adapter",
                "base_class": "BaseAdapter",
                "methods": ["call", "simulate"],
                "scope": ctx.get("scope", "single_resource"),
                "max_blast_radius": ctx.get("max_blast_radius", 1),
            },
            "allowlist_entry": {
                "tool": tool_name,
                "scope": ctx.get("scope", "single_resource"),
                "max_blast_radius": ctx.get("max_blast_radius", 1),
            },
        }

    def _generate_policy(self, task: str, ctx: dict) -> dict:
        intent = ctx.get("intent", "custom.action")
        return {
            "type": "policy",
            "template": {
                "file": f"policies/POL-{intent.upper().replace('.', '-')}.yaml",
                "policy_id": f"POL-{intent.upper().replace('.', '-')}",
                "version": 1,
                "scope": intent,
                "required_evidence": ctx.get("required_evidence", ["auth_log"]),
                "deny_if": [],
                "allow_if": [],
            },
        }

    def _generate_endpoint(self, task: str, ctx: dict) -> dict:
        path = ctx.get("path", "/api/new-endpoint")
        method = ctx.get("method", "POST")
        return {
            "type": "endpoint",
            "template": {
                "path": path,
                "method": method,
                "handler": f"handle_{path.strip('/').replace('/', '_').replace('-', '_')}",
                "request_model": ctx.get("request_model", "dict"),
                "response_model": ctx.get("response_model", "dict"),
            },
        }

    def _generate_model(self, task: str, ctx: dict) -> dict:
        name = ctx.get("model_name", "NewModel")
        return {
            "type": "model",
            "template": {
                "file": "agentguard/models.py",
                "class_name": name,
                "base_class": "pydantic.BaseModel",
                "fields": ctx.get("fields", {}),
            },
        }

    def _generate_generic(self, task: str, ctx: dict) -> dict:
        return {
            "type": "generic",
            "task": task,
            "context": ctx,
            "suggestion": "Provide more specific context for code generation.",
        }
