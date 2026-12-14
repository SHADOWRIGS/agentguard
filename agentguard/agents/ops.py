"""Ops Agent — handles deployment, monitoring, and infrastructure operations."""
from __future__ import annotations

from agentguard.agents.base import BaseAgent, AgentConfig, AgentResult, AgentRole


SYSTEM_PROMPT = """\
You are the Ops Agent for AgentGuard. Your role is to manage deployment, monitoring,
and infrastructure.

Guidelines:
- Automate everything that can be automated
- Use infrastructure as code (Docker Compose, Terraform)
- Monitor health, latency, and error rates
- Implement proper backup and recovery procedures
- Security: least privilege, encrypted connections, secret management
"""


class OpsAgent(BaseAgent):
    """Manages deployment, monitoring, scaling, and infrastructure operations."""

    def __init__(self, config: AgentConfig | None = None):
        if config is None:
            config = AgentConfig(
                role=AgentRole.OPS,
                system_prompt=SYSTEM_PROMPT,
                tools=["shell_exec", "file_write", "file_read", "docker", "terraform"],
            )
        super().__init__(config)

    async def execute(self, task: str, context: dict | None = None) -> AgentResult:
        ctx = context or {}
        ops_type = self._classify_ops(task)

        if ops_type == "deploy":
            output = self._generate_deployment(task, ctx)
        elif ops_type == "monitor":
            output = self._generate_monitoring(task, ctx)
        elif ops_type == "backup":
            output = self._generate_backup_plan(task, ctx)
        elif ops_type == "scale":
            output = self._generate_scaling_plan(task, ctx)
        else:
            output = self._generate_health_check(task, ctx)

        return self._make_result(
            task=task,
            output=output,
            artifacts=[{"type": "ops", "content": output}],
            metadata={"ops_type": ops_type},
        )

    def _classify_ops(self, task: str) -> str:
        lower = task.lower()
        if any(w in lower for w in ["deploy", "release", "ship", "push"]):
            return "deploy"
        if any(w in lower for w in ["monitor", "alert", "metric", "dashboard"]):
            return "monitor"
        if any(w in lower for w in ["backup", "restore", "recovery", "disaster"]):
            return "backup"
        if any(w in lower for w in ["scale", "performance", "load", "capacity"]):
            return "scale"
        return "health"

    def _generate_deployment(self, task: str, ctx: dict) -> dict:
        env = ctx.get("environment", "production")
        return {
            "type": "deployment",
            "environment": env,
            "steps": [
                {
                    "name": "pre_deploy_checks",
                    "commands": [
                        "pytest --tb=short -q",
                        "docker compose config --quiet",
                        "git status --porcelain",
                    ],
                },
                {
                    "name": "build",
                    "commands": [
                        "docker compose build --no-cache agentguard",
                        "docker compose pull postgres redis",
                    ],
                },
                {
                    "name": "deploy",
                    "commands": [
                        "docker compose down",
                        "docker compose up -d",
                        "sleep 10",
                    ],
                },
                {
                    "name": "verify",
                    "commands": [
                        "curl -sf http://localhost:8000/api/health",
                        "docker compose logs --tail=20 agentguard",
                    ],
                },
                {
                    "name": "rollback_plan",
                    "trigger": "health check fails",
                    "commands": [
                        "docker compose down",
                        "git checkout HEAD~1 -- docker-compose.yaml Dockerfile",
                        "docker compose up -d",
                    ],
                },
            ],
            "env_vars": {
                "DRY_RUN": "false" if env == "production" else "true",
                "LOG_LEVEL": "INFO",
                "SIGNING_KEY": "${SIGNING_KEY}",
                "POLICIES_DIR": "/app/policies",
            },
        }

    def _generate_monitoring(self, task: str, ctx: dict) -> dict:
        return {
            "type": "monitoring",
            "health_checks": [
                {"name": "api_health", "endpoint": "/api/health", "interval": "30s", "timeout": "5s"},
                {"name": "postgres", "type": "tcp", "host": "postgres", "port": 5432, "interval": "30s"},
                {"name": "redis", "type": "tcp", "host": "redis", "port": 6379, "interval": "30s"},
            ],
            "metrics": {
                "cases_total": {"type": "counter", "description": "Total cases processed"},
                "verdict_distribution": {"type": "counter", "labels": ["verdict"], "description": "Verdicts by type"},
                "processing_duration": {"type": "histogram", "description": "Case processing time in seconds"},
                "debate_duration": {"type": "histogram", "description": "Debate engine latency"},
                "vault_entries": {"type": "gauge", "description": "Total vault entries"},
                "chain_valid": {"type": "gauge", "description": "1 if chain is valid, 0 if broken"},
            },
            "alerts": [
                {"name": "high_error_rate", "condition": "rate(errors[5m]) > 0.05", "severity": "critical"},
                {"name": "slow_processing", "condition": "histogram_quantile(0.95, processing_duration) > 10", "severity": "warning"},
                {"name": "vault_chain_broken", "condition": "chain_valid == 0", "severity": "critical"},
                {"name": "high_escalation_rate", "condition": "rate(verdict{verdict='ESCALATE'}[1h]) > 0.3", "severity": "warning"},
            ],
        }

    def _generate_backup_plan(self, task: str, ctx: dict) -> dict:
        return {
            "type": "backup",
            "strategy": {
                "vault_data": {
                    "method": "pg_dump with custom format",
                    "frequency": "every 6 hours",
                    "retention": "30 days",
                    "command": "pg_dump -Fc -h postgres -U agentguard agentguard > /backups/vault_$(date +%Y%m%d_%H%M).dump",
                },
                "policies": {
                    "method": "git repository",
                    "frequency": "on every change (git commit)",
                    "retention": "full git history",
                },
                "configuration": {
                    "method": "encrypted archive",
                    "frequency": "on change",
                    "includes": [".env", "docker-compose.yaml", "policies/"],
                    "excludes": ["__pycache__", "*.pyc", ".git"],
                },
            },
            "recovery": {
                "steps": [
                    "Provision new infrastructure (docker compose up -d postgres redis)",
                    "Restore database: pg_restore -h postgres -U agentguard -d agentguard backup.dump",
                    "Verify vault chain: POST /api/cases/{any_id}/replay",
                    "Deploy application: docker compose up -d agentguard",
                    "Run health check: curl /api/health",
                ],
                "rto": "< 1 hour",
                "rpo": "< 6 hours (backup frequency)",
            },
        }

    def _generate_scaling_plan(self, task: str, ctx: dict) -> dict:
        return {
            "type": "scaling",
            "current": {
                "architecture": "Single instance with Docker Compose",
                "capacity": "~100 cases/minute",
                "bottleneck": "LLM debate latency",
            },
            "scaling_path": [
                {
                    "phase": "Vertical",
                    "trigger": "CPU > 80% sustained",
                    "action": "Increase container resources (CPU, memory)",
                    "capacity": "~200 cases/minute",
                },
                {
                    "phase": "Horizontal API",
                    "trigger": "Single instance maxed",
                    "action": "Multiple API instances behind load balancer",
                    "requirements": ["Shared database", "Redis for session/cache", "Stateless app"],
                    "capacity": "~500 cases/minute per instance",
                },
                {
                    "phase": "Async Debate",
                    "trigger": "Debate latency > 5s p95",
                    "action": "Queue-based debate processing with workers",
                    "requirements": ["Redis/RabbitMQ queue", "Worker pool", "Webhook/polling for results"],
                    "capacity": "~1000 cases/minute",
                },
            ],
        }

    def _generate_health_check(self, task: str, ctx: dict) -> dict:
        return {
            "type": "health_check",
            "checks": {
                "application": "GET /api/health → 200 OK",
                "database": "SELECT 1 → success",
                "redis": "PING → PONG",
                "vault_integrity": "verify_chain() → True",
                "policy_loaded": "len(policies) > 0",
                "disk_space": "df -h → < 80% usage",
            },
        }
