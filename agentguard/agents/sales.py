"""Sales Agent — generates marketing content, pitches, and competitive analysis."""
from __future__ import annotations

from agentguard.agents.base import BaseAgent, AgentConfig, AgentResult, AgentRole


SYSTEM_PROMPT = """\
You are the Sales Agent for AgentGuard. Your role is to create compelling sales
and marketing content for regulated industries (banking, fintech, insurance).

Guidelines:
- Focus on compliance, auditability, and risk reduction
- Use concrete metrics and ROI examples
- Address regulatory requirements (Basel III, DORA, SOC 2)
- Differentiate from alternatives (manual review, simple rule engines)
- Speak the language of CISOs, compliance officers, and CTO/CTOs
"""


class SalesAgent(BaseAgent):
    """Generates sales materials: pitches, case studies, competitive analysis, and landing pages."""

    def __init__(self, config: AgentConfig | None = None):
        if config is None:
            config = AgentConfig(
                role=AgentRole.SALES,
                system_prompt=SYSTEM_PROMPT,
                tools=["file_write"],
            )
        super().__init__(config)

    async def execute(self, task: str, context: dict | None = None) -> AgentResult:
        ctx = context or {}
        content_type = self._classify_content(task)

        if content_type == "pitch":
            output = self._generate_pitch(task, ctx)
        elif content_type == "case_study":
            output = self._generate_case_study(task, ctx)
        elif content_type == "competitive":
            output = self._generate_competitive_analysis(task, ctx)
        elif content_type == "landing":
            output = self._generate_landing_page(task, ctx)
        else:
            output = self._generate_email(task, ctx)

        return self._make_result(
            task=task,
            output=output,
            artifacts=[{"type": "marketing", "content": output}],
            metadata={"content_type": content_type},
        )

    def _classify_content(self, task: str) -> str:
        lower = task.lower()
        if "pitch" in lower or "deck" in lower or "presentation" in lower:
            return "pitch"
        if "case study" in lower or "success story" in lower:
            return "case_study"
        if "competitive" in lower or "comparison" in lower or "vs" in lower:
            return "competitive"
        if "landing" in lower or "page" in lower or "website" in lower:
            return "landing"
        return "email"

    def _generate_pitch(self, task: str, ctx: dict) -> dict:
        audience = ctx.get("audience", "CISO")
        return {
            "type": "pitch",
            "audience": audience,
            "slides": [
                {
                    "title": "The Problem",
                    "content": (
                        "AI agents in banking make thousands of decisions per hour. "
                        "Manual review can't keep up. Rule engines miss context. "
                        "Regulators demand explainable, auditable AI governance."
                    ),
                },
                {
                    "title": "AgentGuard: AI Governance That Scales",
                    "content": (
                        "Three-layer architecture: LLM debate for context, "
                        "deterministic policy for consistency, sandboxed execution for safety."
                    ),
                },
                {
                    "title": "How It Works",
                    "content": (
                        "1. Evidence collection with PII redaction\n"
                        "2. Multi-role AI debate (analyst, adversary, compliance)\n"
                        "3. Deterministic policy evaluation (YAML DSL)\n"
                        "4. Sandboxed execution with allowlisted tools\n"
                        "5. Immutable audit trail with hash-chain verification"
                    ),
                },
                {
                    "title": "Why AgentGuard",
                    "points": [
                        "Deterministic verdicts — same input, same output, always",
                        "Complete audit trail — every decision is verifiable",
                        "Replay capability — prove compliance at any point",
                        "HMAC-signed decisions — tamper-evident chain of custody",
                        "Dry-run default — test before production impact",
                    ],
                },
                {
                    "title": "ROI",
                    "metrics": {
                        "review_time_reduction": "90% (from hours to seconds)",
                        "false_positive_reduction": "60% (multi-role debate catches edge cases)",
                        "audit_preparation": "From weeks to minutes",
                        "compliance_coverage": "100% of agent actions tracked",
                    },
                },
            ],
        }

    def _generate_case_study(self, task: str, ctx: dict) -> dict:
        industry = ctx.get("industry", "fintech")
        return {
            "type": "case_study",
            "industry": industry,
            "template": {
                "challenge": f"A {industry} company needed to govern AI agent actions while maintaining speed",
                "solution": "Deployed AgentGuard with custom policies for their regulatory requirements",
                "results": {
                    "decision_latency": "< 500ms per case",
                    "audit_readiness": "100% of actions logged and verifiable",
                    "false_positive_rate": "< 5% with multi-role debate",
                    "compliance_gaps": "Zero findings in latest SOC 2 audit",
                },
                "quote": f"AgentGuard gave us confidence to scale AI automation in a regulated environment.",
            },
        }

    def _generate_competitive_analysis(self, task: str, ctx: dict) -> dict:
        return {
            "type": "competitive_analysis",
            "comparison": {
                "AgentGuard": {
                    "approach": "LLM debate + deterministic policy + sandboxed execution",
                    "auditability": "Full hash-chain vault with replay",
                    "customization": "YAML policy DSL, custom adapters",
                    "deployment": "Self-hosted, air-gapped capable",
                },
                "Manual Review": {
                    "approach": "Human reviewers check each decision",
                    "auditability": "Paper trails, inconsistent",
                    "scalability": "Linear cost growth",
                    "speed": "Hours to days",
                },
                "Simple Rule Engine": {
                    "approach": "If-then rules without context",
                    "auditability": "Rule execution logs",
                    "limitation": "Can't handle nuance or context",
                    "maintenance": "Rule explosion as complexity grows",
                },
            },
        }

    def _generate_landing_page(self, task: str, ctx: dict) -> dict:
        return {
            "type": "landing_page",
            "sections": {
                "hero": {
                    "headline": "Govern AI Agents with Confidence",
                    "subheadline": "Runtime policy enforcement for AI agents in regulated industries",
                    "cta": "Start Free Trial",
                },
                "features": [
                    {"title": "Multi-Role Debate", "description": "Three AI perspectives analyze every decision"},
                    {"title": "Deterministic Policies", "description": "YAML-based rules that never drift"},
                    {"title": "Immutable Audit", "description": "Hash-chain verified evidence trail"},
                    {"title": "Sandboxed Execution", "description": "Allowlisted tools with dry-run default"},
                ],
                "social_proof": {
                    "stat1": "10,000+ decisions governed",
                    "stat2": "< 500ms average latency",
                    "stat3": "100% audit coverage",
                },
            },
        }

    def _generate_email(self, task: str, ctx: dict) -> dict:
        return {
            "type": "email",
            "template": {
                "subject": ctx.get("subject", "AI Agent Governance for Regulated Industries"),
                "preview": "How AgentGuard ensures every AI decision is compliant and auditable",
                "body_sections": ["problem_statement", "solution_overview", "social_proof", "cta"],
                "cta": "Schedule a Demo",
            },
        }
