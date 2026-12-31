"""Content Agent — creates marketing content: emails, posts, case studies."""

from __future__ import annotations

from typing import Any

from agent_factory.agents.base import BaseAgent
from agent_factory.models import AgentRole, ContentPiece, Task


class ContentAgent(BaseAgent):
    role = AgentRole.CONTENT
    name = "Content"
    description = "Creates outreach emails, LinkedIn posts, blog content, case studies."

    async def execute(self, task: Task) -> dict[str, Any]:
        if "email" in task.title.lower() and "draft" in task.title.lower():
            return self._draft_outreach_emails()
        if "linkedin" in task.title.lower():
            return self._create_linkedin_post()
        return {"status": "executed", "note": task.description}

    def _draft_outreach_emails(self) -> dict[str, Any]:
        templates = [
            ContentPiece(
                content_type="email_template",
                title="Cold Outreach — Compliance Angle",
                target_audience="CTO/CPO at EU fintechs",
                body=(
                    "Subject: Your AI agents and the EU AI Act — quick question\\n\\n"
                    "Hi {first_name},\\n\\n"
                    "I noticed {company} is deploying AI agents for {use_case}. "
                    "With the EU AI Act enforcement starting, teams using autonomous agents "
                    "need governance controls and audit trails — especially in financial services.\\n\\n"
                    "We built Marshall X, an open-source runtime governance layer that sits between "
                    "your AI agents and their actions. Every decision goes through policy evaluation, "
                    "multi-role debate, and an append-only audit vault.\\n\\n"
                    "Would a 15-minute call make sense to discuss how {company} is approaching "
                    "agent governance?\\n\\n"
                    "Best,\\n{sender_name}"
                ),
            ),
            ContentPiece(
                content_type="email_template",
                title="Cold Outreach — Pain Point Angle",
                target_audience="Head of Compliance at EU fintechs",
                body=(
                    "Subject: AI agent audit trails for {company}\\n\\n"
                    "Hi {first_name},\\n\\n"
                    "Quick question: does your team have full audit trails for AI agent actions?\\n\\n"
                    "We hear from compliance teams that AI agents are a blind spot — "
                    "they act autonomously but decisions aren't logged in a way regulators accept.\\n\\n"
                    "We created the EU AI Act Readiness Pack specifically for this: "
                    "Annex IV templates, DORA mapping, and a sample evidence pack "
                    "showing what compliant agent governance looks like.\\n\\n"
                    "Happy to send it over if useful.\\n\\n"
                    "Best,\\n{sender_name}"
                ),
            ),
            ContentPiece(
                content_type="email_template",
                title="Follow-up — Value Add",
                target_audience="Previous outreach recipients",
                body=(
                    "Subject: Re: AI agent governance\\n\\n"
                    "Hi {first_name},\\n\\n"
                    "Following up — I put together a short comparison of how the EU AI Act "
                    "applies to different types of AI agents (chatbots vs. autonomous decision-makers). "
                    "Thought it might be useful for {company}.\\n\\n"
                    "Here's the link: {link}\\n\\n"
                    "Let me know if 15 minutes would be helpful to discuss.\\n\\n"
                    "Best,\\n{sender_name}"
                ),
            ),
        ]

        return {
            "templates": [t.model_dump() for t in templates],
            "count": len(templates),
            "status": "drafts_ready",
            "next_step": "BOSS approval required before sending",
        }

    def _create_linkedin_post(self) -> dict[str, Any]:
        post = ContentPiece(
            content_type="linkedin_post",
            title="EU AI Act and AI Agents",
            target_audience="Fintech CTOs, compliance professionals",
            body=(
                "AI agents are making autonomous decisions in financial services "
                "right now — revoking access tokens, adjusting limits, flagging transactions.\\n\\n"
                "But here's the problem: most teams have zero governance over these actions.\\n\\n"
                "The EU AI Act requires:\\n"
                "- Documentation of AI system behavior (Annex IV)\\n"
                "- Human oversight mechanisms\\n"
                "- Audit trails for high-risk AI systems\\n\\n"
                "We built Marshall X to solve this — an open-source governance layer "
                "that evaluates every agent action against policy before execution, "
                "with a tamper-proof audit trail.\\n\\n"
                "If your team deploys AI agents in the EU, check out our "
                "Readiness Pack with Annex IV templates and DORA mapping: {link}\\n\\n"
                "#EUAIAct #AIGovernance #Fintech #Compliance #AIAgents"
            ),
        )

        return {
            "post": post.model_dump(),
            "status": "draft",
            "next_step": "BOSS approval required before publishing",
        }
