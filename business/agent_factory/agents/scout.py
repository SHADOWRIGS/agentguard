"""Scout Agent — finds and qualifies leads (EU fintechs with AI agents)."""

from __future__ import annotations

from typing import Any

from agent_factory.agents.base import BaseAgent
from agent_factory.models import AgentRole, Lead, Task


class ScoutAgent(BaseAgent):
    role = AgentRole.SCOUT
    name = "Scout"
    description = "Finds EU fintechs using AI agents. OSINT-based lead generation."

    async def execute(self, task: Task) -> dict[str, Any]:
        if "scout" in task.title.lower() or "fintech" in task.title.lower():
            return self._scout_fintechs()
        return {"status": "executed", "note": task.description}

    def _scout_fintechs(self) -> dict[str, Any]:
        """Generate a lead list template with scoring criteria.

        In production, this would query LinkedIn, Crunchbase, and
        company websites. For now, it defines the search criteria
        and scoring model.
        """
        search_criteria = {
            "industry": ["fintech", "insurtech", "regtech", "banking"],
            "region": ["EU", "EEA", "UK"],
            "signals": [
                "Uses AI agents / chatbots / autonomous workflows",
                "Recently raised Series A+ funding",
                "Hiring for AI/ML roles",
                "Mentions EU AI Act in blog/press",
                "Has compliance or GRC team",
            ],
            "data_sources": [
                "LinkedIn Sales Navigator",
                "Crunchbase",
                "EU AI Act Observatory",
                "Company engineering blogs",
                "GitHub (open-source agent frameworks)",
            ],
        }

        scoring_model = {
            "ai_agent_maturity": {"weight": 0.3, "levels": {
                "none": 0, "chatbot": 1, "workflow_automation": 2,
                "autonomous_agents": 3,
            }},
            "eu_presence": {"weight": 0.2, "levels": {
                "no_eu": 0, "eu_customers": 1, "eu_office": 2,
                "eu_hq": 3,
            }},
            "funding_stage": {"weight": 0.15, "levels": {
                "bootstrap": 1, "seed": 1, "series_a": 2,
                "series_b_plus": 3,
            }},
            "compliance_awareness": {"weight": 0.2, "levels": {
                "none": 0, "basic": 1, "active": 2, "certified": 3,
            }},
            "decision_maker_accessible": {"weight": 0.15, "levels": {
                "unknown": 0, "linkedin_found": 1,
                "email_found": 2, "warm_intro": 3,
            }},
        }

        sample_leads = [
            Lead(
                company="[Target Fintech 1]",
                domain="example-fintech.eu",
                country="Germany",
                contact_title="CTO",
                source="crunchbase",
                score=0,
                tags=["ai-agents", "eu-hq", "series-b"],
                notes="Template lead — replace with real data after BOSS approval",
            ),
        ]

        return {
            "search_criteria": search_criteria,
            "scoring_model": scoring_model,
            "sample_leads": [l.model_dump() for l in sample_leads],
            "status": "criteria_defined",
            "next_step": "BOSS approval required before running actual searches",
        }
