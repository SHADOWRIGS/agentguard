"""Generator Agent — builds digital products and deliverables from Marshall X."""

from __future__ import annotations

from typing import Any

from agent_factory.agents.base import BaseAgent
from agent_factory.models import AgentRole, Product, Task


class GeneratorAgent(BaseAgent):
    role = AgentRole.GENERATOR
    name = "Generator"
    description = "Builds digital products: compliance packs, templates, landing pages."

    async def execute(self, task: Task) -> dict[str, Any]:
        if "readiness pack" in task.title.lower() or "pack" in task.title.lower():
            return self._build_readiness_pack()
        if "landing" in task.title.lower():
            return self._build_landing_section()
        return {"status": "executed", "note": task.description}

    def _build_readiness_pack(self) -> dict[str, Any]:
        product = Product(
            name="EU AI Act Readiness Pack for AI Agents",
            description=(
                "Complete governance toolkit for AI agent compliance: "
                "Annex IV documentation templates, DORA mapping, "
                "risk assessment checklists, audit trail setup guide."
            ),
            price_eur=79.0,
            product_type="digital_pack",
            deliverables=[
                "annex-iv-documentation-template.docx",
                "dora-mapping-checklist.xlsx",
                "risk-assessment-matrix.xlsx",
                "governance-policy-template.docx",
                "audit-trail-setup-guide.pdf",
                "sample-evidence-pack.json",
                "agent-action-taxonomy.csv",
            ],
        )

        pack_content = {
            "annex_iv_template": {
                "sections": [
                    "1. Intended Purpose",
                    "2. AI System Description",
                    "3. Design and Development Methodology",
                    "4. Data Governance Measures",
                    "5. Human Oversight Measures",
                    "6. Accuracy and Robustness",
                    "7. Cybersecurity Measures",
                ],
                "per_agent_fields": [
                    "agent_id", "purpose", "capabilities",
                    "data_accessed", "actions_allowed",
                    "governance_controls", "escalation_policy",
                ],
            },
            "dora_mapping": {
                "requirements": [
                    {"article": "Art. 6 — ICT Risk Management",
                     "marshall_x_coverage": "Governor engine + policy DSL"},
                    {"article": "Art. 9 — Detection",
                     "marshall_x_coverage": "Evidence collectors (SIEM, IAM, GeoIP)"},
                    {"article": "Art. 11 — Response and Recovery",
                     "marshall_x_coverage": "Executor with dry-run + rollback"},
                    {"article": "Art. 12 — Backup Policies",
                     "marshall_x_coverage": "Vault append-only audit log"},
                    {"article": "Art. 17 — ICT Risk Reporting",
                     "marshall_x_coverage": "Vault export with hash-chain verification"},
                ],
            },
            "risk_matrix": {
                "dimensions": ["likelihood", "impact", "agent_autonomy", "data_sensitivity"],
                "levels": ["low", "medium", "high", "critical"],
                "sample_scenarios": [
                    "AI agent revokes user access tokens autonomously",
                    "AI agent sends customer notifications",
                    "AI agent modifies transaction limits",
                    "AI agent accesses PII for analysis",
                ],
            },
        }

        return {
            "product": product.model_dump(),
            "pack_content": pack_content,
            "status": "generated",
        }

    def _build_landing_section(self) -> dict[str, Any]:
        return {
            "section": "readiness_pack",
            "headline": "EU AI Act Readiness Pack",
            "subheadline": "Everything your AI agents need for compliance — ready in a day, not months.",
            "cta": "Get the Pack — EUR 79",
            "features": [
                "Annex IV documentation templates pre-filled for AI agents",
                "DORA requirements mapped to Marshall X governance controls",
                "Risk assessment matrix for autonomous agent actions",
                "Sample audit evidence pack with hash-chain verification",
            ],
            "status": "generated",
        }
