"""Debate orchestrator — runs LLM roles in parallel against a frozen evidence bundle."""

from __future__ import annotations

import json
import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from agentguard.config import settings
from agentguard.models import (
    Case,
    Claim,
    DebateOutput,
    DebateRole,
    EvidenceBundle,
    ModelInfo,
    sha256_hex,
)

from .model_client import ModelClient
from .validate import sanitize_evidence, validate_output

logger = logging.getLogger(__name__)

_ROLES_DIR = Path(__file__).parent / "roles"
_SCHEMA_PATH = Path(__file__).parent / "schemas" / "debate_output.json"

_ROLE_FILES: dict[DebateRole, str] = {
    DebateRole.ANALYST: "analyst.md",
    DebateRole.ADVERSARY: "adversary.md",
    DebateRole.COMPLIANCE: "compliance.md",
}


def _load_prompt(role: DebateRole) -> str:
    return (_ROLES_DIR / _ROLE_FILES[role]).read_text()


def _load_schema() -> dict:
    return json.loads(_SCHEMA_PATH.read_text())


def _build_user_prompt(case: Case, bundle: EvidenceBundle) -> str:
    facts_list = [
        {"id": f.id, "type": f.type, "value": f.value, "provenance": f.provenance}
        for f in bundle.facts
    ]
    return json.dumps(
        {
            "case_id": case.case_id,
            "intent": case.intent,
            "input": case.input,
            "evidence_bundle_hash": bundle.bundle_hash,
            "facts": facts_list,
        },
        indent=2,
        default=str,
    )


def _unavailable_output(role: DebateRole, case: Case, bundle: EvidenceBundle) -> DebateOutput:
    return DebateOutput(
        role=role,
        case_id=case.case_id,
        evidence_bundle_hash=bundle.bundle_hash,
        proposed_action="none",
        claims=[],
        risk_flags=["model_unavailable"],
        policy_refs=[],
        risk_score=0.0,
        confidence=0.0,
        rationale="Model unavailable — debate role could not execute.",
        model=ModelInfo(name="unavailable", version="0", prompt_hash=""),
    )


class DebateOrchestrator:
    def __init__(self, client: ModelClient | None = None) -> None:
        self.client = client or ModelClient()
        self.schema = _load_schema()

    def _run_role(self, role: DebateRole, case: Case, bundle: EvidenceBundle) -> DebateOutput:
        system_prompt = _load_prompt(role)
        user_prompt = _build_user_prompt(case, bundle)
        prompt_hash = sha256_hex(system_prompt.encode())

        try:
            raw = self.client.call(system_prompt, user_prompt, json_schema=self.schema)
        except Exception:
            logger.exception("Model call failed for role %s", role.value)
            return _unavailable_output(role, case, bundle)

        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            logger.error("Non-JSON response from model for role %s", role.value)
            return _unavailable_output(role, case, bundle)

        data["role"] = role.value
        data["case_id"] = case.case_id
        data["evidence_bundle_hash"] = bundle.bundle_hash

        claims = [
            Claim(
                claim=c.get("claim", ""),
                evidence_ids=c.get("evidence_ids", []),
                confidence=float(c.get("confidence", 0.0)),
            )
            for c in data.get("claims", [])
        ]

        output = DebateOutput(
            role=role,
            case_id=case.case_id,
            evidence_bundle_hash=bundle.bundle_hash,
            proposed_action=data.get("proposed_action", "none"),
            claims=claims,
            risk_flags=data.get("risk_flags", []),
            policy_refs=data.get("policy_refs", []),
            risk_score=float(data.get("risk_score", 0.0)),
            confidence=float(data.get("confidence", 0.0)),
            rationale=data.get("rationale", ""),
            model=ModelInfo(
                name=settings.model_name,
                version=data.get("model", {}).get("version", "unknown"),
                prompt_hash=prompt_hash,
            ),
        )

        return validate_output(output, bundle)

    def run(self, case: Case, bundle: EvidenceBundle) -> list[DebateOutput]:
        """Run all debate roles in parallel against the same evidence snapshot."""
        safe_facts = sanitize_evidence(bundle.facts)
        sanitized_bundle = EvidenceBundle(
            bundle_id=bundle.bundle_id,
            case_id=bundle.case_id,
            facts=safe_facts,
            redactions=bundle.redactions,
            bundle_hash=bundle.bundle_hash,
        )

        roles = [DebateRole.ANALYST, DebateRole.ADVERSARY, DebateRole.COMPLIANCE]
        outputs: list[DebateOutput] = []

        with ThreadPoolExecutor(max_workers=len(roles)) as pool:
            futures = {
                pool.submit(self._run_role, role, case, sanitized_bundle): role for role in roles
            }
            for future in as_completed(futures):
                role = futures[future]
                try:
                    outputs.append(future.result())
                except Exception:
                    logger.exception("Debate role %s raised", role.value)
                    outputs.append(_unavailable_output(role, case, sanitized_bundle))

        return outputs
