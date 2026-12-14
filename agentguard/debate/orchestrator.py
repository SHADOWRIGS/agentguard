"""Debate orchestrator — runs LLM roles in parallel against evidence."""

from __future__ import annotations

from agentguard.models import (
    Claim,
    DebateOutput,
    EvidenceBundle,
    ModelInfo,
    Role,
    sha256_hex,
)


class DebateOrchestrator:
    """Orchestrates debate between roles. MVP uses deterministic stubs."""

    def __init__(self, use_llm: bool = False) -> None:
        self._use_llm = use_llm

    async def run(self, case: "Case", bundle: EvidenceBundle) -> list[DebateOutput]:
        from agentguard.models import Case as _Case
        case_id = case.case_id if isinstance(case, _Case) else case
        roles = [Role.ANALYST, Role.ADVERSARY, Role.COMPLIANCE]
        outputs = [self._run_role(role, case_id, bundle) for role in roles]
        return outputs

    def _run_role(self, role: Role, case_id: str, bundle: EvidenceBundle) -> DebateOutput:
        if self._use_llm:
            raise NotImplementedError("LLM debate not implemented in MVP")
        return self._stub_role(role, case_id, bundle)

    def _stub_role(self, role: Role, case_id: str, bundle: EvidenceBundle) -> DebateOutput:
        evidence_ids = [f.id for f in bundle.facts]
        facts_map = {f.type: f.value for f in bundle.facts}

        geoip = facts_map.get("geoip", {})
        auth_log = facts_map.get("auth_log", {})
        account = facts_map.get("account_profile", {})
        siem = facts_map.get("siem_alert", {})

        countries = geoip.get("countries_10min", 0)
        failed = auth_log.get("failed_attempts", 0)
        tier = account.get("tier", "standard")
        severity = siem.get("severity", "low")

        if role == Role.ANALYST:
            risk_score = min(1.0, (countries / 5) * 0.5 + (failed / 10) * 0.5)
            return DebateOutput(
                role=role,
                case_id=case_id,
                evidence_bundle_hash=bundle.bundle_hash,
                proposed_action="revoke_token",
                claims=[
                    Claim(
                        claim=f"Token used from {countries} countries in 10 min",
                        evidence_ids=[eid for eid in evidence_ids if "geoip" in eid or True][:2],
                        confidence=0.9,
                    ),
                    Claim(
                        claim=f"{failed} failed auth attempts",
                        evidence_ids=evidence_ids[:1],
                        confidence=0.85,
                    ),
                ],
                risk_flags=[],
                policy_refs=["POL-IAM-007"],
                risk_score=risk_score,
                confidence=0.85,
                rationale="Multiple countries and failed attempts indicate compromised token",
                model=ModelInfo(name="stub", version="0.1", prompt_hash=sha256_hex(b"analyst")),
            )
        elif role == Role.ADVERSARY:
            is_travel = geoip.get("distance_km", 0) < 500
            risk_score = 0.2 if is_travel else 0.7
            risk_flags = ["false_positive_travel"] if is_travel else []
            return DebateOutput(
                role=role,
                case_id=case_id,
                evidence_bundle_hash=bundle.bundle_hash,
                proposed_action="none" if is_travel else "revoke_token",
                claims=[
                    Claim(
                        claim="Proximity suggests possible VPN, not actual travel"
                        if is_travel
                        else "Distance confirms impossible travel",
                        evidence_ids=evidence_ids[:2],
                        confidence=0.6 if is_travel else 0.8,
                    ),
                ],
                risk_flags=risk_flags,
                policy_refs=["POL-IAM-007"],
                risk_score=risk_score,
                confidence=0.6 if is_travel else 0.8,
                rationale="Adversarial analysis of travel pattern",
                model=ModelInfo(name="stub", version="0.1", prompt_hash=sha256_hex(b"adversary")),
            )
        else:
            needs_ack = tier == "privileged"
            return DebateOutput(
                role=role,
                case_id=case_id,
                evidence_bundle_hash=bundle.bundle_hash,
                proposed_action="revoke_token" if not needs_ack else "escalate",
                claims=[
                    Claim(
                        claim=f"Account tier '{tier}' requires manager acknowledgment"
                        if needs_ack
                        else f"Standard account, severity '{severity}' allows automated action",
                        evidence_ids=evidence_ids[:1],
                        confidence=0.95,
                    ),
                ],
                risk_flags=["privileged_account"] if needs_ack else [],
                policy_refs=["POL-IAM-007"],
                risk_score=0.3 if needs_ack else 0.1,
                confidence=0.95,
                rationale="Compliance review of account tier and policy requirements",
                model=ModelInfo(
                    name="stub", version="0.1", prompt_hash=sha256_hex(b"compliance")
                ),
            )

    @staticmethod
    def validate_outputs(
        outputs: list[DebateOutput], bundle: EvidenceBundle
    ) -> list[DebateOutput]:
        evidence_ids = {f.id for f in bundle.facts}
        validated = []
        for output in outputs:
            valid_claims = [
                c for c in output.claims if all(eid in evidence_ids for eid in c.evidence_ids)
            ]
            output.claims = valid_claims
            validated.append(output)
        return validated
