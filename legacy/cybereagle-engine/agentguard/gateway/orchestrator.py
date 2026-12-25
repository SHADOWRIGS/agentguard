"""End-to-end case orchestrator — the handle_case() from the spec."""

from __future__ import annotations

from agentguard.config import settings
from agentguard.models import (
    Case,
    VaultEventType,
    Verdict,
)


class Orchestrator:
    def __init__(self) -> None:
        from agentguard.debate.orchestrator import DebateOrchestrator
        from agentguard.evidence.bundle import BundleBuilder
        from agentguard.executor.runner import ExecutionRunner
        from agentguard.governor.engine import GovernorEngine
        from agentguard.governor.policy_store import PolicyStore
        from agentguard.governor.sign import Signer
        from agentguard.vault.store import VaultStore

        self.vault_store = VaultStore()
        self.bundle_builder = BundleBuilder()
        self.debate_orchestrator = DebateOrchestrator()
        self.governor_engine = GovernorEngine()
        self.policy_store = PolicyStore(settings.policies_dir)
        self.signer = Signer()
        self.execution_runner = ExecutionRunner(self.signer)

    def handle_case(self, case: Case) -> dict:
        from agentguard.gateway.app import CaseResponse

        self.vault_store.append(
            VaultEventType.CASE_OPENED,
            case.case_id,
            case.model_dump(),
        )

        bundle = self.bundle_builder.build(case)
        self.vault_store.append(
            VaultEventType.EVIDENCE_FIXED,
            case.case_id,
            bundle.model_dump(),
        )

        outputs = self.debate_orchestrator.run(case, bundle)
        for o in outputs:
            self.vault_store.append(
                VaultEventType.DEBATE_OUTPUT,
                case.case_id,
                o.model_dump(),
            )

        policy = self.policy_store.active_for(case.intent)
        decision = self.governor_engine.govern(bundle, outputs, policy)
        decision.case_id = case.case_id
        decision.signature = self.signer.sign_decision(decision)
        vault_entry = self.vault_store.append(
            VaultEventType.DECISION,
            case.case_id,
            decision.model_dump(),
        )
        decision.vault_ref = vault_entry.entry_id

        if decision.verdict == Verdict.ALLOW:
            exec_result = self.execution_runner.run(decision, self.vault_store)
            self.vault_store.append(
                VaultEventType.EXECUTION,
                case.case_id,
                exec_result.model_dump(),
            )

        return CaseResponse(
            case_id=case.case_id,
            verdict=decision.verdict.value,
            matched_rule=decision.matched_rule,
            decision_id=decision.decision_id,
            vault_ref=decision.vault_ref,
            dry_run=settings.dry_run,
        )
