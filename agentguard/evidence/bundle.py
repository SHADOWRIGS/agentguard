"""Evidence collection, redaction, and bundle management."""

from __future__ import annotations

import copy
from datetime import datetime, timezone

from agentguard.models import Case, EvidenceBundle, Fact

_DEFAULT_PII_FIELDS = {"email", "phone", "name", "full_name", "first_name", "last_name", "ssn"}


class EvidenceCollector:
    """Collects evidence from case input and external sources into a hashed bundle."""

    def collect(self, case: Case) -> EvidenceBundle:
        bundle = EvidenceBundle(case_id=case.case_id)
        inp = case.input

        if "auth_log" in inp:
            bundle.facts.append(Fact(
                type="auth_log",
                value=inp["auth_log"] if isinstance(inp["auth_log"], dict) else {"raw": inp["auth_log"]},
                provenance="case.input.auth_log",
            ))

        if "geoip" in inp:
            bundle.facts.append(Fact(
                type="geoip",
                value=inp["geoip"] if isinstance(inp["geoip"], dict) else {"raw": inp["geoip"]},
                provenance="case.input.geoip",
            ))

        if "siem_alert" in inp:
            bundle.facts.append(Fact(
                type="siem_alert",
                value=inp["siem_alert"] if isinstance(inp["siem_alert"], dict) else {"raw": inp["siem_alert"]},
                provenance="case.input.siem_alert",
            ))

        if "account_profile" in inp:
            bundle.facts.append(Fact(
                type="account_profile",
                value=inp["account_profile"] if isinstance(inp["account_profile"], dict) else {"raw": inp["account_profile"]},
                provenance="case.input.account_profile",
            ))

        for key, val in inp.items():
            if key in {"auth_log", "geoip", "siem_alert", "account_profile"}:
                continue
            bundle.facts.append(Fact(
                type=key,
                value=val if isinstance(val, dict) else {"raw": val},
                provenance=f"case.input.{key}",
            ))

        bundle.compute_hash()
        return bundle

    def redact(
        self,
        bundle: EvidenceBundle,
        pii_fields: list[str] | None = None,
    ) -> EvidenceBundle:
        fields_to_redact = set(pii_fields) if pii_fields else _DEFAULT_PII_FIELDS
        redacted = copy.deepcopy(bundle)
        redacted.redactions = []

        for fact in redacted.facts:
            for key in list(fact.value.keys()):
                if key.lower() in fields_to_redact and fact.value[key] != "[REDACTED]":
                    redacted.redactions.append(f"{fact.id}.{key}")
                    fact.value[key] = "[REDACTED]"

        redacted.compute_hash()
        return redacted
