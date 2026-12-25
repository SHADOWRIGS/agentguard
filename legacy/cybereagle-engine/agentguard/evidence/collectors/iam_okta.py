"""IAM / Okta collector — extracts auth logs and account profile from case input."""

from __future__ import annotations

from agentguard.evidence.collectors.base import Collector
from agentguard.models import Case, Fact

_AUTH_KEYS = ("user_id", "failed_attempts", "last_login", "sessions")
_PROFILE_KEYS = ("user_id", "account_tier", "email", "department")


class IAMCollector(Collector):
    def collect(self, case: Case) -> list[Fact]:
        facts: list[Fact] = []

        auth_values: dict[str, object] = {}
        for key in _AUTH_KEYS:
            if key in case.input:
                auth_values[key] = case.input[key]
        if auth_values:
            facts.append(Fact(type="auth_log", value=auth_values, provenance="iam_okta"))

        profile_values: dict[str, object] = {}
        for key in _PROFILE_KEYS:
            if key in case.input:
                profile_values[key] = case.input[key]
        if profile_values:
            facts.append(Fact(type="account_profile", value=profile_values, provenance="iam_okta"))

        return facts
