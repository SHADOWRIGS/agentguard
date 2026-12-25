"""SIEM webhook collector — extracts alert data from case input."""

from __future__ import annotations

from datetime import datetime, timezone

from agentguard.evidence.collectors.base import Collector
from agentguard.models import Case, Fact

_SIEM_KEYS = ("alert_severity", "alert_type", "source_ip", "destination", "timestamp", "rule_id")


class SIEMCollector(Collector):
    def collect(self, case: Case) -> list[Fact]:
        facts: list[Fact] = []
        values: dict[str, object] = {}
        for key in _SIEM_KEYS:
            if key in case.input:
                values[key] = case.input[key]
        if not values:
            return facts

        ts_raw = values.pop("timestamp", None)
        try:
            ts = datetime.fromisoformat(str(ts_raw)) if ts_raw else datetime.now(timezone.utc)
        except (ValueError, TypeError):
            ts = datetime.now(timezone.utc)

        facts.append(
            Fact(
                type="siem_alert",
                value=values,
                timestamp=ts,
                provenance="siem_webhook",
            )
        )
        return facts
