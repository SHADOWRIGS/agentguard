"""SIEM alert collector — parses Splunk and Elastic style alerts into Facts."""

from __future__ import annotations

from marshall_x.models import Fact


class SIEMCollector:
    """Parses SIEM webhook payloads into structured Facts."""

    async def collect(self, alert_data: dict) -> list[Fact]:
        if "result" in alert_data and "search_name" in alert_data:
            return self._parse_splunk(alert_data)
        if "hits" in alert_data or "rule" in alert_data:
            return self._parse_elastic(alert_data)
        return [Fact(
            type="siem_alert",
            value=alert_data,
            provenance="siem_webhook.unknown_format",
        )]

    def _parse_splunk(self, data: dict) -> list[Fact]:
        result = data.get("result", {})
        return [Fact(
            type="siem_alert",
            value={
                "alert_name": data.get("search_name", ""),
                "severity": result.get("severity", "unknown"),
                "source_ip": result.get("src_ip", ""),
                "dest_ip": result.get("dest_ip", ""),
                "user": result.get("user", ""),
                "action": result.get("action", ""),
                "raw": result,
            },
            provenance="siem_webhook.splunk",
        )]

    def _parse_elastic(self, data: dict) -> list[Fact]:
        rule = data.get("rule", {})
        hits = data.get("hits", {}).get("hits", [])
        sources = [h.get("_source", {}) for h in hits[:10]]
        return [Fact(
            type="siem_alert",
            value={
                "alert_name": rule.get("name", ""),
                "severity": rule.get("severity", "unknown"),
                "sources": sources,
                "raw_rule": rule,
            },
            provenance="siem_webhook.elastic",
        )]
