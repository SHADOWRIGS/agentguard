"""GeoIP collector — extracts geographic / IP data from case input."""

from __future__ import annotations

from agentguard.evidence.collectors.base import Collector
from agentguard.models import Case, Fact

_GEO_KEYS = ("source_ips", "countries", "countries_10min", "distance_km")


class GeoIPCollector(Collector):
    def collect(self, case: Case) -> list[Fact]:
        values: dict[str, object] = {}
        for key in _GEO_KEYS:
            if key in case.input:
                values[key] = case.input[key]
        if not values:
            return []

        return [Fact(type="geoip", value=values, provenance="geoip_lookup")]
