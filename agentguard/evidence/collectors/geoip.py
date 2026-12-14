"""GeoIP collector — returns synthetic geolocation facts for MVP."""

from __future__ import annotations

import math

from agentguard.models import Fact

_SYNTHETIC_GEO: dict[str, dict] = {
    "192.168.1.1": {"country": "NL", "city": "Amsterdam", "lat": 52.37, "lon": 4.90},
    "10.0.0.1": {"country": "DE", "city": "Berlin", "lat": 52.52, "lon": 13.41},
    "172.16.0.1": {"country": "US", "city": "New York", "lat": 40.71, "lon": -74.01},
}

_DEFAULT_GEO = {"country": "XX", "city": "Unknown", "lat": 0.0, "lon": 0.0}


def _haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    r = 6371.0
    d_lat = math.radians(lat2 - lat1)
    d_lon = math.radians(lon2 - lon1)
    a = math.sin(d_lat / 2) ** 2 + math.cos(math.radians(lat1)) * math.cos(math.radians(lat2)) * math.sin(d_lon / 2) ** 2
    return r * 2 * math.asin(math.sqrt(a))


class GeoIPCollector:
    """Returns synthetic geoip data for the MVP; replace with real MaxMind/ipinfo later."""

    async def collect(self, ip_addresses: list[str]) -> list[Fact]:
        locations = []
        for ip in ip_addresses:
            geo = _SYNTHETIC_GEO.get(ip, _DEFAULT_GEO)
            locations.append({"ip": ip, **geo})

        countries = list({loc["country"] for loc in locations})
        max_distance = 0.0
        for i, a in enumerate(locations):
            for b in locations[i + 1:]:
                d = _haversine_km(a["lat"], a["lon"], b["lat"], b["lon"])
                if d > max_distance:
                    max_distance = d

        return [Fact(
            type="geoip",
            value={
                "locations": locations,
                "countries_in_window": len(countries),
                "countries": countries,
                "max_distance_km": round(max_distance, 1),
            },
            provenance="geoip.synthetic",
        )]
