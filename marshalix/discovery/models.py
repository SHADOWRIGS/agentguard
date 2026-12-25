"""Data model of the agent inventory.

Kept apart from ``marshalix.models``: discovery only describes what it saw and
never takes part in a decision.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, Field


class Category(StrEnum):
    LIKELY_AGENT = "likely_agent"
    POSSIBLE_AGENT = "possible_agent"
    HUMAN_CHAT = "human_chat"


class RegistryStatus(StrEnum):
    REGISTERED = "registered"
    UNREGISTERED = "unregistered"
    NO_REGISTRY = "no_registry"


class Finding(BaseModel):
    """One suspected agent, or one person using a chat site."""

    source: str  # "proxy_log" or "code"
    identity: str  # account or IP address for logs, path for code
    category: Category
    confidence: float = Field(ge=0.0, le=1.0)
    reasons: list[str]
    providers: list[str] = Field(default_factory=list)
    client_class: str = ""
    events: int = 0
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    registry_status: RegistryStatus = RegistryStatus.NO_REGISTRY
    registered_name: str = ""
    owner: str = ""


class SourceCoverage(BaseModel):
    """What was read, so an empty result cannot pass for a clean one."""

    source: str
    name: str
    records: int = 0
    skipped: int = 0
    ai_records: int = 0
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    warnings: list[str] = Field(default_factory=list)


class Inventory(BaseModel):
    findings: list[Finding] = Field(default_factory=list)
    coverage: list[SourceCoverage] = Field(default_factory=list)
    registered_not_seen: list[str] = Field(default_factory=list)
    pseudonymized: bool = False
