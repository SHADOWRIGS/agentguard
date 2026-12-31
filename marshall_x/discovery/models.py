"""Data model of the agent inventory.

Kept apart from ``marshall_x.models``: discovery only describes what it saw and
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


class Trait(StrEnum):
    AGENT_FRAMEWORK = "agent_framework"
    AGENT_RUNTIME = "agent_runtime"
    BROAD_ACCESS = "broad_access"


class Priority(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Finding(BaseModel):
    """What one source shows: a suspected agent, or a person using a chat site."""

    source: str  # "proxy_log", "saas_audit", "endpoint" or "code"
    identity: str  # account, IP address or app name for logs, path for code, process on host for endpoint
    category: Category
    confidence: float = Field(ge=0.0, le=1.0)
    reasons: list[str]
    traits: list[Trait] = Field(default_factory=list)
    providers: list[str] = Field(default_factory=list)
    client_class: str = ""
    events: int = 0
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    registry_status: RegistryStatus = RegistryStatus.NO_REGISTRY
    registered_name: str = ""
    owner: str = ""
    # What ties this finding to findings from other sources, as "kind:value":
    # account, ip, app, sha256 (proof) and tail (a path ending, never proof).
    links: list[str] = Field(default_factory=list)


class CandidateLink(BaseModel):
    """Two findings that may be one agent but are not joined: a person has to confirm."""

    a: str
    b: str
    reason: str


class Agent(BaseModel):
    """One suspected agent, joined from every finding that is provably about it."""

    name: str
    category: Category
    confidence: float = Field(ge=0.0, le=1.0)
    identities: list[str]
    sources: list[str]
    reasons: list[str]
    traits: list[Trait] = Field(default_factory=list)
    providers: list[str] = Field(default_factory=list)
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    registry_status: RegistryStatus = RegistryStatus.NO_REGISTRY
    owner: str = ""
    priority: Priority = Priority.LOW
    priority_reasons: list[str] = Field(default_factory=list)
    linked_by: list[str] = Field(default_factory=list)  # why these findings are one agent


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
    agents: list[Agent] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    coverage: list[SourceCoverage] = Field(default_factory=list)
    registered_not_seen: list[str] = Field(default_factory=list)
    candidate_links: list[CandidateLink] = Field(default_factory=list)
    pseudonymized: bool = False
