"""Agent Card: what an agent is supposed to do, next to what it can do and what it did.

The card is the owner's declaration, kept as YAML next to the registry. It is compared
with three things Marshall X already sees:

* **permitted** — the intents the gateway lets the agent request (``MARSHALL_X_AGENT_INTENTS``);
* **observed** — the agent as discovery found it: providers, hosts, broad data access;
* **used** — the intents it actually asked for, from ``case_opened`` entries in the vault.

Anything outside the declaration is a mismatch with a severity. The split follows the
purpose, scope and intent triad that Wiz describes: scope wider than the purpose needs is a
risk; use outside the purpose is drift. The fields are close to an A2A Agent Card
(name, description, provider, skills), so a card can be filled from one.
"""

from __future__ import annotations

import json
import sqlite3
from collections import Counter, defaultdict
from collections.abc import Iterable
from enum import StrEnum
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field

from marshall_x.discovery.agents import identity_key
from marshall_x.discovery.models import Agent, Inventory, Trait
from marshall_x.models import VaultEntry, VaultEventType, canonical_json, sha256_hex


class Severity(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


_RANK = {Severity.HIGH: 0, Severity.MEDIUM: 1, Severity.LOW: 2}


class Declared(BaseModel):
    model_config = ConfigDict(extra="forbid")

    intents: list[str] = Field(default_factory=list)  # Governor intents, e.g. payment.authorize
    providers: list[str] = Field(default_factory=list)  # names from signatures.yaml, e.g. openai
    hosts: list[str] = Field(default_factory=list)  # where it may run; empty means not declared
    broad_access: bool = False  # write access or read-all to company data is part of the job


class AgentCard(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str  # gateway agent id (X-Agent-Id)
    name: str
    owner: str = ""
    purpose: str = ""
    identities: list[str] = Field(default_factory=list)  # names discovery may see it under
    declared: Declared = Field(default_factory=Declared)


class CardFile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_cards: int = 1  # format version
    cards: list[AgentCard]


class Mismatch(BaseModel):
    severity: Severity
    kind: str
    detail: str


class CardCheck(BaseModel):
    card_id: str
    name: str
    card_hash: str
    matched_agent: str = ""
    permitted: list[str] = Field(default_factory=list)
    used: dict[str, int] = Field(default_factory=dict)
    observed_providers: list[str] = Field(default_factory=list)
    observed_hosts: list[str] = Field(default_factory=list)
    mismatches: list[Mismatch] = Field(default_factory=list)

    @property
    def worst(self) -> Severity | None:
        return min((m.severity for m in self.mismatches), key=_RANK.__getitem__, default=None)


class CardReport(BaseModel):
    checks: list[CardCheck] = Field(default_factory=list)
    agents_without_card: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


def load_cards(path: Path) -> list[AgentCard]:
    """Raise ``ValueError`` on a malformed file: a guessed card would hide a mismatch."""
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ValueError(f"{path}: not valid YAML") from exc
    cards = CardFile.model_validate(data).cards
    ids = Counter(c.id for c in cards)
    if dup := sorted(i for i, n in ids.items() if n > 1):
        raise ValueError(f"{path}: card id used twice: {', '.join(dup)}")
    return cards


def card_hash(card: AgentCard) -> str:
    """Fingerprint of the declaration, so a decision can name the card version it relied on."""
    return sha256_hex(canonical_json(card.model_dump(mode="json")))


def parse_permitted(raw: str) -> dict[str, list[str]]:
    """Same format as ``MARSHALL_X_AGENT_INTENTS``: ``bot1:intentA|intentB,bot2:*``."""
    mapping: dict[str, list[str]] = {}
    for pair in raw.split(","):
        agent_id, sep, intents = pair.strip().partition(":")
        if sep and agent_id.strip():
            mapping[agent_id.strip()] = [i.strip() for i in intents.split("|") if i.strip()]
    return mapping


def used_intents(entries: Iterable[VaultEntry]) -> dict[str, Counter]:
    """Intents each authenticated agent asked for, counted from ``case_opened`` entries."""
    used: dict[str, Counter] = defaultdict(Counter)
    for e in entries:
        if e.event_type == VaultEventType.CASE_OPENED:
            agent_id, intent = e.payload.get("agent_id"), e.payload.get("intent")
            if isinstance(agent_id, str) and isinstance(intent, str):
                used[agent_id][intent] += 1
    return dict(used)


def read_vault(path: Path) -> list[VaultEntry]:
    """Read a vault file without writing to it: opening it through VaultStore would touch the checkpoint."""
    if not path.is_file():
        raise ValueError(f"{path}: no such vault file")
    try:
        conn = sqlite3.connect(f"file:{path.resolve()}?mode=ro", uri=True)
        try:
            rows = conn.execute("SELECT event_type, case_id, payload FROM vault ORDER BY seq").fetchall()
        finally:
            conn.close()
    except sqlite3.Error as exc:
        raise ValueError(f"{path}: not a Marshall X vault ({exc})") from exc
    entries = []
    for event_type, case_id, payload in rows:
        try:
            entries.append(VaultEntry.model_construct(
                event_type=VaultEventType(event_type), case_id=case_id, payload=json.loads(payload)))
        except ValueError:
            continue  # an event type this version does not know says nothing about intents
    return entries


def _hosts(agent: Agent) -> set[str]:
    """Endpoint identities read ``<program> on <host>``."""
    return {i.rsplit(" on ", 1)[1] for i in agent.identities if " on " in i}


def _match(card: AgentCard, agents: list[Agent]) -> list[Agent]:
    names = {identity_key(n) for n in [card.name, *card.identities]}
    return [a for a in agents if names & {identity_key(n) for n in [a.name, *a.identities]}]


def check_card(
    card: AgentCard,
    agent: Agent | None,
    permitted: list[str] | None,
    used: Counter | None,
    looked: bool = True,
) -> CardCheck:
    """Compare one card with what the gateway allows, discovery saw and the vault recorded."""
    declared = card.declared
    check = CardCheck(card_id=card.id, name=card.name, card_hash=card_hash(card))
    found: list[Mismatch] = []

    def flag(severity: Severity, kind: str, detail: str) -> None:
        found.append(Mismatch(severity=severity, kind=kind, detail=detail))

    if not card.owner:
        flag(Severity.LOW, "no_owner", "card names no owner")
    if not declared.intents:
        flag(Severity.MEDIUM, "no_declared_intents", "card declares no intents, so nothing it does can be checked")

    if permitted is not None:
        check.permitted = sorted(permitted)
        if not permitted or "*" in permitted:
            flag(Severity.HIGH, "permitted_any_intent",
                 "gateway lets the agent request any intent; the card needs only "
                 + (", ".join(sorted(declared.intents)) or "none"))
        elif extra := sorted(set(permitted) - set(declared.intents)):
            flag(Severity.MEDIUM, "permitted_beyond_card", "gateway also permits: " + ", ".join(extra))

    if used:
        check.used = dict(sorted(used.items()))
        if drift := sorted(set(used) - set(declared.intents)):
            flag(Severity.HIGH, "used_beyond_card",
                 "asked for intents outside its purpose: " + ", ".join(f"{i} ({used[i]}x)" for i in drift))

    if agent is not None:
        check.matched_agent = agent.name
        check.observed_providers = sorted(agent.providers)
        check.observed_hosts = sorted(_hosts(agent))
        if extra := sorted(set(agent.providers) - set(declared.providers)):
            flag(Severity.MEDIUM, "undeclared_provider", "talks to providers the card does not name: " + ", ".join(extra))
        if declared.hosts and (extra := sorted(set(check.observed_hosts) - {h.lower() for h in declared.hosts})):
            flag(Severity.MEDIUM, "undeclared_host", "runs on hosts the card does not name: " + ", ".join(extra))
        if Trait.BROAD_ACCESS in agent.traits and not declared.broad_access:
            flag(Severity.HIGH, "undeclared_broad_access",
                 "has broad access to company data, which the card does not declare")
    elif looked:
        flag(Severity.LOW, "not_seen", "discovery did not see this agent in the exports given")

    check.mismatches = sorted(found, key=lambda m: (_RANK[m.severity], m.kind))
    return check


def check_cards(
    cards: list[AgentCard],
    inventory: Inventory | None = None,
    permitted: dict[str, list[str]] | None = None,
    used: dict[str, Counter] | None = None,
) -> CardReport:
    report = CardReport()
    agents = inventory.agents if inventory else []
    claimed: set[str] = set()
    if inventory and inventory.pseudonymized:
        report.warnings.append("inventory is pseudonymized: cards match agents by registry name only")
    for card in cards:
        matches = _match(card, agents)
        if len(matches) > 1:
            report.warnings.append(
                f"card {card.id} matches {len(matches)} agents; compared with none: "
                + ", ".join(sorted(a.name for a in matches)))
            matches = []
        agent = matches[0] if matches else None
        if agent:
            claimed.add(agent.name)
        # An agent the gateway config does not list may request any intent.
        allowed = None if permitted is None else permitted.get(card.id, ["*"])
        report.checks.append(check_card(card, agent, allowed, (used or {}).get(card.id), looked=inventory is not None))
    report.agents_without_card = sorted(a.name for a in agents if a.name not in claimed)
    known = {c.id for c in cards}
    for agent_id in sorted(set(used or {}) - known):
        report.warnings.append(f"agent {agent_id} made requests but has no card")
    report.checks.sort(key=lambda c: (_RANK[c.worst] if c.worst else 3, c.card_id))
    return report


def to_markdown(report: CardReport, cell=str) -> str:
    lines = ["## Agent cards", ""]
    if not report.checks:
        lines.append("No cards were given.")
    for c in report.checks:
        state = "matches its card" if not c.mismatches else f"{len(c.mismatches)} mismatch(es), worst {c.worst}"
        lines.append(f"- **{cell(c.name)}** (`{cell(c.card_id)}`, card {c.card_hash[:12]}): {state}")
        lines += [f"  - {m.severity}: {cell(m.detail)}" for m in c.mismatches]
    if report.agents_without_card:
        lines += ["", "Agents without a card: " + ", ".join(map(cell, report.agents_without_card)) + "."]
    lines += [f"- Warning: {cell(w)}" for w in report.warnings]
    return "\n".join(lines) + "\n"
