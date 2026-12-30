"""Join findings that describe the same agent and order the agents for review.

Findings are joined only on proof (see ``correlate``): the same account, app or script
hash, an IP held at that time, or one registry entry that lists both. Similar names are
never joined, since a wrong guess hides an agent; they are offered as candidates.
"""

from __future__ import annotations

from marshall_x.discovery.correlate import correlate
from marshall_x.discovery.models import (
    Agent,
    CandidateLink,
    Category,
    Finding,
    Priority,
    RegistryStatus,
    Trait,
)

_RANK = {Priority.HIGH: 0, Priority.MEDIUM: 1, Priority.LOW: 2}
LIKELY = 0.7


def identity_key(identity: str) -> str:
    """Directories ignore case in account names, exports do not agree on it."""
    return identity.strip().casefold()


def _priority(agent: Agent) -> None:
    """How urgently a person should look: a sum of facts about control and reach, not of guesses."""
    points = 0
    reasons = []

    def add(value: int, reason: str) -> None:
        nonlocal points
        points += value
        reasons.append(reason)

    if agent.registry_status == RegistryStatus.UNREGISTERED:
        add(3, "not in the registry")
    elif agent.registry_status == RegistryStatus.REGISTERED and not agent.owner:
        add(2, "registered without an owner")
    if Trait.BROAD_ACCESS in agent.traits:
        add(3, "has broad access to company data")
    if Trait.AGENT_RUNTIME in agent.traits or Trait.AGENT_FRAMEWORK in agent.traits:
        add(1, "built to act, not only to answer")
    if set(agent.providers) - {"self_hosted"}:
        add(1, "uses an outside AI provider")
    agent.priority = Priority.HIGH if points >= 5 else Priority.MEDIUM if points >= 3 else Priority.LOW
    agent.priority_reasons = reasons


_CORROBORATION = 0.1


def _join(group: list[Finding], linked_by: list[str]) -> Agent:
    best = max(group, key=lambda f: f.confidence)
    starts = [f.first_seen for f in group if f.first_seen]
    ends = [f.last_seen for f in group if f.last_seen]
    registered = next((f for f in group if f.registered_name), None)
    reasons = list(dict.fromkeys(r for f in group for r in f.reasons))
    category, confidence = best.category, best.confidence
    sources = sorted({f.source for f in group})
    if len(sources) > 1:
        # Independent sources that agree make a mistake less likely than any one of them.
        confidence = round(min(confidence + _CORROBORATION, 0.95), 2)
        reasons.append(f"seen independently in {len(sources)} kinds of source")
        if category == Category.POSSIBLE_AGENT and confidence >= LIKELY:
            category = Category.LIKELY_AGENT
    agent = Agent(
        name=(registered or best).registered_name or best.identity,
        category=category,
        confidence=confidence,
        identities=sorted({f.identity for f in group}),
        sources=sources,
        reasons=reasons,
        traits=sorted({t for f in group for t in f.traits}),
        providers=sorted({p for f in group for p in f.providers}),
        first_seen=min(starts, default=None),
        last_seen=max(ends, default=None),
        registry_status=(registered or best).registry_status,
        owner=(registered or best).owner,
        linked_by=linked_by,
    )
    _priority(agent)
    return agent


def correlate_findings(findings: list[Finding]) -> tuple[list[Agent], list[CandidateLink]]:
    """Agents in review order, and pairs that may be one agent but need a person to say so."""
    people = {i for i, f in enumerate(findings) if f.category == Category.HUMAN_CHAT}
    result = correlate(findings, skip=people)
    agents = [_join([findings[i] for i in ids], result.linked_by.get(root, []))
              for root, ids in result.groups.items()]
    agents.sort(key=lambda a: (_RANK[a.priority], -a.confidence, a.name))
    return agents, result.candidates


def join_findings(findings: list[Finding]) -> list[Agent]:
    return correlate_findings(findings)[0]
