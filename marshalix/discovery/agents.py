"""Join findings that describe the same agent and order the agents for review.

Findings are joined only on proof: the same account in two exports, or one registry
entry that lists both. Similar names are never joined, since a wrong guess hides an agent.
"""

from __future__ import annotations

from marshalix.discovery.models import Agent, Category, Finding, Priority, RegistryStatus, Trait

_RANK = {Priority.HIGH: 0, Priority.MEDIUM: 1, Priority.LOW: 2}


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


def _join(group: list[Finding]) -> Agent:
    best = max(group, key=lambda f: f.confidence)
    starts = [f.first_seen for f in group if f.first_seen]
    ends = [f.last_seen for f in group if f.last_seen]
    agent = Agent(
        name=best.registered_name or best.identity,
        category=best.category,
        confidence=best.confidence,
        identities=sorted({f.identity for f in group}),
        sources=sorted({f.source for f in group}),
        reasons=list(dict.fromkeys(r for f in group for r in f.reasons)),
        traits=sorted({t for f in group for t in f.traits}),
        providers=sorted({p for f in group for p in f.providers}),
        first_seen=min(starts, default=None),
        last_seen=max(ends, default=None),
        registry_status=best.registry_status,
        owner=best.owner,
    )
    _priority(agent)
    return agent


def join_findings(findings: list[Finding]) -> list[Agent]:
    groups: dict[tuple[str, str], list[Finding]] = {}
    for n, f in enumerate(findings):
        if f.category == Category.HUMAN_CHAT:
            continue
        if f.registered_name:
            key = ("registry", f.registered_name)
        elif f.source == "code":
            key = ("code", str(n))  # two exports may hold different projects under one path
        elif f.client_class == "saas_app":
            key = ("app", identity_key(f.identity))  # an app's display name is not an account
        else:
            key = ("account", identity_key(f.identity))
        groups.setdefault(key, []).append(f)
    return sorted(map(_join, groups.values()), key=lambda a: (_RANK[a.priority], -a.confidence, a.name))
