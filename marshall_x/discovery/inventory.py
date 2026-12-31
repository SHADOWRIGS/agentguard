"""Turn log events and code findings into one inventory.

The score is a fixed sum of named signals, each written into ``reasons``, so a
reviewer can see why something was flagged. It is a triage order, not a probability.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

import yaml
from pydantic import BaseModel, Field

from marshall_x.discovery.agents import correlate_findings, identity_key
from marshall_x.discovery.code_scan import scan_code
from marshall_x.discovery.endpoint import scan_endpoint
from marshall_x.discovery.models import (
    Category,
    Finding,
    Inventory,
    RegistryStatus,
    SourceCoverage,
    Trait,
)
from marshall_x.discovery.proxy_logs import read_events
from marshall_x.discovery.saas_audit import scan_saas_audit
from marshall_x.discovery.signatures import Signatures, default_signatures
from marshall_x.discovery.timing import is_regular as _is_regular

LIKELY = 0.7
_MAX_TIMES = 5000  # timestamps kept per identity, enough to judge a rhythm
_BASE = {"sdk": 0.6, "automation": 0.5, "unknown": 0.4, "browser": 0.2}
_BASE_REASON = {
    "sdk": "model SDK or agent framework in User-Agent",
    "automation": "script-like User-Agent calling a model API",
    "unknown": "model API traffic, User-Agent missing or unknown",
    "browser": "browser calling a model API directly",
}


class RegisteredAgent(BaseModel):
    name: str
    owner: str = ""
    identities: list[str] = Field(default_factory=list)


class RegistryFile(BaseModel):
    agents: list[RegisteredAgent]


def load_registry(path: Path) -> list[RegisteredAgent]:
    """Raise ``ValueError`` on any malformed registry: a guess here would hide agents."""
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ValueError(f"{path}: not valid YAML") from exc
    return RegistryFile.model_validate(data).agents


@dataclass
class _Group:
    providers: set[str] = field(default_factory=set)
    kinds: set[str] = field(default_factory=set)
    times: list[datetime] = field(default_factory=list)
    hours: set[int] = field(default_factory=set)
    first: datetime | None = None
    last: datetime | None = None
    events: int = 0


def _widen(obj: _Group | SourceCoverage, ts: datetime, first: str, last: str) -> None:
    lo, hi = getattr(obj, first), getattr(obj, last)
    setattr(obj, first, ts if lo is None or ts < lo else lo)
    setattr(obj, last, ts if hi is None or ts > hi else hi)


def _classify(identity: str, client: str, g: _Group) -> Finding:
    if g.kinds == {"chat_ui"} and client in {"browser", "unknown"}:
        category, score, reasons = Category.HUMAN_CHAT, 0.1, ["visits an AI chat site"]
    else:
        score, reasons = _BASE[client], [_BASE_REASON[client]]
        if "agent_runtime" in g.kinds:
            score += 0.3
            reasons.append("uses a managed agent runtime")
        if _is_regular(g.times):
            score += 0.15
            reasons.append("calls arrive at regular intervals")
        if len(g.hours) >= 18:
            score += 0.15
            reasons.append(f"active in {len(g.hours)} different hours of the day")
        score = round(min(score, 0.95), 2)
        category = Category.LIKELY_AGENT if score >= LIKELY else Category.POSSIBLE_AGENT
    return Finding(
        source="proxy_log", identity=identity, category=category, confidence=score,
        reasons=reasons, traits=[Trait.AGENT_RUNTIME] if "agent_runtime" in g.kinds else [],
        providers=sorted(g.providers), client_class=client, events=g.events,
        first_seen=g.first, last_seen=g.last,
    )


def _scan_logs(paths: list[Path], sigs: Signatures) -> tuple[list[Finding], list[SourceCoverage]]:
    # Keyed by client type too, so a person's browser and a script running under
    # the same account stay two separate findings.
    groups: dict[tuple[str, str], _Group] = {}
    coverage = []
    for path in paths:
        cov = SourceCoverage(source="proxy_log", name=path.name)
        no_ua = no_time = 0
        for event in read_events(path):
            cov.records += 1
            if event is None:
                cov.skipped += 1
                continue
            if event.ts:
                _widen(cov, event.ts, "first_seen", "last_seen")
            target = sigs.target(event.host, event.port, event.path)
            if target is None:
                continue
            cov.ai_records += 1
            no_ua += not event.user_agent
            no_time += event.ts is None
            g = groups.setdefault((event.identity, sigs.client_class(event.user_agent)), _Group())
            g.events += 1
            g.providers.add(target.provider)
            g.kinds.add(target.kind)
            if event.ts:
                _widen(g, event.ts, "first", "last")
                g.hours.add(event.ts.hour)
                if len(g.times) < _MAX_TIMES:
                    g.times.append(event.ts)
        if not cov.records:
            cov.warnings.append("file is empty")
        elif cov.skipped == cov.records:
            cov.warnings.append("no record could be read: check the export format")
        elif cov.skipped:
            cov.warnings.append(f"{cov.skipped} of {cov.records} records could not be read")
        if no_ua:
            cov.warnings.append(f"{no_ua} AI records have no User-Agent: people and agents are harder to tell apart")
        if no_time:
            cov.warnings.append(f"{no_time} AI records have no usable time: rhythm was not checked for them")
        coverage.append(cov)
    return [_classify(i, c, g) for (i, c), g in groups.items()], coverage


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text.strip("[]"))
    except ValueError:
        return False
    return True


def _identity_links(f: Finding) -> None:
    """What a log finding's own identity says: an account, an IP address or an app."""
    if f.source in {"code", "endpoint"}:
        return
    key = identity_key(f.identity)
    if f.client_class == "saas_app":
        link = f"app:{key}"
    elif f.source == "proxy_log" and _is_ip(key):
        link = f"ip:{key}"
    else:
        link = f"account:{key}"
    if link not in f.links:
        f.links.insert(0, link)


def _accounts(f: Finding) -> list[str]:
    return [link.partition(":")[2] for link in f.links if link.startswith("account:")]


def _reconcile(inv: Inventory, registry: list[RegisteredAgent]) -> None:
    known: dict[str, RegisteredAgent] = {}
    for agent in registry:
        for identity in agent.identities:
            if known.setdefault(identity_key(identity), agent) is not agent:
                raise ValueError(f"registry: identity {identity!r} belongs to two agents")
    # An account that several programs on endpoints use names none of them for sure.
    shared: dict[str, int] = {}
    for f in inv.findings:
        if f.source == "endpoint":
            for account in _accounts(f):
                shared[account] = shared.get(account, 0) + 1
    seen: set[str] = set()
    for f in inv.findings:
        agent = known.get(identity_key(f.identity))
        if agent is None and f.source == "endpoint":
            agent = next((known[a] for a in _accounts(f) if a in known and shared[a] == 1), None)
        if agent:
            seen.add(agent.name)
            f.registry_status = RegistryStatus.REGISTERED
            f.registered_name, f.owner = agent.name, agent.owner
        else:
            f.registry_status = RegistryStatus.UNREGISTERED
    inv.registered_not_seen = sorted({a.name for a in registry} - seen)


def build_inventory(
    proxy_logs: list[Path] | None = None,
    code_dirs: list[Path] | None = None,
    registry: list[RegisteredAgent] | None = None,
    pseudonym_key: bytes | None = None,
    signatures: Signatures | None = None,
    saas_audits: list[Path] | None = None,
    endpoint_logs: list[Path] | None = None,
) -> Inventory:
    sigs = signatures or default_signatures()
    findings, coverage = _scan_logs(proxy_logs or [], sigs)
    for path in saas_audits or []:
        found, cov = scan_saas_audit(path, sigs)
        findings += found
        coverage.append(cov)
    for path in endpoint_logs or []:
        found, cov = scan_endpoint(path, sigs)
        findings += found
        coverage.append(cov)
    for root in code_dirs or []:
        found, cov = scan_code(root, sigs)
        findings += found
        coverage.append(cov)
    for f in findings:
        _identity_links(f)
    inv = Inventory(findings=findings, coverage=coverage)
    if registry is not None:
        _reconcile(inv, registry)
    if pseudonym_key:
        # After matching, so the registry still works on real identities.
        inv.pseudonymized = True

        def alias(value: str) -> str:
            return "id-" + hmac.new(pseudonym_key, identity_key(value).encode(), hashlib.sha256).hexdigest()[:12]

        for f in inv.findings:
            if f.source not in {"code", "endpoint"} and f.client_class != "saas_app":
                f.identity = alias(f.identity)
            # Same alias on both sides, so links still join after the names are gone.
            f.links = [k + ":" + alias(v) if k in {"account", "ip"} else link
                       for link in f.links for k, _, v in [link.partition(":")]]
    inv.findings.sort(key=lambda f: (-f.confidence, f.source, f.identity, f.client_class))
    inv.agents, inv.candidate_links = correlate_findings(inv.findings)
    return inv
