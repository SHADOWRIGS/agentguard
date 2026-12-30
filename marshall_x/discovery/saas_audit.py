"""Read exported Entra ID, Okta and AWS CloudTrail logs. Reads files, calls nothing.

Three things are looked for: a workload that uses a model service, an AI app that was
granted access to company data, and people who sign in to AI apps (counted, not listed).
"""

from __future__ import annotations

import gzip
import json
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from marshall_x.discovery.models import Category, Finding, SourceCoverage, Trait
from marshall_x.discovery.signatures import Signatures

MAX_FILE = 256 * 1024 * 1024  # after decompression
_SUFFIXES = (".json", ".jsonl", ".json.gz")
_LIKELY = 0.7
_BASE = {
    "workload": (0.5, "workload identity using an AI service"),
    "iam_user": (0.4, "IAM user calling a model service: may be a person or a script"),
    "saas_app": (0.5, "AI app was granted access to company data"),
}
_ENTRA_CATEGORIES = {
    "AuditLogs", "SignInLogs", "NonInteractiveUserSignInLogs",
    "ServicePrincipalSignInLogs", "ManagedIdentitySignInLogs",
}
_OKTA_CONSENT = {"app.oauth2.consent.grant", "app.oauth2.as.consent.grant", "app.oauth2.admin.consent.grant"}
_ENTRA_SCOPE = re.compile(r"\bScope:\s*([^\],]*)")
_STS_ROLE = re.compile(r"^(arn:aws[\w-]*):sts::(\d*):assumed-role/([^/]+)/.*$")


class _UnknownFormat(ValueError):
    pass


@dataclass
class _Event:
    identity: str
    kind: str  # "person" or a key of _BASE
    provider: str
    runtime: bool = False
    scopes: set[str] = field(default_factory=set)
    for_everyone: bool = False


@dataclass
class _Group:
    providers: set[str] = field(default_factory=set)
    scopes: set[str] = field(default_factory=set)
    runtime: bool = False
    for_everyone: bool = False
    events: int = 0
    first: datetime | None = None
    last: datetime | None = None


def _s(value: object) -> str:
    return value.strip() if isinstance(value, str) else ""


def _d(value: object) -> dict:
    return value if isinstance(value, dict) else {}


def _dicts(value: object) -> list[dict]:
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def _time(value: object) -> datetime | None:
    try:
        ts = datetime.fromisoformat(_s(value))
        return ts.replace(tzinfo=UTC) if ts.tzinfo is None else ts.astimezone(UTC)
    except (ValueError, OverflowError):
        return None


def _cloudtrail(rec: dict, sigs: Signatures) -> _Event | None:
    kind = sigs.aws_event(_s(rec.get("eventSource")), _s(rec.get("eventName")))
    if kind is None:
        return None
    who = _d(rec.get("userIdentity"))
    who_type, arn = _s(who.get("type")), _s(who.get("arn"))
    runtime = kind == "agent_runtime"
    provider = "aws_bedrock_agents" if runtime else "aws_bedrock"
    # People reach AWS through Identity Center roles or the console: an assumed role alone is not a machine.
    if who_type == "IdentityCenterUser" or "/AWSReservedSSO_" in arn or rec.get("sessionCredentialFromConsole") == "true":
        user = arn.rsplit("/", 1)[-1] or _s(_d(who.get("onBehalfOf")).get("userId"))
        return _Event(user or "unknown", "person", provider)
    identity = arn or _s(who.get("userName")) or _s(who.get("invokedBy")) or _s(who.get("principalId")) or "unknown"
    if who_type == "AssumedRole":
        # The session name changes on every run, the role does not.
        role = _s(_d(_d(who.get("sessionContext")).get("sessionIssuer")).get("arn"))
        identity = role or _STS_ROLE.sub(r"\1:iam::\2:role/\3", arn) or identity
    return _Event(identity, "iam_user" if who_type in {"IAMUser", "Root"} else "workload", provider, runtime)


def _okta(rec: dict, sigs: Signatures) -> _Event | None:
    event = _s(rec.get("eventType"))
    actor = _d(rec.get("actor"))
    debug = _d(_d(rec.get("debugContext")).get("debugData"))
    # A user called Claude is not an AI app, so only non-user targets are matched.
    targets = [_s(t.get("displayName")) for t in _dicts(rec.get("target")) if t.get("type") != "User"]
    actor_name = _s(actor.get("displayName")) or _s(actor.get("alternateId")) or _s(actor.get("id"))
    is_user = actor.get("type") == "User"
    app = next((t for t in targets if sigs.saas_provider(t)), "")
    if event in _OKTA_CONSENT:
        if _s(_d(rec.get("outcome")).get("result")) in {"FAILURE", "DENY"}:
            return None
        app = app or ("" if is_user else actor_name)
        provider = sigs.saas_provider(app)
        scopes = {s for key in ("grantedScopes", "requestedScopes") for s in re.split(r"[\s,]+", _s(debug.get(key))) if s}
        return _Event(app, "saas_app", provider, sigs.is_agent_platform(app), scopes,
                      event == "app.oauth2.admin.consent.grant") if provider else None
    if is_user:
        user = _s(actor.get("alternateId")) or actor_name
        return _Event(user, "person", sigs.saas_provider(app)) if app and event == "user.authentication.sso" else None
    # With other grant types the app only passes on a person's sign-in.
    if debug.get("grantType") != "client_credentials":
        return None
    seen = app or actor_name
    provider = sigs.saas_provider(seen)
    return _Event(actor_name or "unknown", "workload", provider, sigs.is_agent_platform(seen)) if provider else None


def _entra_audit(rec: dict, sigs: Signatures) -> _Event | None:
    if _s(rec.get("activityDisplayName")) != "Consent to application" or _s(rec.get("result")).lower() not in {"", "success"}:
        return None
    for target in _dicts(rec.get("targetResources")):
        app = _s(target.get("displayName"))
        provider = sigs.saas_provider(app) if target.get("type") == "ServicePrincipal" else ""
        if not provider:
            continue
        props = {_s(p.get("displayName")): _s(p.get("newValue")) for p in _dicts(target.get("modifiedProperties"))}
        # The value reads "[old permissions] => [new permissions]".
        granted = props.get("ConsentAction.Permissions", "").rsplit("=>", 1)[-1]
        scopes = {s for m in _ENTRA_SCOPE.findall(granted) for s in m.replace('"', " ").split()}
        everyone = props.get("ConsentContext.OnBehalfOfAll", "").strip('"').lower() == "true"
        return _Event(app, "saas_app", provider, sigs.is_agent_platform(app), scopes, everyone)
    return None


def _entra_signin(rec: dict, sigs: Signatures) -> _Event | None:
    app, resource = _s(rec.get("appDisplayName")), _s(rec.get("resourceDisplayName"))
    user = _s(rec.get("userPrincipalName"))
    if user:
        provider = sigs.saas_provider(app)
        return _Event(user, "person", provider) if provider else None
    name = _s(rec.get("servicePrincipalName")) or app or _s(rec.get("servicePrincipalId"))
    provider = sigs.saas_provider(name) or sigs.saas_provider(resource)
    runtime = sigs.is_agent_platform(name) or sigs.is_agent_platform(resource)
    return _Event(name, "workload", provider, runtime) if provider else None


def _parse(rec: dict, sigs: Signatures) -> tuple[datetime | None, _Event | None]:
    if "eventSource" in rec and "eventName" in rec:
        return _time(rec.get("eventTime")), _cloudtrail(rec, sigs)
    if "eventType" in rec and "published" in rec:
        return _time(rec["published"]), _okta(rec, sigs)
    if _s(rec.get("category")) in _ENTRA_CATEGORIES and isinstance(rec.get("properties"), dict):
        rec = rec["properties"]  # Azure Monitor export wraps the Microsoft Graph record
    if "activityDisplayName" in rec:
        return _time(rec.get("activityDateTime")), _entra_audit(rec, sigs)
    if "appDisplayName" in rec or "servicePrincipalId" in rec:
        return _time(rec.get("createdDateTime")), _entra_signin(rec, sigs)
    raise _UnknownFormat


def _load(text: str) -> object:
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return None


def _records(path: Path) -> Iterator[object]:
    """A JSON array, an object with ``Records`` or ``value``, or JSON Lines; plain or gzipped."""
    with (gzip.open(path) if path.suffix == ".gz" else path.open("rb")) as fh:
        try:
            raw = fh.read(MAX_FILE + 1)
        except (EOFError, gzip.BadGzipFile) as exc:
            raise ValueError(f"{path}: broken gzip file") from exc
    if len(raw) > MAX_FILE:
        raise ValueError(f"{path}: larger than {MAX_FILE // 1024 ** 2} MiB, split the export")
    text = raw.decode("utf-8-sig", errors="replace")
    data = _load(text)
    if data is None:
        yield from (_load(line) for line in text.split("\n") if line.strip())
        return
    if isinstance(data, dict):
        data = next((data[k] for k in ("Records", "value") if isinstance(data.get(k), list)), [data])
    yield from data if isinstance(data, list) else [None]


def _files(path: Path) -> list[Path]:
    if not path.is_dir():
        return [path]
    return sorted(p for p in path.rglob("*") if p.name.endswith(_SUFFIXES) and p.is_file() and not p.is_symlink())


def _finding(identity: str, kind: str, g: _Group, sigs: Signatures) -> Finding:
    traits = []
    if kind == "person":
        category, score, reasons = Category.HUMAN_CHAT, 0.1, ["signs in to an AI app"]
    else:
        score, reason = _BASE[kind]
        reasons = [reason]
        if g.runtime:
            score += 0.3
            reasons.append("uses a managed agent runtime")
            traits.append(Trait.AGENT_RUNTIME)
        broad = sorted(s for s in g.scopes if sigs.is_broad_scope(s))
        if broad or g.for_everyone:
            score += 0.2
            traits.append(Trait.BROAD_ACCESS)
        if broad:
            reasons.append("may change data or read all of it: " + ", ".join(broad))
        if g.for_everyone:
            reasons.append("access was granted for the whole company")
        score = round(min(score, 0.95), 2)
        category = Category.LIKELY_AGENT if score >= _LIKELY else Category.POSSIBLE_AGENT
    return Finding(
        source="saas_audit", identity=identity, category=category, confidence=score, reasons=reasons,
        traits=traits, providers=sorted(g.providers), client_class=kind, events=g.events,
        first_seen=g.first, last_seen=g.last,
    )


def scan_saas_audit(path: Path, sigs: Signatures) -> tuple[list[Finding], SourceCoverage]:
    """``path`` is one export or a folder of them, the way CloudTrail delivers its files."""
    cov = SourceCoverage(source="saas_audit", name=path.name)
    groups: dict[tuple[str, str], _Group] = {}
    aws = aws_runtime = False
    for file in _files(path):
        for rec in _records(file):
            cov.records += 1
            try:
                if not isinstance(rec, dict):
                    raise _UnknownFormat
                ts, event = _parse(rec, sigs)
            except _UnknownFormat:
                cov.skipped += 1
                continue
            aws |= "eventSource" in rec
            if ts:
                cov.first_seen, cov.last_seen = min(cov.first_seen or ts, ts), max(cov.last_seen or ts, ts)
            if event is None:
                continue
            cov.ai_records += 1
            aws_runtime |= event.provider == "aws_bedrock_agents"
            g = groups.setdefault((event.identity, event.kind), _Group())
            g.events += 1
            g.providers.add(event.provider)
            g.scopes |= event.scopes
            g.runtime |= event.runtime
            g.for_everyone |= event.for_everyone
            if ts:
                g.first, g.last = min(g.first or ts, ts), max(g.last or ts, ts)
    if not cov.records:
        cov.warnings.append("no records found")
    elif cov.skipped == cov.records:
        cov.warnings.append("no record could be read: expected an Entra ID, Okta or CloudTrail JSON export")
    elif cov.skipped:
        cov.warnings.append(f"{cov.skipped} of {cov.records} records could not be read")
    if aws and not aws_runtime:
        cov.warnings.append("no Bedrock agent calls seen: CloudTrail records them only when data events are turned on")
    return [_finding(i, k, g, sigs) for (i, k), g in groups.items()], cov
