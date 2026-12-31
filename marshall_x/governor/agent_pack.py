"""Agent starter pack: three policies for any tool an agent calls.

Domain policies (payments, IAM, ...) cover known intents. Most company agents
(LangGraph, n8n, CrewAI) call generic tools — ``search_web``, ``send_email``,
``http.request`` — that no domain policy names. The pack puts three checks on
every call, whatever the intent, and can only tighten a verdict:

* ``POL-AGT-PIN`` (``kind: tool_pin``) — the tool must be in the pinned
  inventory. A pin is the sha256 of the tool's name, description and argument
  schema (:func:`marshall_x.integrations.middleware.tool_fingerprint`), or ``*``
  for name-only. Unknown tool → DENY (``unknown_tool: deny``, default) or
  ESCALATE; schema / description changed since the pin (rug pull) → DENY; a
  pinned hash and no fingerprint sent → DENY (fail closed). ``mcp.*`` intents
  are also checked against the MCP catalog in ``enforce`` mode (a server that
  was never reviewed is sent to a person).
* ``POL-AGT-EGRESS`` (``kind: egress``) — every URL or host anywhere in the
  arguments must be on the allow-list (``.example.com`` = the domain and its
  subdomains). IP literals and unparseable URLs never match → DENY.
* ``POL-AGT-RATE`` (``kind: rate``) — at most N calls per S seconds per
  (tenant, agent, tool). Every call counts, including denied and shadow ones:
  an agent stuck in a loop is the risk, whatever the verdict. Over the limit →
  DENY (``action: deny``, default) or ESCALATE. State is in-process, like the
  velocity guard (a restart resets the windows).

Configured by ``MARSHALL_X_AGENT_PACK=path/to/pack.yaml``; the ready file is
``policies/packs/agent-starter.yaml``. Off when the variable is empty.
"""

from __future__ import annotations

import os
import re
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from marshall_x.guards.engine import find_hosts, host_allowed

_SHA = re.compile(r"^[0-9a-f]{64}$")
_RATE = re.compile(r"^\s*(\d+)\s*/\s*(\d+(?:\.\d+)?)\s*$")
KINDS = ("tool_pin", "egress", "rate")


class PackError(ValueError):
    pass


@dataclass(frozen=True)
class PackPolicy:
    id: str
    kind: str
    # tool_pin
    tools: dict[str, str] = field(default_factory=dict)
    unknown_tool: str = "deny"
    mcp_catalog: str = "enforce"
    # egress
    allow: tuple[str, ...] = ()
    # rate
    default: tuple[int, float] | None = None
    per_tool: dict[str, tuple[int, float]] = field(default_factory=dict)
    action: str = "deny"


@dataclass(frozen=True)
class AgentPack:
    name: str
    version: int
    policies: tuple[PackPolicy, ...]

    def by_kind(self, kind: str) -> PackPolicy | None:
        return next((p for p in self.policies if p.kind == kind), None)


def _rate(raw: Any, where: str) -> tuple[int, float]:
    m = _RATE.match(str(raw))
    if not m or int(m.group(1)) < 1 or float(m.group(2)) <= 0:
        raise PackError(f"{where}: rate must look like 30/60 (calls/seconds), got {raw!r}")
    return int(m.group(1)), float(m.group(2))


def _verdict(raw: Any, where: str, allowed: tuple[str, ...]) -> str:
    v = str(raw).lower()
    if v not in allowed:
        raise PackError(f"{where}: must be one of {allowed}, got {raw!r}")
    return v


def parse_pack(data: dict[str, Any]) -> AgentPack:
    if not isinstance(data, dict) or not isinstance(data.get("policies"), list):
        raise PackError("pack needs a 'policies' list")
    out, seen = [], set()
    for i, p in enumerate(data["policies"]):
        where = f"policies[{i}]"
        if not isinstance(p, dict) or p.get("kind") not in KINDS or not p.get("id"):
            raise PackError(f"{where}: needs id and kind in {KINDS}")
        if p["kind"] in seen:
            raise PackError(f"{where}: one policy per kind")
        seen.add(p["kind"])
        kw: dict[str, Any] = {"id": str(p["id"]), "kind": p["kind"]}
        if p["kind"] == "tool_pin":
            tools = {}
            for name, pin in (p.get("tools") or {}).items():
                pin = str(pin).lower()
                if pin != "*" and not _SHA.match(pin):
                    raise PackError(f"{where}: pin for {name!r} must be '*' or a sha256 hex")
                tools[str(name).strip().lower()] = pin
            kw.update(tools=tools,
                      unknown_tool=_verdict(p.get("unknown_tool", "deny"), where, ("deny", "escalate")),
                      mcp_catalog=_verdict(p.get("mcp_catalog", "enforce"), where, ("enforce", "known", "off")))
        elif p["kind"] == "egress":
            allow = tuple(str(h).strip().lower() for h in (p.get("allow") or []) if str(h).strip())
            kw["allow"] = allow
        else:
            kw.update(default=_rate(p["default"], where) if p.get("default") else None,
                      per_tool={str(k).lower(): _rate(v, f"{where}.{k}") for k, v in (p.get("per_tool") or {}).items()},
                      action=_verdict(p.get("action", "deny"), where, ("deny", "escalate")))
        out.append(PackPolicy(**kw))
    return AgentPack(name=str(data.get("pack", "pack")), version=int(data.get("version", 1)), policies=tuple(out))


def load_pack(path: str | Path) -> AgentPack:
    return parse_pack(yaml.safe_load(Path(path).read_text(encoding="utf-8")))


def pack_from_env() -> AgentPack | None:
    path = os.getenv("MARSHALL_X_AGENT_PACK", "").strip()
    return load_pack(path) if path else None  # a bad file fails at startup, not silently


class RateWindows:
    """Sliding windows of call times per key. Bounded: expired keys are dropped
    first; past ``max_keys`` a NEW key is refused (counted as over the limit)
    rather than evicting a live window, as in the velocity guard."""

    def __init__(self, max_keys: int = 100_000) -> None:
        self._w: dict[str, deque[float]] = {}
        self._lock = threading.Lock()
        self.max_keys = max_keys

    def hit(self, key: str, limit: int, window: float, now: float | None = None) -> tuple[bool, int]:
        now = time.monotonic() if now is None else now
        with self._lock:
            q = self._w.get(key)
            if q is None:
                if len(self._w) >= self.max_keys:
                    for k in [k for k, v in self._w.items() if not v or v[-1] < now - 3600]:
                        del self._w[k]
                if len(self._w) >= self.max_keys:
                    return False, -1
                q = self._w[key] = deque()
            while q and q[0] <= now - window:
                q.popleft()
            q.append(now)
            return len(q) <= limit, len(q)


def check_pack(pack: AgentPack, rates: RateWindows, *, tenant: str, agent_id: str, intent: str,
               args: dict[str, Any], fingerprint: str = "", catalog=None,
               now: float | None = None) -> tuple[list[tuple[str, str]], dict[str, Any]]:
    """Run the pack over one call. Returns ``([(verdict, rule), ...], info)``:
    the strictest pair wins in the gateway; ``info`` goes into the signed
    decision record (hosts seen, rate count) so the Shadow Scan can propose pins."""
    hits: list[tuple[str, str]] = []
    info: dict[str, Any] = {"pack": f"{pack.name}@v{pack.version}"}
    tool = intent.lower()

    pin = pack.by_kind("tool_pin")
    if pin is not None:
        want = pin.tools.get(tool)
        fp = (fingerprint or "").lower()
        if want is None:
            hits.append(("DENY" if pin.unknown_tool == "deny" else "ESCALATE", f"{pin.id}:UNKNOWN_TOOL"))
        elif want != "*":
            if not fp:
                hits.append(("DENY", f"{pin.id}:NO_FINGERPRINT"))
            elif fp != want:
                hits.append(("DENY", f"{pin.id}:SCHEMA_CHANGED"))
        if tool.startswith("mcp.") and catalog is not None and pin.mcp_catalog != "off":
            v, r = catalog.check_call(tenant, tool, args, pin.mcp_catalog)
            if v:
                hits.append((v, f"{pin.id}:{r}"))

    eg = pack.by_kind("egress")
    hosts = sorted(set(find_hosts(args)))
    if hosts:
        info["egress_hosts"] = hosts[:20]
    if eg is not None and hosts:
        bad = [h for h in hosts if not host_allowed(h, eg.allow)]
        if bad:
            info["egress_blocked"] = bad[:5]
            hits.append(("DENY", eg.id))

    rt = pack.by_kind("rate")
    if rt is not None:
        lim = rt.per_tool.get(tool) or rt.default
        if lim is not None:
            ok, n = rates.hit(f"{tenant}\x00{agent_id}\x00{tool}", lim[0], lim[1], now)
            info["rate"] = {"count": n, "limit": lim[0], "window_sec": lim[1]}
            if not ok:
                hits.append(("DENY" if rt.action == "deny" else "ESCALATE", rt.id))
    return hits, info
