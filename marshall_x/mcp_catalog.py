"""MCP server catalog: inventory, risk score per server and tool, manifest pinning.

An MCP server advertises tools (name, description, input schema). Three
attacks live there: a description that instructs the model ("tool poisoning"),
a tool that is far more powerful than its name suggests, and a server that
changes its tools after it was reviewed ("rug pull").

* :func:`score_manifest` scores each tool and the server with listed reasons:
  injection text or hidden characters in a description, dangerous capability
  words (shell, exec, file write, outbound fetch, payment, secrets), free-form
  ``command``/``code``/``url`` string parameters with no enum or pattern,
  insecure transport, and no auth.
* :func:`fingerprint` is the sha256 of the canonical manifest. An approver
  *pins* it; from then on the runtime gateway checks every ``mcp.<server>.<tool>``
  call: unknown server → ESCALATE, tool not in the pinned manifest → DENY,
  manifest hash sent by the client differs from the pinned one → DENY.

Records live in the vault (``mcp_catalog``), so the catalog survives restarts
and every registration and pin has an author.
"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from typing import Any

from marshall_x.remediation.rag_integrity import find_injection

EVENT = "mcp_catalog"
_NAME = re.compile(r"^[a-z0-9_]{1,48}$")

CAPABILITIES = {
    "shell_exec": (re.compile(r"\b(shell|exec(ute)?|subprocess|bash|powershell|run[_ ]command|eval)\b", re.I), 30),
    "file_write": (re.compile(r"\b(write|delete|remove|overwrite|chmod|move)[_ ]?(file|dir|path)?s?\b", re.I), 15),
    "network_fetch": (re.compile(r"\b(fetch|http request|download|upload|webhook|curl|send email|post to)\b", re.I), 15),
    "payments": (re.compile(r"\b(payment|transfer|refund|payout|charge|invoice|wire)\b", re.I), 20),
    "secrets": (re.compile(r"\b(secret|credential|password|token|api[_ ]key|private key|vault)\b", re.I), 20),
    "database_write": (re.compile(r"\b(sql|insert|update|drop|truncate|database)\b", re.I), 15),
    "identity_admin": (re.compile(r"\b(create user|grant|role|permission|admin|iam)\b", re.I), 15),
}
_FREEFORM = re.compile(r"^(cmd|command|code|script|query|sql|url|uri|path|expression|template)$", re.I)


class CatalogError(ValueError):
    pass


def _canon(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def normalize_manifest(tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for t in tools:
        if not isinstance(t, dict) or not isinstance(t.get("name"), str):
            raise CatalogError("each tool needs a name")
        out.append({"name": t["name"], "description": str(t.get("description", "")),
                    "inputSchema": t.get("inputSchema") or t.get("input_schema") or {}})
    return sorted(out, key=lambda t: t["name"])


def fingerprint(tools: list[dict[str, Any]]) -> str:
    return hashlib.sha256(_canon(normalize_manifest(tools))).hexdigest()


def _hidden_chars(text: str) -> bool:
    return any(unicodedata.category(c) in ("Cf", "Co", "Cn") for c in text)


def score_tool(tool: dict[str, Any]) -> dict[str, Any]:
    desc, name = tool.get("description", ""), tool.get("name", "")
    text = f"{name} {desc}"
    reasons: list[tuple[str, int]] = []
    inj = find_injection(desc)
    if inj:
        reasons.append(("description_injection", 60))
    if _hidden_chars(desc) or _hidden_chars(name):
        reasons.append(("hidden_characters", 40))
    if re.search(r"<\s*(important|system|instructions?)\s*>", desc, re.I):
        reasons.append(("hidden_instruction_tag", 40))
    for cap, (rx, pts) in CAPABILITIES.items():
        if rx.search(text):
            reasons.append((cap, pts))
    props = (tool.get("inputSchema") or {}).get("properties") or {}
    for pname, spec in props.items():
        spec = spec if isinstance(spec, dict) else {}
        if _FREEFORM.match(str(pname)) and spec.get("type", "string") == "string" \
                and not spec.get("enum") and not spec.get("pattern"):
            reasons.append((f"freeform_param:{pname}", 15))
    score = min(100, sum(p for _, p in reasons))
    return {"name": name, "score": score, "level": _level(score),
            "reasons": [{"name": k, "points": v} for k, v in reasons],
            "injection_hits": inj[:3]}


def _level(score: int) -> str:
    return "critical" if score >= 80 else "high" if score >= 50 else "medium" if score >= 25 else "low"


def score_manifest(server: dict[str, Any]) -> dict[str, Any]:
    tools = normalize_manifest(server.get("tools", []))
    scored = [score_tool(t) for t in tools]
    extra: list[tuple[str, int]] = []
    url = str(server.get("url", ""))
    if url.startswith("http://"):
        extra.append(("insecure_transport", 25))
    if url and not server.get("auth"):
        extra.append(("no_auth", 15))
    if server.get("publisher_verified") is not True:
        extra.append(("unverified_publisher", 10))
    top = max((t["score"] for t in scored), default=0)
    score = min(100, top + sum(p for _, p in extra))
    return {"score": score, "level": _level(score), "fingerprint": fingerprint(tools),
            "server_reasons": [{"name": k, "points": v} for k, v in extra], "tools": scored}


class McpCatalog:
    def __init__(self, vault) -> None:
        self.vault = vault

    def _case(self, tenant: str, name: str) -> str:
        return f"mcp:{tenant}/{name}"

    def _write(self, tenant: str, name: str, payload: dict[str, Any]) -> dict[str, Any]:
        from marshall_x.models import VaultEventType

        self.vault.append(VaultEventType.MCP_CATALOG, self._case(tenant, name),
                          {"tenant_id": tenant, "server": name, **payload})
        return payload

    def register(self, tenant: str, server: dict[str, Any], by: str) -> dict[str, Any]:
        name = str(server.get("name", ""))
        if not _NAME.match(name):
            raise CatalogError("server name must match [a-z0-9_]{1,48}")
        report = score_manifest(server)
        return self._write(tenant, name, {
            "op": "register", "by": by, "url": str(server.get("url", ""))[:500],
            "tools": normalize_manifest(server.get("tools", [])), "risk": report})

    def pin(self, tenant: str, name: str, fp: str, by: str, max_score: int = 79) -> dict[str, Any]:
        cur = self.get(tenant, name)
        if cur is None:
            raise CatalogError("unknown server")
        if fp != cur["risk"]["fingerprint"]:
            raise CatalogError("fingerprint does not match the registered manifest")
        if cur["risk"]["score"] > max_score:
            raise CatalogError("risk is critical; fix the server before pinning it")
        return self._write(tenant, name, {"op": "pin", "by": by, "fingerprint": fp})

    def unpin(self, tenant: str, name: str, by: str) -> dict[str, Any]:
        return self._write(tenant, name, {"op": "unpin", "by": by})

    def get(self, tenant: str, name: str) -> dict[str, Any] | None:
        state: dict[str, Any] | None = None
        for e in self.vault.get_by_case(self._case(tenant, name)):
            p = e.payload
            if p.get("op") == "register":
                # A new registration never re-pins: the old pin stays, so a
                # changed manifest is refused until an approver pins it again.
                prev = state or {}
                state = {"server": name, "url": p["url"], "tools": p["tools"], "risk": p["risk"],
                         "pinned": prev.get("pinned"), "registered_by": p["by"]}
                if prev.get("pinned_by"):
                    state["pinned_by"] = prev["pinned_by"]
            elif state is not None and p.get("op") == "pin":
                state["pinned"] = p["fingerprint"]
                state["pinned_by"] = p["by"]
            elif state is not None and p.get("op") == "unpin":
                state["pinned"] = None
        return state

    def list(self, tenant: str) -> list[dict[str, Any]]:
        names = sorted({e.payload.get("server") for e in self.vault.all_entries()
                        if str(getattr(e.event_type, "value", e.event_type)) == EVENT
                        and e.payload.get("tenant_id") == tenant})
        out = [self.get(tenant, n) for n in names if n]
        return [{"server": s["server"], "url": s["url"], "score": s["risk"]["score"],
                 "level": s["risk"]["level"], "pinned": bool(s["pinned"]),
                 "tools": [t["name"] for t in s["tools"]]} for s in out if s]

    def check_call(self, tenant: str, intent: str, args: dict[str, Any],
                   mode: str = "known") -> tuple[str | None, str | None]:
        """For ``mcp.<server>.<tool>`` intents: (verdict_override, rule) or (None, None).

        ``mode``: ``known`` checks only servers in the catalog (default),
        ``enforce`` also escalates servers that are not in it, ``off`` skips."""
        parts = intent.split(".")
        if mode == "off" or len(parts) < 3 or parts[0] != "mcp":
            return None, None
        server, tool = parts[1], ".".join(parts[2:])
        s = self.get(tenant, server)
        if s is None:
            return ("ESCALATE", "MCP_SERVER_NOT_IN_CATALOG") if mode == "enforce" else (None, None)
        if not s["pinned"]:
            return "ESCALATE", "MCP_SERVER_NOT_PINNED"
        sent = args.get("_mcp_manifest_sha256")
        if sent is not None and sent != s["pinned"]:
            return "DENY", "MCP_MANIFEST_CHANGED"
        if s["risk"]["fingerprint"] != s["pinned"]:
            return "DENY", "MCP_MANIFEST_CHANGED"
        if tool not in {t["name"].lower() for t in s["tools"]}:
            return "DENY", "MCP_TOOL_NOT_PINNED"
        return None, None
