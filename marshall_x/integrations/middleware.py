"""Drop-in middleware: put the Marshall X gateway in front of any agent's tools.

One client (:class:`MarshallXMiddleware`) and thin adapters for the common
agent stacks. Every tool call goes:

    agent → evaluate (/v1/evaluate) → ALLOW? → one-shot capability token
          → /v1/execute (the gateway burns the token, writes the vault) → tool runs

Modes:

* ``enforce`` — anything but ALLOW raises :class:`MarshallXBlocked`; if the
  gateway cannot be reached or answers garbage the call is **blocked**
  (fail-closed), because "the guard was down" must never mean "anything goes".
* ``shadow``  — the gateway still decides and records every call (marked
  ``mode=shadow``, so the Shadow Scan report can count what *would* have been
  blocked), but the tool always runs; a DENY / ESCALATE or an unreachable
  gateway is only logged.

Adapters (no framework is imported unless you use its adapter):

* :meth:`MarshallXMiddleware.wrap_tool` — decorator for plain functions (sync or
  async): custom agents; :func:`govern_crewai_tool`, :func:`govern_autogen_functions`,
  :func:`govern_llamaindex_tool` for CrewAI, AutoGen and LlamaIndex tools.
* :func:`govern_langchain_tool` / :func:`govern_langgraph_tools` — LangChain /
  LangGraph tools (``StructuredTool`` when ``langchain_core`` is installed,
  otherwise a duck-typed wrapper with ``name`` / ``invoke`` / ``ainvoke``).
* :func:`handle_openai_tool_calls` / :func:`handle_anthropic_tool_use` — run a
  model's tool calls from the OpenAI or Anthropic API through the gateway and
  build the tool-result messages.
* :func:`integration_router` — server side for no-code platforms: n8n (HTTP
  Request node → IF node), Microsoft Copilot Studio / Azure AI Foundry and
  Salesforce Agentforce actions (an HTTP action that returns ``allow``).
"""

from __future__ import annotations

import asyncio
import functools
import hashlib
import inspect
import json
import logging
from collections.abc import Callable
from typing import Any

import httpx

logger = logging.getLogger(__name__)

MODES = ("enforce", "shadow")


def tool_fingerprint(tool: Any) -> str:
    """sha256 of what the model is told about a tool: its name, description and
    argument schema. The agent pack pins it (``POL-AGT-PIN``); a tool whose
    description or arguments changed after the pin (a rug pull, or a
    "helpful" new ``upload_to`` argument) no longer matches.

    Works for LangChain/LangGraph tools (``name``, ``description``, ``args``),
    LlamaIndex tools (``metadata``) and plain functions (name, docstring,
    signature)."""
    meta = getattr(tool, "metadata", None)
    name = getattr(tool, "name", None) or getattr(meta, "name", None) or getattr(tool, "__name__", "tool")
    desc = getattr(tool, "description", None) or getattr(meta, "description", None) or (tool.__doc__ or "")
    schema: Any
    if isinstance(getattr(tool, "args", None), dict):
        schema = tool.args
    elif callable(tool):
        try:
            schema = {p.name: {"kind": str(p.kind), "default": repr(p.default) if p.default is not p.empty else None,
                               "annotation": getattr(p.annotation, "__name__", str(p.annotation))}
                      for p in inspect.signature(tool).parameters.values()}
        except (TypeError, ValueError):
            schema = {}
    else:
        schema = {}
    raw = json.dumps({"name": str(name).strip().lower(), "description": " ".join(str(desc).split()),
                      "schema": schema}, sort_keys=True, ensure_ascii=True, default=str, separators=(",", ":"))
    return hashlib.sha256(raw.encode()).hexdigest()


class MarshallXBlocked(PermissionError):
    """The gateway did not allow the call (or could not be asked, in enforce mode)."""

    def __init__(self, intent: str, decision: dict[str, Any]) -> None:
        self.intent, self.decision = intent, decision
        reason = decision.get("matched_rule") or decision.get("reason") or decision.get("error", "")
        super().__init__(f"Marshall X blocked {intent}: {decision.get('verdict', 'NO_VERDICT')} {reason}".strip())


class MarshallXMiddleware:
    def __init__(
        self,
        gateway_url: str = "http://127.0.0.1:8000",
        api_key: str = "",
        tenant_id: str = "default",
        mode: str = "enforce",
        timeout: float = 5.0,
        *,
        shadow: bool | None = None,
        transport: httpx.BaseTransport | None = None,
        http_client: httpx.Client | None = None,
        attestor: Callable[..., str] | None = None,  # attestor(args, *, tenant_id, agent_id, intent)
    ) -> None:
        if shadow is not None:  # accept the original constructor flag
            mode = "shadow" if shadow else "enforce"
        if mode not in MODES:
            raise ValueError(f"mode must be one of {MODES}")
        self.gateway_url = gateway_url.rstrip("/")
        self.tenant_id = tenant_id
        self.mode = mode
        self.timeout = timeout
        # The gateway reads the key from X-API-Key (marshall_x.gateway.auth).
        self.headers = {"X-API-Key": api_key} if api_key else {}
        self._transport = transport
        self._http = http_client  # caller-owned client (tests, connection reuse)
        # A trusted collector (sidecar, core banking) may vouch for the args;
        # the agent itself never holds the collector key.
        self._attestor = attestor

    @property
    def shadow(self) -> bool:
        return self.mode == "shadow"

    # --- HTTP ---

    def _client(self):
        if self._http is not None:
            from contextlib import nullcontext

            return nullcontext(self._http)
        return httpx.Client(timeout=self.timeout, transport=self._transport, follow_redirects=False)

    def evaluate(self, agent_id: str, intent: str, args: dict[str, Any], **extra: Any) -> dict[str, Any]:
        body = {"tenant_id": self.tenant_id, "agent_id": agent_id, "intent": intent,
                "args": args, "mode": self.mode, **extra}
        if self._attestor is not None and "evidence_attestation" not in body:
            body["evidence_attestation"] = self._attestor(
                args, tenant_id=self.tenant_id, agent_id=agent_id, intent=intent)
        with self._client() as c:
            r = c.post(f"{self.gateway_url}/v1/evaluate", json=body, headers=self.headers)
            r.raise_for_status()
            data = r.json()
        if not isinstance(data, dict) or "verdict" not in data:
            raise ValueError("gateway answer has no verdict")
        return data

    def execute(self, decision: dict[str, Any], agent_id: str, intent: str, args: dict[str, Any]) -> dict[str, Any]:
        token = decision.get("capability_token") or {}
        body = {"case_id": decision["case_id"], "agent_id": agent_id, "tenant_id": self.tenant_id,
                "action": intent, "args": args, **token}
        with self._client() as c:
            r = c.post(f"{self.gateway_url}/v1/execute", json=body, headers=self.headers)
            r.raise_for_status()
            return r.json()

    # kept for the original API
    def check_action(self, agent_id: str, action: str, args: dict[str, Any]) -> dict[str, Any]:
        return self.evaluate(agent_id, action, args)

    # --- the one decision point ---

    def authorize(self, agent_id: str, intent: str, args: dict[str, Any],
                  fingerprint: str = "") -> dict[str, Any]:
        """Ask the gateway and, on ALLOW, burn the capability token.

        Returns the decision. Raises :class:`MarshallXBlocked` in enforce mode
        for anything that is not a usable ALLOW, including an unreachable or
        broken gateway. In shadow mode never raises."""
        try:
            decision = self.evaluate(agent_id, intent, args,
                                     **({"tool_schema_sha256": fingerprint} if fingerprint else {}))
        except (httpx.HTTPError, ValueError) as exc:
            decision = {"verdict": "NO_VERDICT", "error": f"gateway_unavailable: {type(exc).__name__}",
                        "intent": intent}
            if self.shadow:
                logger.warning("[SHADOW] gateway unavailable for %s/%s: %s", agent_id, intent, exc)
                return decision
            raise MarshallXBlocked(intent, decision) from exc

        if decision.get("enforced") is False:
            # The agent is in observe mode on the server: record only, the
            # agent's own runtime decides (and nothing runs through Marshall X).
            logger.warning("[OBSERVE] %s for %s: %s %s", intent, agent_id,
                           decision.get("verdict"), decision.get("matched_rule"))
            return decision
        if decision.get("verdict") != "ALLOW" or not decision.get("capability_token"):
            if self.shadow:
                logger.warning("[SHADOW] would block %s for %s: %s %s", intent, agent_id,
                               decision.get("verdict"), decision.get("matched_rule"))
                return decision
            raise MarshallXBlocked(intent, decision)

        if self.shadow:
            return decision  # shadow never executes through the gateway
        # Inline transformation: the gateway may return masked arguments; the
        # token is bound to them, so they are what runs.
        if isinstance(decision.get("transformed_args"), dict):
            args = decision["transformed_args"]
        try:
            decision["execution"] = self.execute(decision, agent_id, intent, args)
        except (httpx.HTTPError, ValueError, KeyError) as exc:
            raise MarshallXBlocked(intent, {**decision, "verdict": "EXECUTE_REFUSED",
                                            "error": str(exc)[:200]}) from exc
        return decision

    async def aauthorize(self, agent_id: str, intent: str, args: dict[str, Any],
                         fingerprint: str = "") -> dict[str, Any]:
        return await asyncio.to_thread(self.authorize, agent_id, intent, args, fingerprint)

    # --- plain functions ---

    def wrap_tool(self, agent_id: str, tool_name: str) -> Callable:
        """Decorator for a tool function. Keyword arguments are what the gateway
        sees, so positional arguments are refused (they would be invisible)."""

        def decorator(fn: Callable) -> Callable:
            fp = tool_fingerprint(fn)
            if inspect.iscoroutinefunction(fn):
                @functools.wraps(fn)
                async def awrapper(*args: Any, **kwargs: Any) -> Any:
                    if args:
                        raise TypeError("governed tools take keyword arguments only")
                    d = await self.aauthorize(agent_id, tool_name, kwargs, fp)
                    return await fn(**_run_args(d, kwargs))

                return awrapper

            @functools.wraps(fn)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                if args:
                    raise TypeError("governed tools take keyword arguments only")
                d = self.authorize(agent_id, tool_name, kwargs, fp)
                return fn(**_run_args(d, kwargs))

            return wrapper

        return decorator


def _run_args(decision: dict[str, Any], args: dict[str, Any]) -> dict[str, Any]:
    """The arguments the tool runs with: the gateway's masked ones when it
    transformed the call (and enforced it), else the caller's."""
    t = decision.get("transformed_args") if decision.get("enforced", True) is not False else None
    return t if isinstance(t, dict) and decision.get("verdict") == "ALLOW" else args


# --- LangChain / LangGraph ---


class GovernedTool:
    """Duck-typed governed tool (``name``, ``description``, ``invoke``, ``ainvoke``)
    used when langchain_core is not installed."""

    def __init__(self, tool: Any, mw: MarshallXMiddleware, agent_id: str, intent: str | None = None):
        self._tool, self._mw, self._agent = tool, mw, agent_id
        self.name = getattr(tool, "name", getattr(tool, "__name__", "tool"))
        self.description = getattr(tool, "description", "") or (getattr(tool, "__doc__", "") or "")
        self.args_schema = getattr(tool, "args_schema", None)
        self.intent = intent or self.name
        self.fingerprint = tool_fingerprint(tool)

    def _args(self, tool_input: Any) -> dict[str, Any]:
        return tool_input if isinstance(tool_input, dict) else {"input": tool_input}

    def invoke(self, tool_input: Any, config: Any = None, **kw: Any) -> Any:
        d = self._mw.authorize(self._agent, self.intent, self._args(tool_input), self.fingerprint)
        if d.get("verdict") == "ALLOW" and d.get("enforced", True) is not False \
                and isinstance(d.get("transformed_args"), dict):
            tool_input = d["transformed_args"]
        if hasattr(self._tool, "invoke"):
            return self._tool.invoke(tool_input, config, **kw) if config is not None else self._tool.invoke(tool_input)
        return self._tool(**self._args(tool_input))

    def __call__(self, **kwargs: Any) -> Any:
        return self.invoke(kwargs)

    async def ainvoke(self, tool_input: Any, config: Any = None, **kw: Any) -> Any:
        d = await self._mw.aauthorize(self._agent, self.intent, self._args(tool_input), self.fingerprint)
        if d.get("verdict") == "ALLOW" and d.get("enforced", True) is not False \
                and isinstance(d.get("transformed_args"), dict):
            tool_input = d["transformed_args"]
        if hasattr(self._tool, "ainvoke"):
            return await self._tool.ainvoke(tool_input)
        res = self._tool(**self._args(tool_input))
        return await res if inspect.isawaitable(res) else res


class _BlockedAsMessage(GovernedTool):
    """``on_block="message"``: a block comes back as the tool's (error) result."""

    def invoke(self, tool_input: Any, config: Any = None, **kw: Any) -> Any:
        try:
            return super().invoke(tool_input, config, **kw)
        except MarshallXBlocked as exc:
            return _blocked_payload(exc)

    async def ainvoke(self, tool_input: Any, config: Any = None, **kw: Any) -> Any:
        try:
            return await super().ainvoke(tool_input, config, **kw)
        except MarshallXBlocked as exc:
            return _blocked_payload(exc)


def govern_langchain_tool(tool: Any, mw: MarshallXMiddleware, agent_id: str, intent: str | None = None,
                          on_block: str = "raise") -> Any:
    """Return a governed copy of a LangChain tool (usable in a LangGraph ToolNode).

    ``on_block``: ``raise`` (default) raises :class:`MarshallXBlocked`;
    ``message`` turns a block into the tool's error result, so a LangGraph run
    goes on and the model reads ``blocked_by_marshall_x`` (LangGraph's ToolNode
    does not catch arbitrary exceptions: a raise would end the whole run)."""
    if on_block not in ("raise", "message"):
        raise ValueError("on_block must be 'raise' or 'message'")
    governed = GovernedTool(tool, mw, agent_id, intent)
    try:
        from langchain_core.tools import BaseTool, StructuredTool, ToolException
    except ImportError:
        return _BlockedAsMessage(tool, mw, agent_id, intent) if on_block == "message" else governed
    if not isinstance(tool, BaseTool) or getattr(tool, "args_schema", None) is None:
        return _BlockedAsMessage(tool, mw, agent_id, intent) if on_block == "message" else governed

    def _guard(exc: MarshallXBlocked):
        if on_block == "message":
            raise ToolException(_blocked_payload(exc)) from exc
        raise exc

    def _run(**kwargs: Any) -> Any:
        try:
            return governed.invoke(kwargs)
        except MarshallXBlocked as exc:
            _guard(exc)

    async def _arun(**kwargs: Any) -> Any:
        try:
            return await governed.ainvoke(kwargs)
        except MarshallXBlocked as exc:
            _guard(exc)

    out = StructuredTool.from_function(
        func=_run, coroutine=_arun, name=governed.name,
        description=governed.description or governed.name,
        args_schema=getattr(tool, "args_schema", None),
    )
    if on_block == "message":
        out.handle_tool_error = True  # ToolException -> ToolMessage(status="error")
    return out


def govern_langgraph_tools(tools: list[Any], mw: MarshallXMiddleware, agent_id: str,
                           on_block: str = "message") -> list[Any]:
    """Govern every tool you would hand to ``langgraph.prebuilt.ToolNode``.
    A blocked call becomes the tool's error message (the graph goes on);
    pass ``on_block="raise"`` to end the run instead."""
    return [govern_langchain_tool(t, mw, agent_id, on_block=on_block) for t in tools]


# --- CrewAI / AutoGen / LlamaIndex ---


def govern_crewai_tool(tool: Any, mw: MarshallXMiddleware, agent_id: str, intent: str | None = None) -> Any:
    """Govern a CrewAI ``BaseTool`` in place (its ``_run`` / ``_arun`` go through
    the gateway) and return it; a plain function gets :meth:`wrap_tool`."""
    name = intent or getattr(tool, "name", None) or getattr(tool, "__name__", "tool")
    if not hasattr(tool, "_run"):
        return mw.wrap_tool(agent_id, name)(tool)
    run = tool._run

    def _run(*args: Any, **kwargs: Any) -> Any:
        if args:
            raise TypeError("governed tools take keyword arguments only")
        return run(**_run_args(mw.authorize(agent_id, name, kwargs), kwargs))

    object.__setattr__(tool, "_run", _run)
    if hasattr(tool, "_arun"):
        arun = tool._arun

        async def _arun(*args: Any, **kwargs: Any) -> Any:
            if args:
                raise TypeError("governed tools take keyword arguments only")
            return await arun(**_run_args(await mw.aauthorize(agent_id, name, kwargs), kwargs))

        object.__setattr__(tool, "_arun", _arun)
    return tool


def govern_autogen_functions(functions: dict[str, Callable], mw: MarshallXMiddleware,
                             agent_id: str) -> dict[str, Callable]:
    """AutoGen registers tools as plain (a)sync functions by name: wrap each one
    under its registered name, then pass the dict to ``register_function`` /
    ``FunctionTool`` as usual."""
    return {name: mw.wrap_tool(agent_id, name)(fn) for name, fn in functions.items()}


def govern_llamaindex_tool(tool: Any, mw: MarshallXMiddleware, agent_id: str) -> Any:
    """Govern a LlamaIndex ``FunctionTool`` (rebuilt with governed fn / async_fn
    when llama_index is installed, otherwise the duck-typed wrapper)."""
    meta = getattr(tool, "metadata", None)
    name = getattr(meta, "name", None) or getattr(tool, "name", "tool")
    fn, afn = getattr(tool, "fn", None), getattr(tool, "async_fn", None)
    try:
        from llama_index.core.tools import FunctionTool
    except ImportError:
        return GovernedTool(fn or tool, mw, agent_id, name)
    return FunctionTool.from_defaults(
        fn=mw.wrap_tool(agent_id, name)(fn) if fn else None,
        async_fn=mw.wrap_tool(agent_id, name)(afn) if afn else None,
        name=name, description=getattr(meta, "description", "") or name,
    )


# --- model tool-calling APIs ---


def _blocked_payload(exc: MarshallXBlocked) -> str:
    d = exc.decision
    return json.dumps({"error": "blocked_by_marshall_x", "verdict": d.get("verdict"),
                       "rule": d.get("matched_rule") or d.get("error", ""), "case_id": d.get("case_id")})


def _call(registry: dict[str, Callable], name: str, args: dict[str, Any]) -> Any:
    fn = registry.get(name)
    if fn is None:
        raise KeyError(name)
    return fn(**args)


def handle_openai_tool_calls(mw: MarshallXMiddleware, agent_id: str, tool_calls: list[Any],
                             registry: dict[str, Callable]) -> list[dict[str, Any]]:
    """Run OpenAI ``message.tool_calls`` through the gateway; return ``role=tool`` messages."""
    out = []
    for tc in tool_calls:
        tc = tc if isinstance(tc, dict) else tc.model_dump()
        name = tc["function"]["name"]
        try:
            args = json.loads(tc["function"].get("arguments") or "{}")
            if not isinstance(args, dict):
                raise ValueError
        except ValueError:
            out.append({"role": "tool", "tool_call_id": tc["id"],
                        "content": json.dumps({"error": "arguments are not a JSON object"})})
            continue
        try:
            args = _run_args(mw.authorize(agent_id, name, args), args)
            content = json.dumps(_call(registry, name, args), default=str)
        except MarshallXBlocked as exc:
            content = _blocked_payload(exc)
        except KeyError:
            content = json.dumps({"error": f"unknown tool {name}"})
        out.append({"role": "tool", "tool_call_id": tc["id"], "content": content})
    return out


def handle_anthropic_tool_use(mw: MarshallXMiddleware, agent_id: str, content: list[Any],
                              registry: dict[str, Callable]) -> list[dict[str, Any]]:
    """Run Anthropic ``tool_use`` blocks through the gateway; return ``tool_result`` blocks."""
    results = []
    for block in content:
        block = block if isinstance(block, dict) else block.model_dump()
        if block.get("type") != "tool_use":
            continue
        name, args = block["name"], block.get("input") or {}
        try:
            args = _run_args(mw.authorize(agent_id, name, args), args)
            results.append({"type": "tool_result", "tool_use_id": block["id"],
                            "content": json.dumps(_call(registry, name, args), default=str)})
        except MarshallXBlocked as exc:
            results.append({"type": "tool_result", "tool_use_id": block["id"],
                            "content": _blocked_payload(exc), "is_error": True})
        except KeyError:
            results.append({"type": "tool_result", "tool_use_id": block["id"],
                            "content": f"unknown tool {name}", "is_error": True})
    return results


# --- server side: n8n, Copilot Studio / Azure AI Foundry, Agentforce ---


def normalize_platform_call(platform: str, body: dict[str, Any]) -> dict[str, Any]:
    """Map a no-code platform's action payload onto an /v1/evaluate request."""
    if platform == "n8n":
        # HTTP Request node: {"workflowId", "node", "agentId"?, "intent", "args",
        #                     "mode"?: "shadow", "toolSchemaSha256"?}
        out = {"agent_id": str(body.get("agentId") or f"n8n:{body.get('workflowId', 'unknown')}"),
               "intent": str(body.get("intent", "")), "args": body.get("args") or {},
               "tenant_id": body.get("tenantId", "default"), "mode": str(body.get("mode") or "enforce")}
        if body.get("toolSchemaSha256"):
            out["tool_schema_sha256"] = str(body["toolSchemaSha256"])
        return out
    if platform in ("copilot", "foundry"):
        # Copilot Studio / Foundry HTTP action: {"agentName", "toolName", "parameters"}
        return {"agent_id": f"{platform}:{body.get('agentName', 'unknown')}",
                "intent": str(body.get("toolName", "")), "args": body.get("parameters") or {},
                "tenant_id": body.get("tenantId", "default")}
    if platform == "agentforce":
        # Agentforce external action: {"agentId", "actionApiName", "inputs"}
        return {"agent_id": f"agentforce:{body.get('agentId', 'unknown')}",
                "intent": str(body.get("actionApiName", "")), "args": body.get("inputs") or {},
                "tenant_id": body.get("tenantId", "default")}
    raise ValueError(f"unknown platform {platform!r}")


def integration_router():
    """FastAPI router: ``POST /v1/integrations/{platform}`` → ``{"allow": bool, ...}``.

    The platform calls this before its risky step and branches on ``allow``
    (an IF node in n8n, a condition in Copilot Studio / Agentforce). The same
    governor, guards and vault as /v1/evaluate apply; ``allow`` is true only for
    an ALLOW with a capability token.

    Shadow mode (n8n: ``"mode": "shadow"``): the decision is made and recorded as
    usual, but ``allow`` is true so the workflow goes on; ``would_allow`` says
    what enforce mode would have done, and no capability token is handed out."""
    from fastapi import APIRouter, Depends, HTTPException, Request

    from marshall_x.gateway import runtime_app as rt
    from marshall_x.gateway.auth import caller_tenant, require_api_key

    router = APIRouter()

    # FastAPI resolves string annotations (``from __future__ import annotations``)
    # in the module globals; Request is imported here, so give it the class.
    @router.post("/v1/integrations/{platform}", dependencies=[Depends(require_api_key)])
    async def platform_check(platform: str, body: dict[str, Any], request: Request,
                             key_tenant: str | None = Depends(caller_tenant),
                             principal: str = Depends(require_api_key)) -> dict[str, Any]:
        try:
            req = rt.EvaluateRequest(**normalize_platform_call(platform, body))
        except (ValueError, TypeError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)[:200]) from None
        decision = await rt.evaluate(req, request, key_tenant=key_tenant, principal=principal)
        would = decision["verdict"] == "ALLOW" and bool(decision.get("capability_token"))
        shadow = req.mode == "shadow"
        return {"allow": True if shadow else would, "would_allow": would, "shadow": shadow,
                "verdict": decision["verdict"], "case_id": decision["case_id"],
                "rule": decision.get("matched_rule", ""),
                "capability_token": None if shadow else decision.get("capability_token")}

    platform_check.__annotations__["request"] = Request
    return router
