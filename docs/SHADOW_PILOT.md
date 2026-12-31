# 48-hour shadow pilot (LangGraph or n8n)

Nothing is stopped during the pilot. Every tool call goes through Marshall X,
is decided by the real gateway and written to the vault, and then runs anyway.
After 48 hours the report shows what enforce mode would have done and proposes
the pins, hosts and rates for the agent pack.

## 1. Gateway with the starter pack

```bash
MARSHALL_X_AGENT_PACK=policies/packs/agent-starter.yaml MARSHALL_X_API_KEYS=... uvicorn marshall_x.gateway.app:app
```

The pack has three policies, all tighten-only:

| Policy | Checks | Verdict |
|---|---|---|
| `POL-AGT-PIN` | tool is in the pinned list; name, description and argument schema match the pin (`tool_fingerprint`); `mcp.*` servers are pinned in the MCP catalog | unknown tool or changed schema: DENY; MCP server never reviewed: ESCALATE |
| `POL-AGT-EGRESS` | every URL or host in the arguments is on the allow-list; IP literals never match | DENY |
| `POL-AGT-RATE` | calls per agent and tool per window; denied and shadow calls count too | DENY (or ESCALATE) |

## 2. Agents in shadow mode

LangGraph:

```python
from marshall_x.integrations.middleware import MarshallXMiddleware, govern_langgraph_tools
mw = MarshallXMiddleware("https://marshall_x.internal", api_key=KEY, mode="shadow")
tools = govern_langgraph_tools(tools, mw, agent_id="support-agent")   # then ToolNode(tools) as usual
```

In enforce mode a blocked call comes back to the model as a tool error
(`blocked_by_marshall-x`) and the graph goes on; `on_block="raise"` ends the run.

n8n: import `integrations/n8n/marshall-x-guard.workflow.json`, set the gateway
address, `mode: shadow` and tenant in its *Marshall X settings* node, add a
Header Auth credential (`X-API-Key`), and call it with an Execute Workflow node
before each risky step, passing `{intent, args}`.

## 3. Window and report

```bash
curl -X POST -H "X-API-Key: $KEY" -d '{"hours": 48}' https://marshall_x.internal/api/shadow/start
curl -H "X-API-Key: $KEY" https://marshall_x.internal/api/shadow/status
curl -H "X-API-Key: $KEY" "https://marshall_x.internal/api/shadow/report?format=md"
```

The report counts only shadow calls inside the window: would block, would go to
a person (with the reasons split, so "no domain policy" or "evidence not
attested" is not mixed with a real risk), agents and tools, top rules, and the
proposed pack. A person reviews the proposal, puts it in the pack file and
switches the agents to `mode="enforce"`. Nothing is applied automatically.

## Limits

- The fingerprint is computed by the middleware on the agent's side. It catches a
  tool that changed under the agent (rug pull, new argument); it does not stop an
  agent that lies about its own tools. MCP calls are also checked server-side
  against the MCP catalog.
- Rate windows are in-process: a gateway restart resets them.
- With the starter pack alone, a clean call to a generic tool is ESCALATE
  (`no_matching_policy`), not ALLOW: ALLOW still needs a domain policy and
  attested evidence. In enforce mode that sends every generic call to a person.
