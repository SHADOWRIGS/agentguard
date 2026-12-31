/**
 * Marshall X SDK for TypeScript / Node agents.
 *
 * Every tool call goes through the runtime gateway before it runs:
 *   evaluate (POST /v1/evaluate) -> on ALLOW, burn the one-shot capability
 *   token (POST /v1/execute) -> only then run the tool.
 *
 * Fail closed: in "enforce" mode anything but a usable ALLOW throws
 * MarshallXBlocked, including a gateway that is down, slow, or answers
 * without a verdict. "shadow" mode records the verdict and never throws.
 * A server-side "observe" agent (enforced: false) behaves like shadow.
 *
 * No dependencies; uses the global fetch (Node >= 18). No keys are stored:
 * pass your gateway API key and, if you have a trusted collector, an
 * attestor that signs the arguments.
 */

export type Verdict =
  | "ALLOW" | "DENY" | "ESCALATE" | "STEER" | "CONFIRM" | "REQUIRE_MORE_EVIDENCE"
  | "NO_VERDICT" | "EXECUTE_REFUSED";

export interface CapabilityToken {
  token_id: string;
  action: string;
  args_hash: string;
  expires_at: number;
  signature: string;
  subject?: string;
}

export interface Decision {
  case_id: string;
  verdict: Verdict;
  matched_rule?: string;
  enforced?: boolean;
  guidance?: string;
  capability_token?: CapabilityToken | null;
  signature_b64?: string;
  public_key_b64?: string;
  key_id?: string;
  execution?: unknown;
  error?: string;
  [k: string]: unknown;
}

export interface MarshallXOptions {
  gatewayUrl: string;
  apiKey?: string;
  tenantId?: string;
  mode?: "enforce" | "shadow";
  timeoutMs?: number;
  /** Returns the collector's HMAC over the args (only for a trusted collector). */
  /** Collector attestation: v2 HMAC over tenant, agent, intent, args, ts and a single-use nonce. */
  attestor?: (args: Record<string, unknown>, ctx: { tenant_id: string; agent_id: string; intent: string }) => string | Promise<string>;
  fetchImpl?: typeof fetch;
  logger?: (msg: string) => void;
}

export class MarshallXBlocked extends Error {
  readonly intent: string;
  readonly decision: Decision;
  constructor(intent: string, decision: Decision) {
    super(`Marshall X blocked ${intent}: ${decision.verdict ?? "NO_VERDICT"} ${decision.matched_rule ?? decision.error ?? ""}`.trim());
    this.name = "MarshallXBlocked";
    this.intent = intent;
    this.decision = decision;
  }
}

const INTENT_RE = /^[a-z0-9_]+(\.[a-z0-9_]+){0,4}$/;

export class MarshallXClient {
  readonly gatewayUrl: string;
  readonly tenantId: string;
  readonly mode: "enforce" | "shadow";
  private readonly apiKey?: string;
  private readonly timeoutMs: number;
  private readonly attestor?: MarshallXOptions["attestor"];
  private readonly fetchImpl: typeof fetch;
  private readonly log: (msg: string) => void;

  constructor(opts: MarshallXOptions) {
    const url = new URL(opts.gatewayUrl);
    const local = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
    if (url.protocol !== "https:" && !(url.protocol === "http:" && local)) {
      throw new Error("gatewayUrl must be https:// (plain http only for localhost)");
    }
    if (url.username || url.password) throw new Error("gatewayUrl must not carry credentials");
    this.gatewayUrl = url.origin + url.pathname.replace(/\/+$/, "");
    this.apiKey = opts.apiKey;
    this.tenantId = opts.tenantId ?? "default";
    this.mode = opts.mode ?? "enforce";
    this.timeoutMs = opts.timeoutMs ?? 5000;
    this.attestor = opts.attestor;
    this.fetchImpl = opts.fetchImpl ?? fetch;
    this.log = opts.logger ?? ((m) => console.warn(m));
  }

  get shadow(): boolean {
    return this.mode === "shadow";
  }

  private async post(path: string, body: unknown): Promise<any> {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), this.timeoutMs);
    try {
      const headers: Record<string, string> = { "content-type": "application/json" };
      if (this.apiKey) headers["x-api-key"] = this.apiKey;
      const r = await this.fetchImpl(this.gatewayUrl + path, {
        method: "POST", headers, body: JSON.stringify(body), signal: ctrl.signal, redirect: "error",
      });
      if (!r.ok) throw new Error(`gateway HTTP ${r.status}`);
      return await r.json();
    } finally {
      clearTimeout(timer);
    }
  }

  async evaluate(agentId: string, intent: string, args: Record<string, unknown>, extra: Record<string, unknown> = {}): Promise<Decision> {
    const body: Record<string, unknown> = {
      tenant_id: this.tenantId, agent_id: agentId, intent, args, mode: this.mode, ...extra,
    };
    if (this.attestor && body.evidence_attestation === undefined) {
      body.evidence_attestation = await this.attestor(args, { tenant_id: this.tenantId, agent_id: agentId, intent });
    }
    const data = await this.post("/v1/evaluate", body);
    if (!data || typeof data !== "object" || typeof data.verdict !== "string") {
      throw new Error("gateway answer has no verdict");
    }
    return data as Decision;
  }

  async execute(decision: Decision, agentId: string, intent: string, args: Record<string, unknown>): Promise<unknown> {
    const token = decision.capability_token;
    if (!token) throw new Error("no capability token");
    return this.post("/v1/execute", {
      ...token, case_id: decision.case_id, agent_id: agentId, tenant_id: this.tenantId,
      action: token.action || intent, args,
    });
  }

  /** The one decision point. Throws MarshallXBlocked unless the call may run. */
  async authorize(agentId: string, intent: string, args: Record<string, unknown>): Promise<Decision> {
    let decision: Decision;
    try {
      if (!INTENT_RE.test(intent.trim().toLowerCase())) throw new Error("malformed intent");
      decision = await this.evaluate(agentId, intent, args);
    } catch (err) {
      decision = { case_id: "", verdict: "NO_VERDICT", error: `gateway_unavailable: ${(err as Error).message}` };
      if (this.shadow) {
        this.log(`[SHADOW] gateway unavailable for ${agentId}/${intent}: ${decision.error}`);
        return decision;
      }
      throw new MarshallXBlocked(intent, decision);
    }
    if (decision.enforced === false) {
      this.log(`[OBSERVE] ${intent} for ${agentId}: ${decision.verdict} ${decision.matched_rule ?? ""}`);
      return decision;
    }
    if (decision.verdict !== "ALLOW" || !decision.capability_token) {
      if (this.shadow) {
        this.log(`[SHADOW] would block ${intent} for ${agentId}: ${decision.verdict} ${decision.matched_rule ?? ""}`);
        return decision;
      }
      throw new MarshallXBlocked(intent, decision);
    }
    if (this.shadow) return decision; // shadow never executes through the gateway
    // Inline transformation: the token is bound to the gateway's masked arguments.
    const runArgs = (decision.transformed_args && typeof decision.transformed_args === "object")
      ? decision.transformed_args as Record<string, unknown> : args;
    try {
      decision.execution = await this.execute(decision, agentId, intent, runArgs);
    } catch (err) {
      throw new MarshallXBlocked(intent, { ...decision, verdict: "EXECUTE_REFUSED", error: String((err as Error).message).slice(0, 200) });
    }
    return decision;
  }

  /** Wrap a tool so it runs only after authorize(). Arguments are one object. */
  wrapTool<A extends Record<string, unknown>, R>(agentId: string, intent: string, fn: (args: A) => R | Promise<R>): (args: A) => Promise<R> {
    return async (args: A) => {
      if (args === null || typeof args !== "object" || Array.isArray(args)) {
        throw new TypeError("governed tools take one object of named arguments");
      }
      const d = await this.authorize(agentId, intent, args);
      const t = d.verdict === "ALLOW" && d.enforced !== false && d.transformed_args && typeof d.transformed_args === "object"
        ? d.transformed_args as A : args;
      return await fn(t);
    };
  }
}

/** OpenAI-style tool calls: returns one result per call, blocked ones as an error string. */
export async function handleOpenAIToolCalls(
  client: MarshallXClient,
  agentId: string,
  toolCalls: Array<{ id: string; function: { name: string; arguments: string } }>,
  tools: Record<string, (args: Record<string, unknown>) => unknown>,
): Promise<Array<{ tool_call_id: string; role: "tool"; content: string }>> {
  const out = [];
  for (const call of toolCalls) {
    let content: string;
    try {
      const fn = tools[call.function.name];
      if (!fn) throw new Error("unknown tool");
      const args = JSON.parse(call.function.arguments || "{}");
      await client.authorize(agentId, call.function.name, args);
      content = JSON.stringify(await fn(args));
    } catch (err) {
      const d = err instanceof MarshallXBlocked ? err.decision : undefined;
      content = JSON.stringify({ error: "blocked_by_marshall_x", verdict: d?.verdict ?? "NO_VERDICT",
        rule: d?.matched_rule ?? (err as Error).message });
    }
    out.push({ tool_call_id: call.id, role: "tool" as const, content });
  }
  return out;
}
