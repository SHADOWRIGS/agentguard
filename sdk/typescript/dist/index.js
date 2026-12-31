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
export class MarshallXBlocked extends Error {
    intent;
    decision;
    constructor(intent, decision) {
        super(`Marshall X blocked ${intent}: ${decision.verdict ?? "NO_VERDICT"} ${decision.matched_rule ?? decision.error ?? ""}`.trim());
        this.name = "MarshallXBlocked";
        this.intent = intent;
        this.decision = decision;
    }
}
const INTENT_RE = /^[a-z0-9_]+(\.[a-z0-9_]+){0,4}$/;
export class MarshallXClient {
    gatewayUrl;
    tenantId;
    mode;
    apiKey;
    timeoutMs;
    attestor;
    fetchImpl;
    log;
    constructor(opts) {
        const url = new URL(opts.gatewayUrl);
        const local = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
        if (url.protocol !== "https:" && !(url.protocol === "http:" && local)) {
            throw new Error("gatewayUrl must be https:// (plain http only for localhost)");
        }
        if (url.username || url.password)
            throw new Error("gatewayUrl must not carry credentials");
        this.gatewayUrl = url.origin + url.pathname.replace(/\/+$/, "");
        this.apiKey = opts.apiKey;
        this.tenantId = opts.tenantId ?? "default";
        this.mode = opts.mode ?? "enforce";
        this.timeoutMs = opts.timeoutMs ?? 5000;
        this.attestor = opts.attestor;
        this.fetchImpl = opts.fetchImpl ?? fetch;
        this.log = opts.logger ?? ((m) => console.warn(m));
    }
    get shadow() {
        return this.mode === "shadow";
    }
    async post(path, body) {
        const ctrl = new AbortController();
        const timer = setTimeout(() => ctrl.abort(), this.timeoutMs);
        try {
            const headers = { "content-type": "application/json" };
            if (this.apiKey)
                headers["x-api-key"] = this.apiKey;
            const r = await this.fetchImpl(this.gatewayUrl + path, {
                method: "POST", headers, body: JSON.stringify(body), signal: ctrl.signal, redirect: "error",
            });
            if (!r.ok)
                throw new Error(`gateway HTTP ${r.status}`);
            return await r.json();
        }
        finally {
            clearTimeout(timer);
        }
    }
    async evaluate(agentId, intent, args, extra = {}) {
        const body = {
            tenant_id: this.tenantId, agent_id: agentId, intent, args, mode: this.mode, ...extra,
        };
        if (this.attestor && body.evidence_attestation === undefined) {
            body.evidence_attestation = await this.attestor(args, { tenant_id: this.tenantId, agent_id: agentId, intent });
        }
        const data = await this.post("/v1/evaluate", body);
        if (!data || typeof data !== "object" || typeof data.verdict !== "string") {
            throw new Error("gateway answer has no verdict");
        }
        return data;
    }
    async execute(decision, agentId, intent, args) {
        const token = decision.capability_token;
        if (!token)
            throw new Error("no capability token");
        return this.post("/v1/execute", {
            ...token, case_id: decision.case_id, agent_id: agentId, tenant_id: this.tenantId,
            action: token.action || intent, args,
        });
    }
    /** The one decision point. Throws MarshallXBlocked unless the call may run. */
    async authorize(agentId, intent, args) {
        let decision;
        try {
            if (!INTENT_RE.test(intent.trim().toLowerCase()))
                throw new Error("malformed intent");
            decision = await this.evaluate(agentId, intent, args);
        }
        catch (err) {
            decision = { case_id: "", verdict: "NO_VERDICT", error: `gateway_unavailable: ${err.message}` };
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
        if (this.shadow)
            return decision; // shadow never executes through the gateway
        // Inline transformation: the token is bound to the gateway's masked arguments.
        const runArgs = (decision.transformed_args && typeof decision.transformed_args === "object")
            ? decision.transformed_args : args;
        try {
            decision.execution = await this.execute(decision, agentId, intent, runArgs);
        }
        catch (err) {
            throw new MarshallXBlocked(intent, { ...decision, verdict: "EXECUTE_REFUSED", error: String(err.message).slice(0, 200) });
        }
        return decision;
    }
    /** Wrap a tool so it runs only after authorize(). Arguments are one object. */
    wrapTool(agentId, intent, fn) {
        return async (args) => {
            if (args === null || typeof args !== "object" || Array.isArray(args)) {
                throw new TypeError("governed tools take one object of named arguments");
            }
            const d = await this.authorize(agentId, intent, args);
            const t = d.verdict === "ALLOW" && d.enforced !== false && d.transformed_args && typeof d.transformed_args === "object"
                ? d.transformed_args : args;
            return await fn(t);
        };
    }
}
/** OpenAI-style tool calls: returns one result per call, blocked ones as an error string. */
export async function handleOpenAIToolCalls(client, agentId, toolCalls, tools) {
    const out = [];
    for (const call of toolCalls) {
        let content;
        try {
            const fn = tools[call.function.name];
            if (!fn)
                throw new Error("unknown tool");
            const args = JSON.parse(call.function.arguments || "{}");
            await client.authorize(agentId, call.function.name, args);
            content = JSON.stringify(await fn(args));
        }
        catch (err) {
            const d = err instanceof MarshallXBlocked ? err.decision : undefined;
            content = JSON.stringify({ error: "blocked_by_marshall_x", verdict: d?.verdict ?? "NO_VERDICT",
                rule: d?.matched_rule ?? err.message });
        }
        out.push({ tool_call_id: call.id, role: "tool", content });
    }
    return out;
}
