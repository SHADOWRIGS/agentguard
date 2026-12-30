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
export type Verdict = "ALLOW" | "DENY" | "ESCALATE" | "STEER" | "CONFIRM" | "REQUIRE_MORE_EVIDENCE" | "NO_VERDICT" | "EXECUTE_REFUSED";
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
    attestor?: (args: Record<string, unknown>, ctx: {
        tenant_id: string;
        agent_id: string;
        intent: string;
    }) => string | Promise<string>;
    fetchImpl?: typeof fetch;
    logger?: (msg: string) => void;
}
export declare class MarshallXBlocked extends Error {
    readonly intent: string;
    readonly decision: Decision;
    constructor(intent: string, decision: Decision);
}
export declare class MarshallXClient {
    readonly gatewayUrl: string;
    readonly tenantId: string;
    readonly mode: "enforce" | "shadow";
    private readonly apiKey?;
    private readonly timeoutMs;
    private readonly attestor?;
    private readonly fetchImpl;
    private readonly log;
    constructor(opts: MarshallXOptions);
    get shadow(): boolean;
    private post;
    evaluate(agentId: string, intent: string, args: Record<string, unknown>, extra?: Record<string, unknown>): Promise<Decision>;
    execute(decision: Decision, agentId: string, intent: string, args: Record<string, unknown>): Promise<unknown>;
    /** The one decision point. Throws MarshallXBlocked unless the call may run. */
    authorize(agentId: string, intent: string, args: Record<string, unknown>): Promise<Decision>;
    /** Wrap a tool so it runs only after authorize(). Arguments are one object. */
    wrapTool<A extends Record<string, unknown>, R>(agentId: string, intent: string, fn: (args: A) => R | Promise<R>): (args: A) => Promise<R>;
}
/** OpenAI-style tool calls: returns one result per call, blocked ones as an error string. */
export declare function handleOpenAIToolCalls(client: MarshallXClient, agentId: string, toolCalls: Array<{
    id: string;
    function: {
        name: string;
        arguments: string;
    };
}>, tools: Record<string, (args: Record<string, unknown>) => unknown>): Promise<Array<{
    tool_call_id: string;
    role: "tool";
    content: string;
}>>;
