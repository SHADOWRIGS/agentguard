// Unit tests against a stub gateway; the end-to-end run against the real
// Python gateway is tests/test_ts_sdk.py (it sets MARSHALL_X_E2E_URL).
import { test } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { MarshallXClient, MarshallXBlocked, handleOpenAIToolCalls } from "../dist/index.js";

function stub(handler) {
  return new Promise((resolve) => {
    const srv = http.createServer(async (req, res) => {
      let body = "";
      for await (const c of req) body += c;
      const out = await handler(req.url, JSON.parse(body || "{}"), req);
      const http = typeof out.status === "number" ? out.status : 200;
      res.writeHead(http, { "content-type": "application/json" });
      res.end(JSON.stringify(typeof out.status === "number" ? out.body : out));
    });
    srv.listen(0, "127.0.0.1", () => { srv.unref(); resolve(srv); });
  });
}
const url = (s) => `http://127.0.0.1:${s.address().port}`;
const TOKEN = { token_id: "t", action: "payment.transfer", args_hash: "h", expires_at: 9e9, signature: "s" };

test("rejects plain http to a remote host and credentials in the URL", () => {
  assert.throws(() => new MarshallXClient({ gatewayUrl: "http://gw.example.com" }));
  assert.throws(() => new MarshallXClient({ gatewayUrl: "https://u:p@gw.example.com" }));
  new MarshallXClient({ gatewayUrl: "https://gw.example.com" });
});

test("ALLOW burns the token, then the tool runs", async () => {
  const calls = [];
  const s = await stub((path, body) => {
    calls.push([path, body]);
    return path === "/v1/evaluate" ? { case_id: "c1", verdict: "ALLOW", capability_token: TOKEN } : { status: "OK" };
  });
  const c = new MarshallXClient({ gatewayUrl: url(s), apiKey: "k" });
  let ran = false;
  const tool = c.wrapTool("bot", "payment.transfer", async (a) => { ran = true; return a.amount; });
  assert.equal(await tool({ amount: 5 }), 5);
  assert.ok(ran);
  assert.deepEqual(calls.map((x) => x[0]), ["/v1/evaluate", "/v1/execute"]);
  assert.equal(calls[1][1].token_id, "t");
  s.close();
});

test("enforce: DENY, missing token, garbage, HTTP error and timeout all block", async () => {
  for (const answer of [
    { case_id: "c", verdict: "DENY", matched_rule: "D1" },
    { case_id: "c", verdict: "ALLOW" },
    { nope: true },
    { status: 500, body: { verdict: "ALLOW" } },
  ]) {
    const s = await stub(() => answer);
    const c = new MarshallXClient({ gatewayUrl: url(s) });
    let ran = false;
    await assert.rejects(c.wrapTool("bot", "x.y", () => { ran = true; })({}), MarshallXBlocked);
    assert.equal(ran, false);
    s.close();
  }
  const slow = await stub(() => new Promise((r) => setTimeout(() => r({ verdict: "ALLOW" }), 500)));
  const c = new MarshallXClient({ gatewayUrl: url(slow), timeoutMs: 50 });
  await assert.rejects(c.authorize("bot", "x.y", {}), MarshallXBlocked);
  slow.close();
  const down = new MarshallXClient({ gatewayUrl: "http://127.0.0.1:9" });
  await assert.rejects(down.authorize("bot", "x.y", {}), MarshallXBlocked);
});

test("shadow and observe never block and never execute", async () => {
  const paths = [];
  const s = await stub((p) => { paths.push(p); return { case_id: "c", verdict: "DENY" }; });
  const c = new MarshallXClient({ gatewayUrl: url(s), mode: "shadow", logger: () => {} });
  assert.equal(await c.wrapTool("bot", "x.y", () => 1)({}), 1);
  const o = await stub((p) => { paths.push(p); return { case_id: "c", verdict: "ALLOW", enforced: false, capability_token: TOKEN }; });
  const e = new MarshallXClient({ gatewayUrl: url(o), logger: () => {} });
  assert.equal(await e.wrapTool("bot", "x.y", () => 2)({}), 2);
  assert.ok(!paths.includes("/v1/execute"));
  s.close(); o.close();
});

test("execute refused -> EXECUTE_REFUSED", async () => {
  const s = await stub((p) => p === "/v1/evaluate" ? { case_id: "c", verdict: "ALLOW", capability_token: TOKEN } : { status: 409, body: {} });
  const c = new MarshallXClient({ gatewayUrl: url(s) });
  await assert.rejects(c.authorize("bot", "x.y", {}), (e) => e.decision.verdict === "EXECUTE_REFUSED");
  s.close();
});

test("positional / non-object arguments are refused", async () => {
  const c = new MarshallXClient({ gatewayUrl: "https://gw.example.com" });
  await assert.rejects(c.wrapTool("bot", "x.y", () => 1)([1, 2]), TypeError);
});

test("OpenAI tool calls", async () => {
  const s = await stub((p, b) => b.intent === "get_weather"
    ? (p === "/v1/evaluate" ? { case_id: "c", verdict: "ALLOW", capability_token: TOKEN } : {})
    : { case_id: "c", verdict: "DENY", matched_rule: "D9" });
  const c = new MarshallXClient({ gatewayUrl: url(s) });
  const out = await handleOpenAIToolCalls(c, "bot", [
    { id: "1", function: { name: "get_weather", arguments: '{"city":"Riga"}' } },
    { id: "2", function: { name: "wire_money", arguments: '{"amount":1}' } },
  ], { get_weather: (a) => ({ t: 3, city: a.city }), wire_money: () => "sent" });
  assert.deepEqual(JSON.parse(out[0].content), { t: 3, city: "Riga" });
  assert.equal(JSON.parse(out[1].content).verdict, "DENY");
  s.close();
});

test("end-to-end against the real gateway", { skip: !process.env.MARSHALL_X_E2E_URL }, async () => {
  const safe = JSON.parse(process.env.MARSHALL_X_E2E_SAFE);
  const c = new MarshallXClient({ gatewayUrl: process.env.MARSHALL_X_E2E_URL, apiKey: process.env.MARSHALL_X_E2E_KEY,
    attestor: (args) => JSON.stringify(args) === JSON.stringify(safe.args) ? safe.attestation : "" });
  const d = await c.authorize("ts-bot", "payment.transfer", safe.args);
  assert.equal(d.verdict, "ALLOW");
  assert.ok(d.execution);
  await assert.rejects(c.authorize("ts-bot", "payment.transfer", { payment_ctx: { amount: 1, iban_homoglyph: true } }), MarshallXBlocked);
});
