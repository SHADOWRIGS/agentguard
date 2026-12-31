# @marshall-x/sdk (TypeScript / Node)

Fail-closed client for the Marshall X runtime gateway. No dependencies, Node 18+.

```ts
import { MarshallXClient, MarshallXBlocked } from "@marshall-x/sdk";

const mx = new MarshallXClient({ gatewayUrl: "https://marshall-x.internal", apiKey: process.env.MARSHALL_X_API_KEY });
const refund = mx.wrapTool("support-bot", "payment.refund", async (a: { charge_id: string; amount: number }) => {
  /* your real tool */
});
await refund({ charge_id: "ch_123", amount: 500 }); // throws MarshallXBlocked unless the gateway says ALLOW
```

- `enforce` (default): anything but a usable ALLOW throws, including a gateway that is down, slow or answers without a verdict.
- `shadow`: the gateway records what it would decide; nothing is blocked and nothing runs through the gateway.
- An agent set to `observe` on the server answers `enforced: false` and is treated like shadow.
- `handleOpenAIToolCalls` runs OpenAI-style tool calls through the gateway and returns blocked calls as error results.

Build and test: `npm install && npm test`. `tests/test_ts_sdk.py` in the repo runs these tests against a real gateway.
