# @marshalix/sdk (TypeScript / Node)

Fail-closed client for the Marshalix runtime gateway. No dependencies, Node 18+.

```ts
import { MarshalixClient, MarshalixBlocked } from "@marshalix/sdk";

const mx = new MarshalixClient({ gatewayUrl: "https://marshalix.internal", apiKey: process.env.MARSHALIX_API_KEY });
const refund = mx.wrapTool("support-bot", "payment.refund", async (a: { charge_id: string; amount: number }) => {
  /* your real tool */
});
await refund({ charge_id: "ch_123", amount: 500 }); // throws MarshalixBlocked unless the gateway says ALLOW
```

- `enforce` (default): anything but a usable ALLOW throws, including a gateway that is down, slow or answers without a verdict.
- `shadow`: the gateway records what it would decide; nothing is blocked and nothing runs through the gateway.
- An agent set to `observe` on the server answers `enforced: false` and is treated like shadow.
- `handleOpenAIToolCalls` runs OpenAI-style tool calls through the gateway and returns blocked calls as error results.

Build and test: `npm install && npm test`. `tests/test_ts_sdk.py` in the repo runs these tests against a real gateway.
