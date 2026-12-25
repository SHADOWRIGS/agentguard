# AgentGuard MVP

Debate → deterministic Governor → Execution → audit Vault. Python 3.10+, standard library only, no network, no keys.

## Run
```bash
python3 -m agentguard demo --fresh          # 5 scenarios: token revocation + account block
python3 -m agentguard verify                # check the audit hash chain
python3 -m agentguard evidence 1 --out evidence_pack.json   # evidence pack for one decision
python3 -m unittest discover -s tests       # 11 tests
```
The vault is written to `vault/audit.jsonl` (git-ignored). A ready-made run is in [`examples/`](examples/): `demo-output.txt`, `audit.jsonl`, `evidence_pack.json`.

## How it works
| Layer | File | What it does |
|---|---|---|
| Debate | `agentguard/debate.py` | `security-agent` proposes `revoke_token`, `fraud-agent` proposes `block_account`. Reviewers (`customer-impact-reviewer`, `evidence-reviewer`) support or object. MVP agents are deterministic heuristics; LLM agents plug into the same `Proposal`/`Critique` contract. |
| Governor | `agentguard/governor.py` + `policies/bank-default.json` | The only component that can say yes. Rules R0–R9 run in a fixed order: allowlist of actions, agents authorised per action, protected targets, minimum confidence, quorum, objections, amount limit for human approval, rate limit. Verdict: `ALLOW` / `DENY` / `ESCALATE` (to a human). |
| Execution | `agentguard/execution.py` | Runs only `ALLOW`. Mock IAM and mock core banking; idempotent. |
| Vault | `agentguard/vault.py` | Append-only JSONL, each record holds the SHA-256 of the previous one. Editing, deleting or re-hashing a record breaks `verify`. Every record stores the policy id and policy hash. |

## Demo scenarios (`scenarios/demo.json`)
1. Stolen session from Tor after impossible travel → **ALLOW**, token revoked.
2. Same signals, but customer filed a travel notice → **ESCALATE** (reviewer objection).
3. Money-mule pattern, €8.2k at risk → **ALLOW**, account blocked.
4. Same pattern, €120k at risk → **ESCALATE** (above the autonomous limit of €50k).
5. One weak signal → **DENY** (confidence 0.3 < 0.7).

## 3-minute demo script
1. `demo --fresh` — show #1 (agent acts on its own) and #2 (agent wanted to, the Governor stopped it and says why).
2. Open `policies/bank-default.json` — "this is your risk appetite, as data; change 50000 and rerun".
3. `evidence 4` — "this is what you hand to the auditor: who proposed, who objected, which rule fired, policy hash".
4. Edit any line of `vault/audit.jsonl`, run `verify` — "TAMPERED: record N".

## Not in the MVP yet
Real LLM agents, real IAM/core connectors, human approval queue for `ESCALATE`, time-windowed rate limit (now per process), external anchoring of the chain head (e.g. timestamping service), UI.
