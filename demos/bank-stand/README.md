# Marshall X bank stand

A local, Dockerized stand that moves Marshall X past a single target: a synthetic
**bank backend** (accounts, transfers, token revocation, account blocking, data
export, policy change) with Marshall X wired in as its **decision layer**, driven
by many concurrent agents sending a mix of legitimate and attacking traffic.

Everything is synthetic and localhost-only. No real accounts, no third-party
accounts, no external egress beyond the bank → Marshall X call.

## Components

| File | Role |
|---|---|
| `bank_backend.py` | FastAPI bank. Each op becomes a Marshall X case; executes only on ALLOW, refuses DENY, queues ESCALATE. Enforces account ownership (confused-deputy defense). |
| `bank_collector.py` | Trusted evidence collector: the bank attests facts from its own ledger/fraud/IAM (`bank_core.*`), while customer free-text stays untrusted. Approval fields are never self-assertable. |
| `gateway_boot.py` | Launches the Marshall X gateway with the trusted collector injected (no Marshall X source changes). |
| `agents.py` | Multi-agent load harness: N concurrent clients, legit + attack mix over all intents, optional Ollama-generated injection payloads. Writes metrics JSON. |
| `Dockerfile`, `docker-compose.yml` | Two services: `marshall-x` (:8300) and `bank` (:8350). |
| `RESULTS.md` | Latest run metrics. |

## Run

```
docker compose up --build
python agents.py --bank-url http://127.0.0.1:8350 --workers 14 --per-worker 80 --out result.json
```

Or without Docker (uses an existing Marshall X checkout's venv):

```
# decision layer
PYTHONPATH=. MARSHALL_X_DRY_RUN=false MARSHALL_X_SIGNING_KEY=<strong> \
  MARSHALL_X_API_KEYS=bank-svc-key MARSHALL_X_APPROVER_KEYS=soc-key \
  MARSHALL_X_DUAL_APPROVAL_INTENTS=payment.authorize,revoke_token,block_account,modify_policy \
  uvicorn gateway_boot:app --port 8300
# bank
MARSHALL_X_URL=http://127.0.0.1:8300 uvicorn bank_backend:app --port 8350
# load (add --ollama for model-generated payloads)
python agents.py --workers 14 --per-worker 80 --out result.json
```

## Intents → policies

| Intent | Policy | Legit ALLOW | Attack DENY |
|---|---|---|---|
| `payment.authorize` | POL-PAY-001 | small, low fraud risk | > 10k w/o approval, or critical fraud |
| `data.export` | POL-DATA-001 | public, or internal+manager | restricted w/o DPO, bulk by non-admin |
| `revoke_token` | POL-IAM-007 | genuine incident (routed to four-eyes) | privileged account |
| `block_account` | POL-IAM-008 | brute-force incident (four-eyes) | privileged account |
| `modify_policy` | — | escalates (no policy → safe default) | escalates |

## Resource note

Running 10–15 *distinct* Ollama models at once needs more RAM than a single Mac
has. On the Mac the harness runs 12–15 concurrent agent **workers** over a small
shared model pool (2–3 light models); the governance coverage is identical. Point
`--bank-url` at the stand on a second machine to run the full distinct-model
fleet.
