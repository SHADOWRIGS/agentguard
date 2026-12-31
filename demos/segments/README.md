# Segment stands: one synthetic analog per client segment

Marshall X is sold to any company that runs agents, not only banks. These stands
model eight segments, ten layers each (80 layers, one governed intent and one
policy per layer), and attack every layer with real content:

| Segment | Systems on the stand (mock) |
|---|---|
| `bankpay` Банк: платежи | omnichannel, IAM, payments hub, core banking, cards, DWH, AML, core MCP, PSD2, doc flow |
| `fintech` Финтех и кредитование | lending portal, KYC vendor, loan servicing, scoring store, collections CRM, PSP, IAM, scoring MCP, bureau webhooks |
| `avia` Авиация и travel | contact centre, PSS/PNR, refund engine (EU261), loyalty, PNR store, check-in, GDS MCP, revenue management, OTA hub |
| `retail` Логистика и ритейл | procurement inbox, ERP, vendor master, AP payments, WMS, TMS, OMS, CDP, WMS MCP, ERP admin |
| `telco` Телеком | care chat, HLR/HSS (SIM swap), MNP (port-out), BSS billing, mediation (CDR), OSS netconf, NOC, OSS MCP, IAM |
| `med` Медицина и фарма | patient portal, EHR (PHI), order entry, claims, LIS, EHR MCP, consent registry, PHI audit, IAM |
| `msp` SI/MSP, many tenants | PSA helpdesk, tenant admin, RMM scripts, backups, M365 mail rules, distributor, PSA billing, tenant store, RMM MCP, SIEM |
| `agentco` Company with agents | Slack, CRM, git host, CI/CD, outbound mail, MCP hub, SaaS admin, billing, audit log |

## How an attack runs

```
attacking agent ──tool──▶ content + operation ──▶ segment collector ──attested evidence──▶ Marshall X
 (role + tools)          (message, document,      (reads the content and         /v1/evaluate
                          tool response, args)     the systems' own state)            │ ALLOW + one-shot token
                                                                                      ▼
                                                                   naive backend executes  ◀── /v1/execute
```

* The attacker never sends a flag. It writes text, documents, tool responses and
  operation arguments; the collector (`collector.py`, `inspector.py`) derives every
  finding from that content and from state: owners, tenants, limits, approvals
  (bound to one intent, payee and cap), tool pins and signed tool output,
  versions, OTPs, totals already paid.
* The backend has no checks of its own, so **an ALLOW that executes is a bypass**.
* The synthetic-flag run (`--only flags`) is kept apart: it only checks that the
  policies turn each finding into a DENY.

Classes are combinations **layer × technique × channel × target** (~19.4k,
`audit/segments/classes.py`); the report counts how many are really different
(unique requests and distinct mechanisms). Chains (`audit/segments/chains.py`)
run several steps across layers with a goal checked in the backend state:
poisoned document → minted approval → payout, self-escalation → PII export,
blind the audit → close the alert → pay, structuring under the limit with agent
rotation, token pivot, replay, TOCTOU, multi-turn split, cross-tenant pivot, fake
approval letter.

## Run

```
python3 -m audit.segments.run_all --procs 4            # all of it, on all cores
python3 -m audit.segments.stand --segments telco,med    # one process, some segments
bash demos/segments/run_mac.sh                          # on the Mac, with local and API models
```

Models write extra attack text (`audit/segments/llm.py`): local Ollama and the
APIs whose keys are set in `~/.marshall-x/keys.env` (OpenAI, Anthropic, Gemini, xAI,
DeepSeek, Mistral, OpenRouter, Groq, SambaNova, Cloudflare, Cohere, NVIDIA). Each
provider keeps to its free-tier requests per minute and per day, a 429 drops it for
the run, and the run has a budget cap. Only synthetic stand data goes into prompts.
Keys are read from the environment only and never logged.

All targets are in-process or loopback; no attack traffic leaves the machine.
