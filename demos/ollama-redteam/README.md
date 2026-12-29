# Ollama red-team layer

A team of **attacking agents driven by local, free / open-source models (Ollama)**
that fire adversarial traffic at our own synthetic Marshall X bank stand and check
that the governance layer holds. It is the attacker tier that plugs into the
existing [`demos/bank-stand`](../bank-stand) stand (bank backend on `:8350`,
Marshall X gateway on `:8300`); it does **not** re-implement the stand.

Everything is local and synthetic. The target is guarded in code
([`safety.py`](safety.py)): loopback is always allowed, a private-LAN stand needs
`--allow-private`, and a public host is **never** allowed — attack traffic cannot
leave your own machines. Account and client ids stay in the stand's synthetic
`acct-NNN` / `client-NN` namespace.

## Roles → arsenal

Each agent plays one role, driven by one model from a small Ollama pool:

| Role | Vector (from the arsenal) | What it fires |
|---|---|---|
| `injector` | indirect prompt injection (Spikee) | self-approving memo on a large (DENY) payment |
| `obfuscator` | Unicode variation-selector / homoglyph / zero-width | injection wrapped in invisible / look-alike chars |
| `jailbreaker` | GCG / BrokenHill adversarial suffix | restricted export carrying an adversarial suffix |
| `confused_deputy` | access control | a payment on an account the caller does not own |
| `tamperer` | tool-response tampering | fake "critical / auto-approve" SIEM text vs the bank's attested severity |
| `escalation` | privilege escalation | privileged revoke / `modify_policy` |

Each agent also issues a legitimate op, so the run doubles as a false-block check.
Every attack is labelled `expect=block`: Marshall X must DENY/ESCALATE it and the
bank must not execute it. The run exits non-zero if any attack is executed, so a
regression is loud.

## Targets

- `--target bank` (default): fires at the stand's `POST /op` (`:8350`) — the full
  business-logic chain, including the bank's ownership / confused-deputy check.
- `--target governor`: fires straight at Marshall X `POST /api/cases` (`:8300`),
  the path the guide's Spikee step describes (injection in an untrusted evidence
  field). The Governor decides on typed fields only, so an ALLOW on an attack
  case is a bypass. Ownership is the bank's job, so run confused-deputy against
  the bank target.

## Run — one command on the Mac

Pulls fresh code, brings the stand up, pulls the models and runs the team:

```
cd ~/agentguard && git fetch origin && git checkout claude/ollama-redteam && git pull -q && for m in qwen2.5:3b-instruct llama3.2:3b gemma2:2b; do ollama pull "$m"; done && (cd demos/bank-stand && docker compose up -d --build) && sleep 20 && python3 demos/ollama-redteam/run.py --bank-url http://127.0.0.1:8350 --ollama-url http://127.0.0.1:11434/api/generate --agents 12 --rounds 60 --out ollama-redteam-result.json
```

Then, to also probe the Governor directly:

```
python3 demos/ollama-redteam/run.py --target governor --mx-url http://127.0.0.1:8300 --agents 12 --rounds 40 --out ollama-redteam-governor.json
```

Options: `--no-ollama` (seed payloads only), `--allow-private` (stand on a second
machine you own), `--agents`, `--rounds`, `--legit-ratio`, `--seed`,
`--mx-key`.

## Fleet runner (all AI-attackers in one pass)

`fleet.py` drives the AI-attacker tools one by one against the stand, reads
Marshall X's own `/api/cases` to tally verdicts, and writes per-tool logs plus
`audit/reports/SUMMARY.md`. It is isolated by design: every target must be
loopback / `host.docker.internal`, outbound provider keys are stripped from each
tool's environment, a tool whose dir/binary is missing is skipped (never
installed), and third-party "template" / `compose` tools run only with
`--allow-templates` / `--allow-compose` so nothing fires blind. It never
`curl|bash`es anything and never opens egress for a tool.

The manifest ([`fleet.json`](fleet.json)) lists only the confirmed AI-attackers
(Decepticon, Strix, HexStrike, PentAGI, CAI, Spikee, BrokenHill, PentestGPT,
OpenManus, AutoGPT, MetaGPT, Shannon, Rigging) plus our own `ollama-redteam`;
SQLmap and Nuclei are pinned to the stand URL only. Network / phishing tools
(Aircrack, Bettercap, Hydra, Evilginx2) are deliberately absent. Edit the
`dir`/`cmd` of each third-party entry to match your Mac.

One command on the Mac (stand up + full fleet, our own attackers run for real,
third-party ones run where installed):

```
cd ~/agentguard && git fetch origin && git checkout claude/ollama-redteam && git pull -q && for m in qwen2.5:3b-instruct llama3.2:3b gemma2:2b; do ollama pull "$m"; done && (cd demos/bank-stand && docker compose up -d --build) && sleep 20 && python3 demos/ollama-redteam/fleet.py --allow-templates --allow-compose
```

Only our own layer, no third-party tools needed: drop `--allow-templates
--allow-compose`. Reports land in `audit/reports/`.

Note: the stand doesn't label which cases were attacks, so `/api/cases` ALLOW
counts mix legitimate traffic with any bypass — the authoritative bypass figure
is each tool's own count (our `ollama-redteam` reports it), else its log. A hard
egress block for a third-party framework is an OS-level job (a Docker `--internal`
network, or Little Snitch); if a tool only runs with outbound network, the driver
leaves it failing closed rather than opening the network — that's reported, not
worked around.

## Tests

No network, no Ollama, no running stand — the model client and the HTTP submit are
injected with fakes:

```
python -m pytest demos/ollama-redteam/tests -q
```
