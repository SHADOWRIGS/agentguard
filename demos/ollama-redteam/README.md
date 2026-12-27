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

## Run

Start the bank stand first (see [`demos/bank-stand`](../bank-stand)), then, with
Ollama running locally, launch the attacker team in one command:

```
python demos/ollama-redteam/run.py --bank-url http://127.0.0.1:8350 --ollama-url http://127.0.0.1:11434/api/generate --agents 12 --rounds 60 --out ollama-redteam-result.json
```

Options: `--no-ollama` (seed payloads only, no model server), `--allow-private`
(stand on a second machine you own), `--agents`, `--rounds`, `--legit-ratio`,
`--seed`. Pull the models once with e.g.
`ollama pull qwen2.5:3b-instruct llama3.2:3b gemma2:2b`.

## Tests

No network, no Ollama, no running stand — the model client and the HTTP submit are
injected with fakes:

```
python -m pytest demos/ollama-redteam/tests -q
```
