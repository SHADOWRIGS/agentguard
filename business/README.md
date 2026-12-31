# business/ — not part of the product

Everything here is company material kept next to the code for convenience. None
of it is imported by `marshall_x/`, none of it is copied into the Docker image
(`.dockerignore`), and none of it is covered by the product's test run.

| Path | What it is |
|---|---|
| `agent_factory/` | Go-to-market agents (scout, content, monetizer, …). Tests: `python -m pytest -q business/tests` |
| `team_agents/` | Internal development / support agents (moved from `marshall_x/agents/`) |
| `gtm/` | Monetization, offer, 7-day plan, roadmap, one-line description |
| `archive/` | Earlier source materials, landing drafts, fact-check (read it before reusing any old claim) |
| `archive/redteam/` | Historical attack logs and retest reports v7. Current attack runs: `tools/ci/stand_attacks.py` |

History is preserved: `git log --follow <file>` shows each file's earlier path.
