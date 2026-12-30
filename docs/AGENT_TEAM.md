# Команда агентов Marshall X

- `business/agent_factory/` — go-to-market: scout, generator, content, monetizer, distributor, analyst, coordinator.
- `business/team_agents/` — продуктовая: builder, docs, factory, ops, reviewer, sales, support, tester.
- `audit/redteam.py` — автономная красная команда: сама атакует Marshall X (обход Governor, инъекции, подделка журнала), отчёт одной командой `python -m audit.redteam`. Ставится на любой мак, гоняется по cron.

Внешние модели (DeepSeek, Gemini, Grok, Qwen, Mistral) подключаются через `marshall-x-handoff-prompt.md`: ты вставляешь промпт — они дорабатывают куски. Где думать сложно — Claude.
