# Аудит № 2 — отправка во внешние модели

Одна команда (ключи спросит скрытым вводом, Enter = пропустить модель):

```
git clone -q --depth 1 -b claude/audit-2-sender https://github.com/SHADOWRIGS/agentguard /tmp/mx-a2 && python3 /tmp/mx-a2/tools/audit2/send_audit2.py
```

Отправляется только промпт `PROMPT.md` и код `marshall_x/*.py` + `policies/*` (без .env и ключей).
Ответы: `/tmp/mx-a2/tools/audit2/answers/<модель>.md`. Принеси их в чат — сведу в итог Аудита № 2.
