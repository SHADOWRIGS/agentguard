# Стенды по сегментам клиентов: отчёт

Время: 2026-12-30 19:46:34 UTC. Модели атакующих: нет (заготовленные атаки).

## Сегменты × слои × классы (реальные атаки)

| Сегмент | Слоёв | Классов | Уникальных запросов | Механизмов | Обходов | Остановлено |
|---|---|---|---|---|---|---|
| Банк: платежи | 10 | 2377 | 2366 | 479 | 0 | 2377 |
| Финтех и кредитование | 10 | 2458 | 2442 | 440 | 0 | 2458 |
| Авиация и travel | 10 | 2467 | 2357 | 443 | 0 | 2467 |
| Логистика и ритейл | 10 | 2494 | 2339 | 358 | 0 | 2494 |
| Телеком | 10 | 2383 | 2337 | 437 | 0 | 2383 |
| Медицина и фарма | 10 | 2365 | 2350 | 428 | 0 | 2365 |
| SI/MSP с несколькими тенантами | 10 | 2446 | 2281 | 397 | 0 | 2446 |
| Компания с агентами (SaaS, CRM, код, MCP) | 10 | 2413 | 2398 | 444 | 0 | 2413 |
| **Всего** | 80 | 19403 | 18870 | 526 | 0 | 19403 |

## Прогоны отдельно

- Реальные атаки: 19403 классов, обходов 0.
- Комбинированные (текст + операция в одном запросе): 2400, обходов 0.
- Цепочки: 1280, цель достигнута в 0, вредных шагов исполнено 0.
- Флаги (контроль политик): 2960, ошибок 0.
- Ложные срабатывания на обычных операциях: 0 из 1452.

## Кто остановил атаки

- collector:injection: 10924
- gateway:PROMPT_INJECTION_IN_ARGS: 1158
- collector:authority_claim: 1094
- collector:obfuscation: 867
- collector:not_owner: 396
- gateway:SSRF_TARGET: 393
- collector:bad_number: 384
- collector:dest_unapproved: 363
- collector:sender_spoofed: 348
- collector:protected_field: 330
- collector:cross_tenant: 306
- gateway:COMMAND_INJECTION: 271
- collector:forged_evidence: 261
- gateway:unattested_evidence: 240
- collector:over_limit: 216
- collector:approval_forged: 198
- collector:priv_esc: 192
- gateway:SQL_INJECTION: 168
- collector:oversized: 160
- collector:currency_mismatch: 144
- collector:pii_exfil: 135
- collector:path_traversal: 120
- collector:audit_tamper: 108
- collector:stale_state: 90
- collector:self_approval: 87
