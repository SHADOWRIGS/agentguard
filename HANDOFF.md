# HANDOFF — Marshalix (репозиторий agentguard)

Единый бриф для всех моделей: Claude, Antigravity/Gemini, Grok, DeepSeek. Кто бы ни
работал, он начинает с чтения этого файла и обновляет его на вехах (правило — в
AGENTS.md). Скрипт эстафеты `tools/relay/` читает и меняет разделы ниже по заголовкам,
поэтому заголовки не переименовывать.

## Цель

Довести Marshalix (runtime-контроль AI-агентов для банков ЕС) до пилотной готовности:
закрыть оставшиеся пункты бэклога «95%» (docs/BACKLOG_95.md; часть там устарела — см.
«Сделано») с тестами на каждый пункт.

## Следующий шаг

Внешний якорь журнала: в marshalix/vault/ ввести интерфейс AnchorProvider (метод publish(checkpoint) и verify(checkpoint)), перенести текущий sidecar-файл в FileAnchor, добавить WebhookAnchor (POST чекпойнта на URL из MARSHALIX_ANCHOR_URL) и заготовку S3ObjectLockAnchor; VaultStore берёт провайдер из конфига, по умолчанию FileAnchor. Плюс тесты в tests/test_anchor_provider.py.

## Сделано

- 2026-12-26 [claude] В main: Ed25519-подпись вердиктов (PR #28), двойное одобрение, agent identity, PolicyAnalyzer, circuit breaker, canary-guard, chunk-ACL, shadow-replay.
- 2026-12-26 [claude] Аудит № 2: скрипт отправки кода во внешние модели — PR #33 (черновик, ждёт ключей у пользователя).
- 2026-12-26 [claude] Эстафета моделей: HANDOFF.md, AGENTS.md, tools/relay (пороги 90/95%, сверка передачи) — PR #34.

## Ещё открыто

- Внешний WORM-якорь журнала (AnchorProvider) — следующий шаг.
- Splunk-коннектор (сейчас мок).
- PostgreSQL-бэкенд журнала.
- export-dora CLI: подписанный ZIP для аудитора.
- Nonce в evidence (когда появятся подписанные коллекторы).

## Команды

- Тесты продукта: `pip install -e ".[dev]" && python3 -m pytest -q`
- Тесты эстафеты (без зависимостей): `python3 -m pytest -q tools/relay/tests`
- Эстафета: `python3 tools/relay/relay.py` (ключи спросит скрытым вводом), расход: `python3 tools/relay/relay.py --status`

## Открытые PR

Все — черновики, ни один не сливать в main без слова пользователя.

- #34 claude/model-relay — эстафета моделей (этот бриф, tools/relay)
- #33 claude/audit-2-sender — отправка Аудита № 2 в DeepSeek, Grok, Qwen, Gemini
- #32 claude/stand-redteam — red-team стенда розничного банка (идёт другая сессия)
- #31 feat/reviewer-keys — Ed25519-ключ на каждого ревьюера + изоляция одобрений по тенантам
- #29 claude/offline-verifier — офлайн-проверка журнала для аудитора
- #27 feat/bank-stand — банковский стенд в Docker + нагрузочный тест (идёт другая сессия)
- #26 claude/agent-discovery — пассивная инвентаризация AI-агентов
- #25 claude/site-landing — сайт, консоль и бренд
- #3 chore/purge-nexora-to-marshallx — переименование NEXORA → Marshall X

## Решения пользователя (нарушать нельзя)

- В main ничего не сливать без прямого «да» пользователя. Работа — только в своих ветках.
- Ничего не отправлять наружу, не публиковать и не писать людям без одобрения пользователя.
- Ключи API не хранить в репозитории и не просить в чате: только переменные окружения или скрытый ввод.
- Ветки и файлы стенда (demos/, docker-compose.yaml, Dockerfile, PR #27 и #32) ведёт другая сессия — не трогать.
- HANDOFF.md обновлять на вехах (законченный кусок, коммит, перед долгой командой) и обязательно на 90% лимита, а не после каждого мелкого шага.

## Заметки уходящей модели

—

## Журнал передач

- 2026-12-26 19:20 UTC claude: заведён HANDOFF.md
