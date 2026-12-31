# HANDOFF — Marshall X (репозиторий marshall-x)

Единый бриф для всех моделей: Claude, Antigravity/Gemini, Grok, DeepSeek. Кто бы ни
работал, он начинает с чтения этого файла и обновляет его на вехах (правило — в
AGENTS.md). Скрипт эстафеты `tools/relay/` читает и меняет разделы ниже по заголовкам,
поэтому заголовки не переименовывать.

**Начинай с [`docs/MASTER_PLAN.md`](docs/MASTER_PLAN.md)**: решения владельца, статусы всех задач, 11 конкурентов, что дальше.

## Цель

Довести Marshall X (runtime-контроль AI-агентов для банков ЕС) до пилотной готовности:
закрыть оставшиеся пункты бэклога «95%» (docs/BACKLOG_95.md; часть там устарела — см.
«Сделано») с тестами на каждый пункт.

## Следующий шаг

PR #55 (claude/marshall-x-7-layers) ждёт слова пользователя на слияние в main. После слияния: прогнать release.yml на теге (cosign keyless + SBOM), проверить живой RFC 3161 TSA и S3 Object Lock, замерить TransformersDetector на локальной модели, когда её можно будет скачать.

## Сделано

- 2026-12-28 [claude] Аудиты 28.12: закрыты SEC-01…SEC-09 с регрессионными тестами (боевой режим, checkpoint fail-closed, гонка одобрений, изоляция LLM от вердикта, подпись ревьюера на его устройстве, Okta, ранги вердиктов в guards, NaN/отрицательные суммы, полный экспорт). Non-root Dockerfile, .dockerignore, честный README, бизнес-материалы вынесены в business/. Ветка claude/audit-fixes.

- 2026-12-26 [claude] В main: Ed25519-подпись вердиктов (PR #28), двойное одобрение, agent identity, PolicyAnalyzer, circuit breaker, canary-guard, chunk-ACL, shadow-replay.
- 2026-12-26 [claude] Аудит № 2: скрипт отправки кода во внешние модели — PR #33 (черновик, ждёт ключей у пользователя).
- 2026-12-26 [claude] Эстафета моделей: HANDOFF.md, AGENTS.md, tools/relay (пороги 90/95%, сверка передачи) — PR #34, слит в main по слову пользователя.
- 2026-12-26 [claude] Модули «Берём» из разбора идей внешних ИИ (№9): коррелятор находок discovery (код + сеть + endpoint) — PR #38; Agent Card — PR #39; свой файл сигнатур — PR #40. verify_offline уже в main (#29). Режимы вмешательства STEER/CONFIRM на уровне правил — PR #44, сведены с режимом политики из #41. Все слиты в main по слову пользователя; библиотека промптов — PR #45.
- 2026-12-29 [claude] Единый runtime gateway (marshall_x/gateway/runtime_app.py) + 20 политик слоёв POL-L01..L20 + стенд 20×20 (audit/stand_20x20.py): 400 атак → 400 DENY, 41 контроль ок, повтор токена отбит; ALLOW только на заверенных уликах (MARSHALL_X_COLLECTOR_KEY). Ветка claude/runtime-gateway-400, PR черновиком.
- 2026-12-29 [claude] PR #53 вобрал PR #54 и детальный стенд audit/stand_detailed.py: приёмы обхода на всех 400 классах, 2102 обхода найдено и закрыто (коллизия ключей, регистр intent, инъекция в текстовых полях, "false" строкой, чужой токен, IBAN/SSRF/cmd/SQL, ротация agent_id). После: 3702 проверки, 0 обходов. Отчёт docs/archive/STAND_REPORT_2026-12-29.md.
- 2026-12-30 [claude] Стенды по сегментам клиентов (demos/segments, audit/segments, policies/segments): 8 сегментов × 10 слоёв, 80 политик, 19 403 класса атак с реальным контентом (флаги ставит коллектор), 2400 комбинированных, 1280 цепочек. Раунд 1: 2826 обходов + 8 цепочек; финал: 0 обходов, 0 ложных из 1452. На ни на чём не настроенных формулировках текстовый детектор ловит 3 из 20 (audit/segments/heldout.py). Отчёт docs/archive/segments/REPORT_2026-12-30.md. Ветка claude/segment-stands.

- 2026-12-30 [claude] PR #55 claude/marshall-x-7-layers (черновик): 7 слоёв модулей пользователя — middleware (LangChain/LangGraph, LlamaIndex, CrewAI, AutoGen, OpenAI/Anthropic, n8n/Copilot/Agentforce), Shadow Scan, Okta без DNS rebinding, SIEM, PII + crypto-shredding, key_id, 53 политики + редактор и версии, детекторы, Merkle и якоря, Postgres/Redis, evidence pack, мультитенантность, WebAuthn, адаптеры Stripe/Adyen/ERP, режимы агентов + kill-switch + JIT, каталог MCP, cost/value, экспорт Cedar/Rego (0 расхождений с настоящими OPA и Cedar), TS SDK, /metrics, Helm, SBOM, cosign, guardian, inline-маскирование. 928 тестов; стенды 0 обходов. Документы: docs/CAPABILITY_MAP.md, COMPLIANCE_MAP.md, THREAT_MODEL.md, OFFLINE_INSTALL.md, WHAT_IT_DOES.md, SCORECARD.md.
- 2026-12-30 [claude] Ветка claude/agent-pack-shadow поверх PR #55: агентский пакет из трёх политик (POL-AGT-PIN, POL-AGT-EGRESS, POL-AGT-RATE) в runtime-шлюзе для любых инструментов, отпечаток схемы инструмента в middleware, теневой режим для n8n и шаблон воркфлоу (проверен в настоящем n8n 2.50), блок в настоящем LangGraph не обрывает граф, 48-часовое окно Shadow Scan с отчётом и предложенным пакетом. docs/SHADOW_PILOT.md.

- 2026-12-31 [claude] Внешний аудит среза (4 замечания). F1 (роль-гейт kill-switch) и F4 (durable idempotency + типизация signing_key) уже закрыты на main другими сессиями — проверено по коду. Закрыты F2 и F3, коммит 0f3e888, ветка claude/audit-resolve-snapshot, черновой PR #62. F2: approvals.resolve() судит одобрение по policy_snapshot из DECISION (как _replay), а не по живому YAML-реестру; повторная проверка deny/steer — против снапшота И против живой политики, если её ужесточили (fail-closed); policy_version берётся из снапшота. F3: DECISION фиксирует runtime_dry_run/runtime_allow_untrusted; _replay воспроизводит вердикт в режиме момента решения (откат к текущему для старых записей) и выставляет флаг runtime_mode_mismatch. Негативные тесты сначала падают: tests/test_approval_policy_snapshot.py, tests/test_replay_runtime_mode.py. Полный pytest -q: 1645 passed, 10 skipped (база 9548450 — 1641/10, +4). ruff по 4 файлам чисто. По правилу v1 §5 диффы должна перепроверить другая сессия.

## Ещё открыто

- Живые проверки вне песочницы: TSA (RFC 3161), S3 Object Lock, SIEM, Copilot Studio/Agentforce (сейчас моки), keyless cosign в GitHub.
- Детектор инъекций слаб на косвенных инъекциях (46 % на Lakera summarization): нужна большая локальная модель.
- pillow (через fpdf2) — CVE-2026-137940 без исправленной версии.
- Nonce в evidence (когда появятся подписанные коллекторы).

## Команды

- Тесты продукта: `pip install -e ".[dev]" && python3 -m pytest -q`
- Тесты эстафеты (без зависимостей): `python3 -m pytest -q tools/relay/tests`
- Атаки стенда, как в CI (порог 0 обходов): `python3 tools/ci/stand_attacks.py --suite quick` (ночью в CI — `--suite full`)
- Эстафета: `python3 tools/relay/relay.py` (ключи спросит скрытым вводом), расход: `python3 tools/relay/relay.py --status`

## Открытые PR

Все — черновики, ни один не сливать в main без слова пользователя. Список на 2026-12-26 вечер.

- #62 claude/audit-resolve-snapshot — аудит F2/F3: одобрение и replay против контекста на момент решения (2026-12-31), ждёт перепроверки и «да»
- #55 claude/marshall-x-7-layers — полный набор модулей (2026-12-30), ждёт «да»

- #41 claude/console-v2 — консоль: обзор, очередь со сроками, проверка подписи
- #40 claude/signatures-extend — свой файл сигнатур для поиска агентов
- #39 claude/agent-card — паспорт агента и флаг расхождения
- #38 claude/discovery-correlator — коррелятор находок поиска агентов
- #37 claude/main-task-list — docs/MASTER_PLAN.md: решения, задачи, 11 конкурентов
- #36 claude/stand-round5 — стенд: раунд 5 стресс-теста (идёт другая сессия)
- #35 claude/killswitch-fast — kill-switch без полного скана журнала
- #33 claude/audit-2-sender — отправка Аудита № 2 во внешние модели
- #32 claude/stand-redteam — red-team стенда розничного банка (идёт другая сессия)
- #31 feat/reviewer-keys — Ed25519-ключ на каждого ревьюера
- #3 chore/purge-marshall-x-to-marshallx — переименование Marshall X → Marshall X

Уже в main: #25 сайт и бренд, #26 поиск агентов, #27 банковский стенд, #28 Ed25519, #29 офлайн-проверка журнала, #34 эстафета моделей.

## Решения пользователя (нарушать нельзя)

- В main ничего не сливать без прямого «да» пользователя. Работа — только в своих ветках.
- Ядро не публикуем: репозиторий остаётся закрытым (п. 29 лога C, 2026-12-26).
- Ничего не отправлять наружу, не публиковать и не писать людям без одобрения пользователя.
- Ключи API не хранить в репозитории и не просить в чате: только переменные окружения или скрытый ввод.
- Ветки и файлы стенда (demos/, docker-compose.yaml, Dockerfile, PR #32 и #36) ведёт другая сессия — не трогать.
- HANDOFF.md обновлять на вехах (законченный кусок, коммит, перед долгой командой) и обязательно на 90% лимита, а не после каждого мелкого шага.

## Заметки уходящей модели

- claude/audit-fixes трогает marshall_x/vault/store.py (BEGIN IMMEDIATE, claims, fail-closed checkpoint): PR #49 (AnchorProvider) после слияния одного из двух нужно свести со вторым.
- Тесты боевого режима берут конфиг из tests/live_env.py: hmac, :memory: и шаблонные ключи в боевом режиме теперь запрещены.
- Не сделано из аудита: свести components/guard и marshall_x/guards в один контур; SEC-10…SEC-14 (средние), кроме Dockerfile.

- runtime_app: улики агента считаются его заявлением (agent:asserted) и ALLOW не открывают; ALLOW только с HMAC коллектора. Сигналы стенда синтетические: стенд проверяет решения Governor, а не сами детекторы.

## Журнал передач

- 2026-12-26 19:20 UTC claude: заведён HANDOFF.md
- 2026-12-26 20:05 UTC claude: список PR обновлён перед слиянием #34
- 2026-12-26 20:15 UTC claude: вехи модулей №9, решение по п. 29
- 2026-12-26 20:35 UTC claude: PR 38, 39, 40, 44, 45 слиты в main по слову пользователя
- 2026-12-28 claude: закрыты SEC-01…09, чистка репо (ветка claude/audit-fixes)
