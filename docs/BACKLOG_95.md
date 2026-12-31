# Marshall X — сведённый бэклог «95%» (3 аудита: GPT, DeepSeek/второй, Qwen)

Отмечено: [x] сделано, [~] частично, [ ] осталось. Дата: 25.12.2026.

## Уже закрыто
- [x] Ключ подписи fail-closed в проде (`assert_live_mode_secure`)
- [x] Запрет самоодобрения (segregation of duties)
- [x] TTL решения + подпись покрывает expires_at (replay)
- [x] Якорь журнала sidecar (truncation/rollback) + append-only триггеры
- [x] Перепроверка deny при ручном одобрении
- [x] Недоверенный evidence не даёт авто-исполнения (downgrade на человека)
- [x] Kill-switch (EU AI Act ст. 14)
- [x] Реальный Okta-коннектор (revoke/suspend), PDF-отчёт, нагрузочный тест
- [x] Red-team 9/9, 201 тест

## P0/P1 — осталось (по убыванию ценности)
- [ ] **Двойное одобрение** для high-risk intents (revoke_token, block_account, payment, modify_policy)
- [ ] **Agent identity**: agent_id + подпись тела запроса; проверка ДО политики; per-agent allowed_intents
- [ ] **Ed25519 вместо HMAC** для вердиктов, ключ из KMS/HSM (асимметрия: подделка подписи невозможна при утечке одного ключа)
- [ ] **Внешний якорь через провайдер**: интерфейс AnchorProvider → S3 Object Lock / webhook (не только локальный sidecar)
- [ ] **Nonce в evidence** (replay evidence между кейсами) — когда появятся подписанные коллекторы
- [x] **Circuit breaker**: таймаут/сбой зависимости → fail-closed (resilience/circuit_breaker.py)
- [x] **Canary-guard**: canary/honeypot-токен в ответе агента → hard_block (remediation/canary_guard.py)
- [x] **Chunk-ACL для RAG**: доступ к чанку по роли и clearance (remediation/chunk_acl.py)
- [ ] **Splunk-коннектор** (сейчас мок)
- [ ] **PostgreSQL** backend (конкурентная запись, репликация)
- [ ] **PolicyAnalyzer**: reachability/shadowing + обязательный default:deny при загрузке политики
- [ ] **export-dora CLI**: подписанный ZIP для аудитора
- [x] **Shadow-replay**: прогон новой политики на истории журнала до выката (audit/shadow_replay.py)

## Не код (бизнес)
- [ ] Домен Marshall X (на тебе)
- [ ] 1–2 бесплатных пилота у финтеха → первый кейс → первый платёж
- [ ] SOC 2 Type I (см. docs/SOC2_PLAN.md) — когда клиент попросит

## Демо / песочница
- [x] **Mock-банк «Northwind»** с 5 защищаемыми целями (IAM, счета, платежи, выгрузка, API) — sandbox/bank_demo.py
