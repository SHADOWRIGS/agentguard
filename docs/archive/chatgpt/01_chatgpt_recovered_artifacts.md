Ок — восстанавливаю полностью AgentGuard ровно по твоему запросу:
✅ карта платформы (схема) • ✅ sequence diagram • ✅ MVP архитектура + псевдокод • ✅ debate engine • ✅ README для инвестора/регулятора — в отдельных артефактах.
Артефакты (скачать)
ZIP со всем сразу: sandbox:/mnt/data/agentguard_artifacts_bundle.zip
Карта платформы: sandbox:/mnt/data/agentguard_architecture_map.md
Sequence diagrams: sandbox:/mnt/data/agentguard_sequence_diagrams.md
MVP + псевдокод: sandbox:/mnt/data/agentguard_mvp_pseudocode.md
README investor/regulator: sandbox:/mnt/data/agentguard_investor_regulator_readme.md
А теперь вставляю содержимое всех 4 артефактов прямо сюда, чтобы ты мог открыть/скопировать даже если скачивание глючит.
1) agentguard_architecture_map.md
# AgentGuard — Полная карта платформы (Architecture Map)
_Версия: 2025-12-19_

## 1) Идея в 1 абзаце
**AgentGuard** — это платформа безопасного запуска AI-агентов и LLM-систем, где **несколько моделей спорят (Debate)**, затем **Governor** принимает **детерминированное** решение по **утверждённым политикам**, а **Execution Layer** выполняет действие **автономно** с принципом **audit-by-design** (полный трассируемый след: что было решено, почему и чем подтверждено).

---

## 2) Основные роли и компоненты

### Внешние акторы
- **Клиент / Продукт**: отправляет запрос (intent), получает ответ/действие.
- **Системы клиента**: SIEM, SOAR, IAM, ticketing, облако, базы данных, CI/CD, финсистемы и т.д.
- **Регулятор / Аудитор**: запрашивает доказательства контролей, цепочку решений, отчёты.

### Ядро AgentGuard
1. **API Gateway + AuthN/AuthZ**
   - mTLS/OAuth, ключи, RBAC/ABAC, ограничения по тенанту.
2. **Request Normalizer**
   - нормализует вход: intent, контекст, политики, список инструментов (tools), требования к журналированию.
3. **Context & Evidence Collector**
   - собирает факты/сигналы (лог-события, конфиги, сканы, метрики) и превращает в **evidence-пакет**.
4. **Debate Orchestrator**
   - запускает N ролей/моделей (например: Analyst, Adversary, Compliance, Planner).
   - выдаёт им одинаковый evidence-пакет и ограниченный tool-set.
5. **Governor (Deterministic Decision Engine)**
   - принимает решение **строго по Policy Store** (версии политик и их подписи).
   - оценивает дебат-выводы, выставляет verdict: **ALLOW / DENY / ESCALATE / REQUIRE_MORE_EVIDENCE**.
   - формирует **Decision Record** (подписанный объект).
6. **Policy Store + Policy Compiler**
   - хранит политики (YAML/DSL), версии, подписи, approvals.
   - компилирует в исполнимые правила (напр. Rego/OPA-подобный байткод или собственный интерпретатор).
7. **Execution Layer (Tool Runner)**
   - выполняет действия (создать тикет, блокировать токен, запустить скан, применить change).
   - sandbox, allow-list, rate limits, idempotency keys.
8. **Audit & Evidence Vault (WORM)**
   - неизменяемое хранилище: вход, контекст, дебаты, решение, действия, результаты.
   - поддержка хэш-цепочек/меркль-дерева для доказуемой неизменяемости.
9. **Observer / Monitor**
   - метрики, алерты, drift detection, аномалии, контроль латентности.
10. **UI / Console**
   - политика-менеджмент, просмотр трасс, отчёты, экспорты.

---

## 3) Доверительные границы (Trust Boundaries)
- **Boundary A: Client ↔ AgentGuard**: входной канал, аутентификация, лимиты.
- **Boundary B: AgentGuard ↔ Model Providers**: прокси, редактирование промптов, PII redaction, модельные ключи в KMS.
- **Boundary C: AgentGuard ↔ Tools/Integrations**: минимальные права, временные токены, принцип least privilege.
- **Boundary D: Audit Vault**: WORM/immutability и криптографические якоря.

---

## 4) Главный поток обработки запроса (end-to-end)
1. Клиент отправляет запрос → **API Gateway** проверяет права.
2. **Normalizer** строит “Execution Plan Envelope”: intent, scope, политики, список разрешённых инструментов.
3. **Evidence Collector** получает факты и формирует **Evidence Bundle**.
4. **Debate**: несколько моделей спорят, каждая отдаёт структурированный вывод:
   - claims (утверждения),
   - evidence refs (ссылки на факты),
   - risk score,
   - suggested action,
   - uncertainty.
5. **Governor** применяет политики:
   - проверяет полноту доказательств,
   - применяет запреты/ограничения,
   - выбирает действие/эскалацию,
   - подписывает Decision Record.
6. **Execution Layer** выполняет действие (если ALLOW), иначе блок/эскалация.
7. Всё пишется в **Audit Vault**: вход → контекст → дебаты → решение → действия → результаты.
8. UI/экспорт для аудитора: “покажите цепочку по делу #123”.

---

## 5) Модель данных (ключевые артефакты)

### Evidence Bundle
- sources: [siem_event, config_snapshot, vuln_scan, ticket_state...]
- facts: [{id, type, value, timestamp, provenance}]
- redactions: правила удаления PII/секретов
- hashes: целостность

### Debate Output (per role)
- role
- claims[]
- evidence_refs[]
- recommended_action
- risk_score
- confidence
- tool_calls_requested[]

### Decision Record (подписанный)
- request_id / tenant_id
- policy_version + policy_hash
- verdict (ALLOW/DENY/ESCALATE/REQUIRE_MORE_EVIDENCE)
- allowed_tools[]
- action_plan (структурировано)
- rationale (structured)
- signatures / attestations
- audit_pointers (Vault refs)

---

## 6) Диаграмма карты платформы (Mermaid)
```mermaid
flowchart LR
  subgraph Client
    U[User/Service] -->|Request| GW[API Gateway]
  end

  subgraph AgentGuard
    GW --> AU[AuthZ/RBAC-ABAC]
    AU --> NR[Request Normalizer]
    NR --> EC[Context & Evidence Collector]
    EC --> DO[Debate Orchestrator]

    DO --> M1[Model: Analyst]
    DO --> M2[Model: Adversary]
    DO --> M3[Model: Compliance]
    DO --> M4[Model: Planner]

    M1 --> DO
    M2 --> DO
    M3 --> DO
    M4 --> DO

    DO --> GOV[Governor (Deterministic)]
    PS[Policy Store] --> PC[Policy Compiler]
    PC --> GOV

    GOV -->|Decision| EX[Execution Layer / Tool Runner]
    GOV -->|ESCALATE| H[Human Review Queue]

    EX --> INT[Integrations/Tools]
    INT --> EX

    NR --> AV[Audit & Evidence Vault (WORM)]
    EC --> AV
    DO --> AV
    GOV --> AV
    EX --> AV

    AV --> UI[Console/Reports/Exports]
  end

  EX -->|Result| GW
  GW -->|Response| U
7) Принципы “audit-by-design”
Каждый шаг порождает артефакт с хэшем и ссылками на входные факты.
Любое действие связано с:
политикой (версия + подпись),
доказательствами,
детерминированным решением,
исполнением и результатом.
Любой аудит сводится к: replay + verify signatures + verify hashes.
8) Что делаем в MVP (контуры)
2–3 интеграции (например: Jira/ServiceNow + SIEM + IAM).
3 роли дебата (Analyst/Adversary/Compliance).
Governor с Policy DSL v0.1 (deny/allow/escalate).
WORM-логирование + экспорт отчёта по кейсу.

---

# 2) agentguard_sequence_diagrams.md

```markdown
# AgentGuard — Sequence Diagrams (Mermaid)
_Версия: 2025-12-19_

## 1) Основной сценарий: запрос → дебат → governor → действие → аудит
```mermaid
sequenceDiagram
  autonumber
  actor C as Client
  participant GW as API Gateway
  participant NR as Normalizer
  participant EC as Evidence Collector
  participant DO as Debate Orchestrator
  participant M1 as Model(Analyst)
  participant M2 as Model(Adversary)
  participant M3 as Model(Compliance)
  participant GOV as Governor
  participant EX as Execution Layer
  participant AV as Audit Vault (WORM)
  participant T as Tool/Integration

  C->>GW: Request(intent, scope, tenant)
  GW->>NR: AuthZ + normalize
  NR->>AV: Write(request envelope)
  NR->>EC: Build evidence request
  EC->>T: Fetch facts/signals
  T-->>EC: Evidence (facts, snapshots)
  EC->>AV: Write(evidence bundle)
  EC->>DO: Provide evidence bundle

  par Debate roles
    DO->>M1: Prompt + evidence refs
    M1-->>DO: Output(claims, risk, action)
    DO->>M2: Prompt + evidence refs
    M2-->>DO: Output(attack view, risks)
    DO->>M3: Prompt + policies summary
    M3-->>DO: Output(compliance constraints)
  end

  DO->>AV: Write(debate transcript + structured outputs)
  DO->>GOV: Submit debate outputs + evidence refs
  GOV->>GOV: Evaluate policies (deterministic)
  GOV->>AV: Write(signed Decision Record)

  alt ALLOW
    GOV->>EX: Execute(action_plan, allowed_tools)
    EX->>T: Tool call (idempotent)
    T-->>EX: Result
    EX->>AV: Write(execution + result)
    EX-->>GW: Response
    GW-->>C: Success + audit reference
  else DENY
    GOV-->>GW: Denied + rationale + audit ref
    GW-->>C: Denied
  else ESCALATE
    GOV-->>GW: Escalate + required evidence
    GW-->>C: Escalation / human review
  end
2) Обновление политик (controlled change)
sequenceDiagram
  autonumber
  actor Admin as Policy Admin
  participant UI as Console
  participant PS as Policy Store
  participant SIG as Sign/Approve
  participant PC as Policy Compiler
  participant GOV as Governor
  participant AV as Audit Vault

  Admin->>UI: Propose policy change (PR)
  UI->>PS: Create new version (draft)
  Admin->>SIG: Request approval (2-person rule)
  SIG-->>PS: Attach approvals + signatures
  PS->>PC: Compile policy set
  PC-->>PS: Compiled artifact + hash
  PS->>AV: Write(change record + hashes)
  PS-->>GOV: Activate policy version (atomic switch)
  GOV->>AV: Write(policy activation event)

---

# 3) agentguard_mvp_pseudocode.md

```markdown
# AgentGuard — MVP Архитектура + Псевдокод (Governor + Debate + Execution)
_Версия: 2025-12-19_

## 1) MVP-цель
Сделать минимально рабочий контур, который:
- запускает **debate** из нескольких ролей,
- принимает **детерминированное** решение Governor по **версионированным политикам**,
- выполняет **ограниченное действие** через allow-listed tools,
- оставляет **полный WORM-аудит** с replay-способностью.

---

## 2) MVP компоненты (минимальный набор)
1. **gateway**: REST/gRPC, auth, tenant isolation
2. **policy**: Policy Store (Git-подобно) + компилятор в runtime правила
3. **orchestrator**: Debate Orchestrator (N ролей)
4. **governor**: deterministic engine (policy eval + verdict)
5. **executor**: tool runner (sandbox + allowlist)
6. **audit_vault**: append-only store + hash chain
7. **console-lite**: просмотр кейсов + экспорт отчёта

---

## 3) MVP: какие use-cases (пример)
### Use-case A (Security Ops): “Подозрительный токен — заблокировать?”
- Evidence: события SIEM, IAM логи, контекст пользователя, время, гео, риск.
- Debate: Analyst предлагает блок, Adversary пытается доказать false positive, Compliance проверяет ограничения.
- Governor: если политика разрешает (risk>=X и evidence>=Y) → ALLOW block_token; иначе ESCALATE.

---

## 4) Policy DSL v0.1 (идея)
Минимальные конструкции:
- match (тип запроса)
- require_evidence (минимум фактов)
- deny_if / allow_if (простые предикаты)
- allowed_tools (список)

Пример (псевдо-YAML):
```yaml
policy_id: token_blocking_v1
version: 1.3.0
applies_to: ["iam.block_token"]
require_evidence:
  - type: "siem.alert"
    min_count: 1
  - type: "iam.token_activity"
    min_count: 3
deny_if:
  - "tenant.tier == 'demo'"
allow_if:
  - "debate.max_risk >= 0.85 AND debate.min_confidence >= 0.60"
  - "facts['geo_anomaly'] == true"
allowed_tools: ["iam.block_token", "ticket.create"]
default: "ESCALATE"
5) Псевдокод: основные структуры
struct RequestEnvelope:
  request_id
  tenant_id
  intent            # e.g., "iam.block_token"
  input             # user payload
  scope             # resources allowed
  policy_set_ref    # active policy version
  tool_allowlist    # optional pre-limit
  audit_level

struct EvidenceBundle:
  bundle_id
  facts[]           # typed facts with provenance
  hashes            # integrity
  redactions[]      # what was removed

struct DebateOutput:
  role
  claims[]
  evidence_refs[]
  recommended_action
  risk_score        # 0..1
  confidence        # 0..1
  tool_requests[]

struct DecisionRecord:
  request_id
  policy_version
  verdict           # ALLOW/DENY/ESCALATE/REQUIRE_MORE_EVIDENCE
  allowed_tools[]
  action_plan
  rationale_struct
  signatures
  audit_refs
6) Псевдокод: Debate Orchestrator
function run_debate(request: RequestEnvelope, evidence: EvidenceBundle) -> list[DebateOutput]:
  roles = ["Analyst", "Adversary", "Compliance"]  # MVP: 3 роли
  outputs = []

  parallel_for role in roles:
    prompt = build_prompt(role, request, evidence.refs_only())
    model_resp = call_model(role, prompt, tools=NONE)  # MVP: без tool-calls из моделей
    out = parse_structured_output(model_resp)
    out = validate_output(out, evidence)  # checks: evidence_refs exist, types ok
    outputs.append(out)

  write_audit("debate.outputs", outputs)
  return outputs
7) Псевдокод: Governor (deterministic)
function governor_decide(request, evidence, debate_outputs) -> DecisionRecord:
  policy = load_active_policy(request.intent, request.policy_set_ref)

  # 1) hard checks (deterministic)
  if not evidence_satisfies(policy.require_evidence, evidence):
    return signed_decision(request, policy, "REQUIRE_MORE_EVIDENCE", rationale="missing evidence")

  if any(eval_rule(rule, request, evidence, debate_outputs) for rule in policy.deny_if):
    return signed_decision(request, policy, "DENY", rationale="deny_if matched")

  # 2) compute debate aggregates (deterministic)
  max_risk = max(o.risk_score for o in debate_outputs)
  min_conf = min(o.confidence for o in debate_outputs)
  debate_summary = { "max_risk": max_risk, "min_confidence": min_conf }

  # 3) allow decision
  if any(eval_rule(rule, request, evidence, debate_summary) for rule in policy.allow_if):
    allowed_tools = intersect(policy.allowed_tools, request.tool_allowlist or policy.allowed_tools)
    action_plan = synthesize_action_plan(request, debate_outputs, allowed_tools) # deterministic template
    return signed_decision(request, policy, "ALLOW", allowed_tools, action_plan, rationale=debate_summary)

  # 4) default
  return signed_decision(request, policy, policy.default, rationale="default path")
8) Псевдокод: Execution Layer (tool runner)
function execute(decision: DecisionRecord) -> Result:
  assert decision.verdict == "ALLOW"

  for step in decision.action_plan.steps:
    if step.tool not in decision.allowed_tools:
      raise SecurityError("tool not allowed")

    # idempotency & sandbox
    idem_key = hash(decision.request_id + step.index)
    res = tool_call(step.tool, step.params, idempotency_key=idem_key, timeout=step.timeout)

    write_audit("execution.step", {step, res})
    if res.failed and step.fail_policy == "STOP":
      return Result(status="FAILED", details=res)

  return Result(status="OK")
9) MVP нефункциональные требования (честно и по делу)
Determinism: Governor не зависит от “красоты текста” моделей — только от структурированных полей и правил.
Reproducibility: можно воспроизвести решение по сохранённым evidence + policy version.
Safety: allow-list tools, least privilege, rate limit, sandbox.
Audit: WORM + hash chain + подписи Decision Record.

---

# 4) agentguard_investor_regulator_readme.md

```markdown
# AgentGuard — README для инвестора и регулятора
_Версия: 2025-12-19_

## 0) Что это
**AgentGuard** — “runtime governance” платформа для AI-агентов: **модели спорят**, **Governor решает детерминированно по политикам**, **платформа исполняет автономно** и оставляет **доказуемый аудит** (audit-by-design).

---

## 1) Проблема (pain)
Компании хотят использовать LLM/агентов для операций (security, IT, compliance, финансы), но:
- нет воспроизводимого контроля решений (почему именно так?),
- сложно доказать соответствие требованиям (DORA, EU AI Act, ISO/SOC2),
- действия агентов могут быть опасны (избыточные права, ошибочные изменения),
- аудит занимает недели и не имеет “криптографического следа”.

---

## 2) Решение
AgentGuard внедряет **обязательный слой управления** между “умом” (LLM) и “руками” (tools):
1) Debate (несколько моделей/ролей) → 2) Governor (policy-based, deterministic) → 3) Execute (sandboxed tools) → 4) WORM audit.

---

## 3) Чем отличаемся (defensibility)
- **Deterministic Governor**: финальное решение не “мнение модели”, а применение утверждённых правил.
- **Policy versioning + approvals**: изменения политик контролируются (2-person rule/подписи).
- **Audit-by-design**: доказательства и решения собираются автоматически в одном месте, с replay.
- **Tool safety**: allow-list, idempotency, least privilege, rate limiting.

---

## 4) Что получает регулятор/аудитор
Для любого инцидента/кейса:
- полный лог: вход → evidence → дебаты → decision record → действия → результаты,
- версии политик, кто утвердил, когда включили,
- доказательства целостности (hash chain / подписи),
- экспорт отчёта “one-click”.

---

## 5) Контрольные механизмы (high-level)
- **Identity & Access**: tenant isolation, RBAC/ABAC, mTLS/OAuth.
- **Change Management**: политики через controlled pipeline, approvals, immutable history.
- **Data Protection**: redaction, секреты в KMS, минимизация данных в модельный канал.
- **Operational Resilience**: наблюдаемость, алерты, деградации, fallbacks.
- **Human-in-the-loop**: ESCALATE путь, если доказательств недостаточно или политика требует.

---

## 6) MVP (что реально делаем первым)
**Сценарий:** Security/IT Ops решения с ограниченными действиями.
- 3 дебат-роли: Analyst / Adversary / Compliance
- Governor + Policy DSL v0.1
- 2–3 интеграции (например Jira/ServiceNow + IAM + SIEM)
- WORM аудит и отчёты

---

## 7) Почему купят (экономика)
- сокращение времени аудита и расследований,
- уменьшение риска ошибочных автоматизаций,
- ускорение внедрения AI-агентов без “страха регулятора”.

---

## 8) Что можно показать за 1 день (демо)
- кейс: “подозрительный токен”
- видно: какие факты подтянули, как спорили роли, что разрешила политика, какое действие выполнено
- экспорт: отчёт для аудитора

---

## 9) Roadmap (крупно)
- Больше интеграций (cloud/IaC/EDR/SOAR)
- Runtime attestation, крипто-якоря во внешнем реестре
- Policy packs под стандарты/регуляции
- Simulation mode + replay environment

---

## 10) Контакт и next step
Если нужно, сформируем “pilot pack” под вашу инфраструктуру: политики, интеграции, и 3 демонстрационных use-cases.
Если хочешь, я следующим сообщением сделаю ещё один артефакт:
✅ MASTER.md — один файл, где эти 4 документа собраны в единый “канон”, плюс оглавление и единая терминология (чтобы это стало “конституцией AgentGuard”).