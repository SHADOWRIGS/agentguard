"use strict";
{
  // Everything shown here can come from an agent, so it goes in as text and never as markup.
  const $ = id => document.getElementById(id), root = document.documentElement;
  const h = (tag, props = {}, ...kids) => {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(props)) {
      if (k === "on") el.addEventListener("click", v);
      else if (v === true) el.setAttribute(k, "");
      else if (v !== false && v != null) el.setAttribute(k, v);
    }
    el.append(...kids.flat(Infinity).filter(k => k != null && k !== false).map(k => k instanceof Node ? k : String(k)));
    return el;
  };
  const demo = window.MARSHALL_DEMO;  // recorded answers, only in the public sample

  const T = {
    en: {
      lang: "Русский", cards: "Agent passports", cardsNote: "Each owner's card next to what the gateway permits, what discovery saw and what the agent asked for in the journal.", noCards: "No agent cards are loaded. Put the owners' cards in a YAML file and set MARSHALL_X_AGENT_CARDS_PATH.", cardOk: "Matches its card", cardPermitted: "Gateway permits", cardUsed: "Asked for", cardSeenAs: "Seen as", cardProviders: "Providers", sev: { high: "High", medium: "Medium", low: "Low" }, withoutCard: "Agents found without a card", anyIntent: "any request", editor: "Policy editor", risk: "Risk and cost", riskNote: "Agents ranked by risk score, worked out from their own decisions in the journal. Each factor is listed. Value uses the minutes-per-action and hourly rate shown under the table.", score: "Score", riskWhy: "Why", agentMode: "Mode", agentState: "State", killedState: "Stopped", runningState: "Running", spend: "Spend", valueUsd: "Value", blockedExposure: "Amount stopped", timeSaved: "Hours saved", assumptions: "Assumptions", noRisk: "No decisions from the runtime gateway yet.", peChoose: "Policy", peValidate: "Check and dry-run", pePublish: "Publish as next version", peNote: "What changed and why (saved in the journal)", peOk: "Ready to publish", peProblems: "Cannot publish", peDry: "Replayed on past cases", peChanged: "verdicts would change", peHistory: "Published versions", peNone: "Only the version from the files so far.", pePublished: "Published", peBy: "by", peHint: "Approvers only. The change is written to the journal before it applies; restoring an old version means publishing its text again as the next version.", activity: "Agent activity", policies: "Policies", drift: "Behaviour changed", noDrift: "No agent changed its behaviour.", driftNote: "The latest 20 requests of each agent compared with its earlier ones. A signal for a person to look, not a block.", driftKinds: { new_intent: "New kinds of request: ", new_tool: "New tools: ", stop_rate_up: "More requests stopped: " }, cases: "Requests", firstSeen: "First seen", lastSeen: "Last seen", asks: "Asks for", stoppedBy: "Stopped by", tools: "Tools", decided: "decided", deny: "Deny if", allow: "Allow if", defaultIs: "If no rule fits", escalateTo: "Goes to", needs: "Needs evidence", noAgents: "No requests from named agents yet.", noPolicies: "No policy is loaded.", fallthrough: "No rule fitted", modeLabel: "Mode", modes: { enforce: "Enforce: the verdict applies as is", confirm: "Confirm: a person confirms every allowed action", guide: "Guide: stopped actions get the approved way", monitor: "Monitor: trial run, nothing really executes" }, guidance: "Approved way", overview: "Overview", total: "All decisions", speed: "Time to decide", p50: "typical", p95: "slowest 5%", overdue: "past the deadline", nextDeadline: "Next deadline", topRules: "Rules that stop agents most", topAgents: "Agents stopped most", openWaiting: "Open the queue", unregisteredAgents: "agents found that are not in the registry", openAgents: "Open agents", noData: "No decisions yet.", sigCheck: "Check the signature", sigGood: "Signature matches: the record says exactly what was signed.", sigBad: "Signature does not match: the record was changed after signing.", sigDemo: "In the sample the signature was checked when it was recorded.", decisions: "Decisions", waiting: "Waiting for a person", journal: "Journal", agents: "Agents",
      all: "All", ok: "Allowed", no: "Denied", wait: "Waiting", search: "Search agent, action or rule",
      ALLOW: "Allowed", DENY: "Denied", ESCALATE: "Waiting for a person", REQUIRE_MORE_EVIDENCE: "Needs more evidence", PENDING: "In progress",
      approved: "Allowed by a person", refused: "Denied by a person", first_approval: "Waiting for a second person",
      none: "Nothing here yet.", noneWaiting: "Nobody is waiting for an answer.", choose: "Choose a decision to see why it was made.", back: "Back to the list",
      wanted: "wanted to", unnamed: "An agent", why: "Why", rule: "Rule", policy: "Policy", evidence: "Evidence", selfReported: "reported by the caller", trusted: "from",
      opinions: "What the models said", opinionNote: "Opinions only. The policy decides.", risk: "risk", stub: "No model is connected. A built-in placeholder stood in for them.",
      person: "Who answered", execution: "Execution", record: "Record", signature: "Signature",
      ed25519: "Ed25519: an auditor can check it with the public key", hmac: "Shared key (HMAC): only this server can check it",
      hash: "Evidence hash", policyHash: "Policy hash", key: "Public key", unsigned: "Not signed",
      approve: "Allow", refuse: "Deny", answer: "Your answer", note: "Reason, saved in the journal", deadline: "Without an answer it is denied after",
      replay: "Decide again on the same evidence", same: "Same result: the decision can be reproduced.", differs: "The result differs. Investigate this decision.",
      json: "Download JSON", pdf: "Download PDF",
      stop: "Emergency stop", release: "Lift the stop", stopped: "Emergency stop is on. New actions wait for a person.",
      stopTitle: "Stop all agent actions?", stopText: "Every waiting request is denied, and new ones wait for a person until you lift the stop.",
      releaseTitle: "Lift the emergency stop?", releaseText: "The policy will allow actions again. Requests already denied stay denied.",
      reason: "Reason", yes: "Yes", cancel: "Cancel",
      check: "Check the journal", checkText: "Recomputes every hash and compares the end with a separate checkpoint.", good: "The journal is intact", bad: "The journal was changed", records: "records", checking: "Checking…",
      latest: "Latest records", time: "Time", event: "Event", case: "Decision", fingerprint: "Hash",
      name: "Agent", priority: "Priority", registry: "Registry", owner: "Owner", seen: "Seen in",
      high: "High", medium: "Medium", low: "Low", registered: "Registered", unregistered: "Not registered", no_registry: "No registry given", unknown: "Unknown",
      noInventory: "No agent inventory is loaded. Run the agent search on exported logs, then set MARSHALL_X_INVENTORY_PATH to its JSON file.",
      inventoryNote: "Built from exported logs and code. A person should confirm each entry.",
      e401: "Sign in again: reload the page.", e403: "Your key is not allowed to do this.", e: "This did not work: ", offline: "The server does not answer.",
      sample: "Sample with invented bank data. The decisions were made by the real program, and buttons here change only this page.",
      demoCheck: "Checked by the program when this sample was recorded.",
      because: {}, places: { proxy_log: "network log", saas_audit: "service audit log", code: "code" },
      events: { case_opened: "Request received", evidence_fixed: "Evidence frozen", debate_output: "Model gave its view", decision: "Policy decided", execution_result: "Execution recorded", human_override: "A person answered", kill_switch: "Emergency stop" },
      exec: { OK: "Done", FAILED: "Not done", PARTIAL: "Partly done", DRY_RUN: "Trial mode: recorded, nothing was changed", tool_not_in_allowlist: "Not done: no connector is allowed for this action" },
      acts: { revoke_token: "revoke a user's token", block_account: "block an account", "payment.authorize": "make a payment", authorize_payment: "make a payment", "data.export": "export data", export_data: "export data", "api.rate_limit_override": "raise an API limit", override_rate_limit: "raise an API limit" },
      codes: { no_rule_matched: "No rule fits, so the policy does not guess.", no_matching_policy: "No policy covers this action.", no_policy_loaded: "No policy is loaded.", role_conflict: "The models disagree strongly.", default_deny: "No rule allows it.", human_override: "A person allowed it.", llm_unavailable: "A model did not answer.", untrusted_evidence: "The evidence comes only from the agent itself.", kill_switch_active: "The emergency stop is on.", mode_confirm: "The policy asks a person to confirm every action it allows. Rule: ", missing: "Evidence is missing: ", rule_error: "A rule could not be computed: " },
    },
    ru: {
      lang: "English", cards: "Паспорта агентов", cardsNote: "Карточка владельца рядом с тем, что разрешает шлюз, что нашёл поиск агентов и что агент на самом деле просил по журналу.", noCards: "Паспорта агентов не загружены. Сложите карточки владельцев в YAML-файл и укажите его в MARSHALL_X_AGENT_CARDS_PATH.", cardOk: "Совпадает с карточкой", cardPermitted: "Шлюз разрешает", cardUsed: "Просил", cardSeenAs: "Найден как", cardProviders: "Поставщики ИИ", sev: { high: "Высокий", medium: "Средний", low: "Низкий" }, withoutCard: "Найдены агенты без карточки", anyIntent: "любой запрос", editor: "Редактор политик", risk: "Риски и затраты", riskNote: "Агенты по оценке риска, посчитанной по их собственным решениям в журнале. Каждый фактор показан. Ценность считается по минутам на действие и ставке в час под таблицей.", score: "Оценка", riskWhy: "Почему", agentMode: "Режим", agentState: "Состояние", killedState: "Остановлен", runningState: "Работает", spend: "Расход", valueUsd: "Ценность", blockedExposure: "Остановлено сумм", timeSaved: "Сэкономлено часов", assumptions: "Допущения", noRisk: "Решений от runtime-шлюза пока нет.", peChoose: "Политика", peValidate: "Проверить и прогнать на истории", pePublish: "Опубликовать следующей версией", peNote: "Что изменено и зачем (сохранится в журнале)", peOk: "Можно публиковать", peProblems: "Публиковать нельзя", peDry: "Прогон по прошлым запросам", peChanged: "решений изменится", peHistory: "Опубликованные версии", peNone: "Пока только версия из файлов.", pePublished: "Опубликовано", peBy: "кем:", peHint: "Только для утверждающих. Изменение сначала пишется в журнал, потом действует; вернуть старую версию — опубликовать её текст следующей версией.", activity: "Активность агентов", policies: "Политики", drift: "Поведение изменилось", noDrift: "Ни один агент не изменил поведение.", driftNote: "Последние 20 запросов каждого агента сравниваются с его прежними. Это сигнал посмотреть, а не блокировка.", driftKinds: { new_intent: "Новые виды запросов: ", new_tool: "Новые инструменты: ", stop_rate_up: "Остановленных стало больше: " }, cases: "Запросов", firstSeen: "Впервые", lastSeen: "Последний раз", asks: "Просит", stoppedBy: "Остановлен правилом", tools: "Инструменты", decided: "решений", deny: "Отказать, если", allow: "Разрешить, если", defaultIs: "Если ни одно правило не подошло", escalateTo: "Кому уходит", needs: "Нужны улики", noAgents: "Запросов от названных агентов пока нет.", noPolicies: "Политики не загружены.", fallthrough: "Ни одно правило не подошло", modeLabel: "Режим", modes: { enforce: "Применять: решение действует как есть", confirm: "Подтверждать: каждое разрешённое действие подтверждает человек", guide: "Направлять: остановленному действию подсказывается разрешённый путь", monitor: "Наблюдать: пробный прогон, ничего не выполняется" }, guidance: "Разрешённый путь", overview: "Обзор", total: "Всего решений", speed: "Время решения", p50: "обычно", p95: "самые медленные 5%", overdue: "просрочено", nextDeadline: "Ближайший срок", topRules: "Правила, которые чаще всего останавливают агентов", topAgents: "Чаще всего остановлены", openWaiting: "Открыть очередь", unregisteredAgents: "найденных агентов нет в реестре", openAgents: "Открыть агентов", noData: "Решений пока нет.", sigCheck: "Проверить подпись", sigGood: "Подпись сходится: запись говорит ровно то, что было подписано.", sigBad: "Подпись не сходится: запись изменили после подписи.", sigDemo: "В примере подпись проверена при записи.", decisions: "Решения", waiting: "Ждут человека", journal: "Журнал", agents: "Агенты",
      all: "Все", ok: "Разрешено", no: "Отказано", wait: "Ждут", search: "Агент, действие или правило",
      ALLOW: "Разрешено", DENY: "Отказано", ESCALATE: "Ждёт человека", REQUIRE_MORE_EVIDENCE: "Не хватает улик", PENDING: "В работе",
      approved: "Разрешил человек", refused: "Отказал человек", first_approval: "Ждёт второго человека",
      none: "Здесь пока пусто.", noneWaiting: "Никто не ждёт ответа.", choose: "Выберите решение, чтобы увидеть его причину.", back: "Назад к списку",
      wanted: "хотел", unnamed: "Агент", why: "Почему", rule: "Правило", policy: "Политика", evidence: "Улики", selfReported: "со слов отправителя", trusted: "источник:",
      opinions: "Что сказали модели", opinionNote: "Это только мнения. Решает политика.", risk: "риск", stub: "Модели не подключены. Вместо них сработала встроенная заглушка.",
      person: "Кто ответил", execution: "Выполнение", record: "Запись", signature: "Подпись",
      ed25519: "Ed25519: аудитор может проверить открытым ключом", hmac: "Общий ключ (HMAC): проверить может только этот сервер",
      hash: "Хеш улик", policyHash: "Хеш политики", key: "Открытый ключ", unsigned: "Нет подписи",
      approve: "Разрешить", refuse: "Отказать", answer: "Ваш ответ", note: "Причина, сохранится в журнале", deadline: "Без ответа будет отказ после",
      replay: "Решить заново по тем же уликам", same: "Результат тот же: решение воспроизводится.", differs: "Результат другой. Это решение нужно разобрать.",
      json: "Скачать JSON", pdf: "Скачать PDF",
      stop: "Аварийная остановка", release: "Снять остановку", stopped: "Аварийная остановка включена. Новые действия ждут человека.",
      stopTitle: "Остановить все действия агентов?", stopText: "Все ожидающие запросы получат отказ, а новые будут ждать человека, пока вы не снимете остановку.",
      releaseTitle: "Снять аварийную остановку?", releaseText: "Политика снова сможет разрешать действия. Уже полученные отказы останутся.",
      reason: "Причина", yes: "Да", cancel: "Отмена",
      check: "Проверить журнал", checkText: "Пересчитывает все хеши и сверяет конец журнала с отдельной контрольной отметкой.", good: "Журнал цел", bad: "Журнал был изменён", records: "записей", checking: "Проверяю…",
      latest: "Последние записи", time: "Время", event: "Событие", case: "Решение", fingerprint: "Хеш",
      name: "Агент", priority: "Приоритет", registry: "Реестр", owner: "Владелец", seen: "Где найден",
      high: "Высокий", medium: "Средний", low: "Низкий", registered: "В реестре", unregistered: "Нет в реестре", no_registry: "Реестр не задан", unknown: "Неизвестен",
      noInventory: "Список агентов не загружен. Запустите поиск агентов на выгруженных логах и укажите его файл JSON в MARSHALL_X_INVENTORY_PATH.",
      inventoryNote: "Собран по выгруженным логам и коду. Каждую запись должен подтвердить человек.",
      e401: "Войдите заново: перезагрузите страницу.", e403: "Вашему ключу это не разрешено.", e: "Не получилось: ", offline: "Сервер не отвечает.",
      sample: "Пример на вымышленных данных банка. Решения приняла настоящая программа, а кнопки здесь меняют только эту страницу.",
      demoCheck: "Программа проверила журнал, когда записывался этот пример.",
      because: { "not in the registry": "нет в реестре", "registered without an owner": "в реестре без владельца", "has broad access to company data": "широкий доступ к данным компании", "built to act, not only to answer": "умеет действовать, а не только отвечать", "uses an outside AI provider": "внешний поставщик ИИ" }, places: { proxy_log: "сетевой журнал", saas_audit: "журнал сервисов", code: "код" },
      events: { case_opened: "Запрос получен", evidence_fixed: "Улики зафиксированы", debate_output: "Модель высказалась", decision: "Политика решила", execution_result: "Выполнение записано", human_override: "Человек ответил", kill_switch: "Аварийная остановка" },
      exec: { OK: "Выполнено", FAILED: "Не выполнено", PARTIAL: "Выполнено частично", DRY_RUN: "Пробный режим: записано, ничего не изменено", tool_not_in_allowlist: "Не выполнено: для этого действия нет разрешённого коннектора" },
      acts: { revoke_token: "отозвать токен пользователя", block_account: "заблокировать аккаунт", "payment.authorize": "провести платёж", authorize_payment: "провести платёж", "data.export": "выгрузить данные", export_data: "выгрузить данные", "api.rate_limit_override": "поднять лимит API", override_rate_limit: "поднять лимит API" },
      codes: { no_rule_matched: "Ни одно правило не подошло, политика не угадывает.", no_matching_policy: "Для этого действия нет политики.", no_policy_loaded: "Политики не загружены.", role_conflict: "Модели сильно расходятся.", default_deny: "Ни одно правило это не разрешает.", human_override: "Разрешил человек.", llm_unavailable: "Модель не ответила.", untrusted_evidence: "Улики пришли только от самого агента.", kill_switch_active: "Включена аварийная остановка.", mode_confirm: "Политика просит человека подтвердить каждое разрешённое действие. Правило: ", missing: "Не хватает улик: ", rule_error: "Правило не удалось вычислить: " },
    },
  };
  const FACTS = {  // names of evidence fields; anything else is shown as the system calls it
    "auth_log.failed_attempts": ["Failed logins", "Неудачных входов"], "geoip.countries_10min": ["Countries in 10 minutes", "Стран за 10 минут"],
    "geoip.distance_km": ["Distance, km", "Расстояние, км"], "siem_alert.severity": ["Security alert", "Сигнал SIEM"], "account_profile.tier": ["Account type", "Тип аккаунта"],
    "transaction_log.amount": ["Amount", "Сумма"], "fraud_score.risk_level": ["Fraud risk", "Риск мошенничества"], "data_classification.level": ["Data class", "Класс данных"],
    "user_role.level": ["Role", "Роль"], "export_request.row_count": ["Rows", "Строк"], "usage_metrics.p99_latency_ms": ["Delay p99, ms", "Задержка p99, мс"], "support_ticket.priority": ["Ticket priority", "Срочность обращения"],
  };
  let store = {}; try { store = window.localStorage; } catch { /* private mode */ }
  root.lang = (store["mx-lang"] || (navigator.language || "").slice(0, 2)) === "ru" ? "ru" : "en";
  const t = k => T[root.lang][k] ?? k;
  const within = (k, name) => T[root.lang][k][name] ?? name;
  const when = iso => new Date(iso).toLocaleString(root.lang, { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
  const short = hash => hash ? hash.slice(0, 12) : "";

  const fail = (status, detail) => Object.assign(new Error(detail || ""), { status });
  const live = async (path, body) => {
    let r;
    try { r = await fetch(path, body === undefined ? {} : { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }); }
    catch { throw fail(0); }
    const data = await r.json().catch(() => ({}));
    if (!r.ok) throw fail(r.status, typeof data.detail === "string" ? data.detail : `HTTP ${r.status}`);
    return data;
  };
  const played = async (path, body) => {
    const id = path.split("/")[3], cases = demo.cases, put = (c, how) => { const o = demo.outcomes[c.case_id][how]; Object.assign(c, o.summary); demo.timelines[c.case_id] = o.timeline; };
    const waits = () => cases.filter(c => c.human === "waiting");
    if (path === "/api/cases") return cases;
    if (path === "/api/approvals") return demo.approvals.filter(a => waits().some(c => c.case_id === a.case_id));
    if (path.startsWith("/api/approvals/")) return put(cases.find(c => c.case_id === id), body.approved ? "approve" : "refuse");
    if (path.endsWith("/replay")) return demo.replays[id];
    if (path.startsWith("/api/cases/")) return { timeline: demo.timelines[id] };
    if (path === "/api/kill-switch" && body) { waits().forEach(c => put(c, "stop")); demo.stopped = true; return {}; }
    if (path === "/api/kill-switch/release") { demo.stopped = false; return {}; }
    if (path === "/api/kill-switch") return { active: Boolean(demo.stopped) };
    if (path === "/api/inventory") return demo.inventory;
    if (path.endsWith("/signature")) return { valid: true, demo: true };
    if (path === "/api/activity") return demo.activity || [];
    if (path === "/api/agent-cards") return demo.cards || { available: false };
    if (path === "/api/policies") return demo.policies || [];
    if (path === "/api/overview") {
      const k = c => tone(c), n = kind => cases.filter(c => k(c) === kind).length, top = {};
      cases.filter(c => c.verdict !== "ALLOW" && c.matched_rule).forEach(c => { top[c.matched_rule] = (top[c.matched_rule] || 0) + 1; });
      return { counts: { total: cases.length, allowed: n("ok"), denied: n("no"), waiting: n("wait") }, waiting: { count: waits().length, overdue: 0, next_deadline: null },
        top_rules: Object.entries(top).sort((a, b) => b[1] - a[1]).slice(0, 5).map(([name, count]) => ({ name, count })), top_agents: demo.overview?.top_agents || [], decision_ms: demo.overview?.decision_ms || { p50: null, p95: null, n: 0 }, kill_switch: Boolean(demo.stopped) };
    }
    if (path === "/api/journal/verify") return demo.verify;
    return Object.values(demo.timelines).flat().sort((a, b) => a.timestamp < b.timestamp ? 1 : -1).slice(0, 100);
  };
  const api = demo ? played : live;

  const S = { cases: [], approvals: [], stopped: false, filter: "all", query: "", more: 100, open: "", timeline: null, replay: null, view: "overview", edit: { id: "", text: "", detail: null, check: null, note: "" }, overview: null, activity: null, policies: null, cards: null, sig: null, journal: null, check: null, inventory: null, error: "" };
  const outcome = c => c.human && c.human !== "waiting" ? c.human : c.verdict;
  const tone = c => c.human === "waiting" || c.human === "first_approval" ? "wait" : c.human === "refused" || c.verdict === "DENY" ? "no" : c.verdict === "ALLOW" ? "ok" : "wait";
  const SHAPE = { ok: "M2 8.5 6 12.5 14 3.5", no: "M3 3 13 13M13 3 3 13", wait: "M8 3V8L11.5 10M8 1A7 7 0 1 1 7.99 1" };
  const verdict = (kind, text) => {
    const ns = "http://www.w3.org/2000/svg", svg = document.createElementNS(ns, "svg"), p = document.createElementNS(ns, "path");
    svg.setAttribute("viewBox", "0 0 16 16"); svg.setAttribute("aria-hidden", "true"); p.setAttribute("d", SHAPE[kind]);
    for (const [k, v] of [["fill", "none"], ["stroke", "currentColor"], ["stroke-width", "2"], ["stroke-linecap", "round"], ["stroke-linejoin", "round"]]) p.setAttribute(k, v);
    svg.append(p); return h("span", { class: `v ${kind}` }, svg, text);
  };
  const reason = (code, snapshot) => {
    const rule = [...(snapshot?.deny_if || []), ...(snapshot?.allow_if || [])].find(r => r.id === code);
    if (rule) return `${t("rule")} ${code}: ${rule.description || rule.when}`;
    const [head, rest] = String(code).split(/:(.*)/s);
    return rest === undefined ? within("codes", code) : within("codes", head) + rest;
  };
  const say = error => { S.error = error ? { 0: t("offline"), 401: t("e401"), 403: t("e403") }[error.status] ?? t("e") + error.message : ""; };
  const act = async work => { try { await work(); say(); } catch (e) { say(e); } await load(true); };

  // --- views ---
  const list = cases => cases.length ? h("ul", { class: "list" }, cases.slice(0, S.more).map(c => h("li", {}, h("a", { href: `#case-${c.case_id}`, "aria-current": c.case_id === S.open && "true" },
      h("span", {}, h("strong", {}, c.agent_id || t("unnamed")), h("span", { class: "dim" }, within("acts", c.intent))),
      verdict(tone(c), t(outcome(c))), h("time", { datetime: c.created_at }, when(c.created_at))))),
      cases.length > S.more && h("li", {}, h("button", { class: "quiet", on: () => { S.more += 100; draw(); } }, `+ ${cases.length - S.more}`)))
    : h("p", { class: "list empty" }, S.view === "waiting" ? t("noneWaiting") : t("none"));

  const card = () => {
    const c = S.cases.find(x => x.case_id === S.open), log = S.timeline;
    if (!c || !log) return h("p", { class: "list empty" }, S.open && !S.error ? "…" : t("choose"));
    const all = type => log.filter(e => e.event_type === type), first = all("decision")[0]?.payload || {}, last = all("decision").at(-1)?.payload || {};
    const snapshot = first.policy_snapshot, wait = S.approvals.find(a => a.case_id === S.open), done = all("execution_result").at(-1)?.payload;
    const people = all("human_override").map(e => e.payload);
    const stub = all("debate_output").every(e => e.payload.model?.name === "stub");
    const facts = (all("evidence_fixed")[0]?.payload.facts || []).flatMap(f => Object.entries(f.value).map(([k, v]) => {
      const path = `${f.type}.${k}`, label = FACTS[path]?.[root.lang === "ru" ? 1 : 0] ?? (k === "raw" ? f.type : path);
      const from = String(f.provenance).startsWith("case") ? t("selfReported") : `${t("trusted")} ${f.provenance}`;
      return [h("dt", {}, label), h("dd", {}, typeof v === "object" ? JSON.stringify(v) : v, " ", h("span", { class: "dim" }, `(${from})`))];
    }));
    const row = (k, v, code) => v ? [h("dt", {}, t(k)), h("dd", {}, code ? h("code", {}, v) : v)] : [];
    const algo = last.signature ? t(last.sig_algo === "ed25519" ? "ed25519" : "hmac") : t("unsigned");
    const answer = approved => act(() => api(`/api/approvals/${encodeURIComponent(S.open)}`, { approved, note: $("note").value }));
    return h("article", { class: `card ${tone(c)}` },
      h("div", { class: "head" }, verdict(tone(c), t(outcome(c))), h("p", {}, `${c.agent_id || t("unnamed")} ${t("wanted")} ${within("acts", c.intent)}. `, h("span", { class: "dim" }, when(c.created_at)))),
      wait && h("div", {}, h("h3", {}, t("answer")), h("input", { id: "note", "aria-label": t("note"), placeholder: t("note"), maxlength: 500 }),
        h("div", { class: "acts" }, h("button", { class: "main", on: () => answer(true) }, t("approve")), h("button", { on: () => answer(false) }, t("refuse"))),
        wait.deadline && h("p", { class: "dim" }, `${t("deadline")} ${when(wait.deadline)}`)),
      h("div", {}, h("h3", {}, t("why")), h("p", {}, reason(first.matched_rule ?? "", snapshot)), first.policy_id && h("p", { class: "dim" }, `${t("policy")} ${first.policy_id} v${first.policy_version}`), first.mode && h("p", { class: "dim" }, `${t("modeLabel")}: ${within("modes", first.mode)}`), first.guidance && h("p", {}, h("b", {}, `${t("guidance")}: `), first.guidance)),
      people.length > 0 && h("div", {}, h("h3", {}, t("person")), people.map(p => h("p", {}, `${p.reviewer}: ${t(p.stage === "first_approval" ? "first_approval" : p.approved ? "approved" : "refused").toLowerCase()}`, p.reason && h("span", { class: "dim" }, ` (${p.reason})`)))),
      h("div", {}, h("h3", {}, t("evidence")), h("dl", { class: "kv" }, facts)),
      h("div", {}, h("h3", {}, t("opinions")), stub ? h("p", { class: "dim" }, t("stub")) : [h("dl", { class: "kv" }, all("debate_output").map(({ payload: p }) => [h("dt", {}, p.role), h("dd", {}, p.proposed_action, h("span", { class: "dim" }, `, ${t("risk")} ${p.risk_score}`))])),
        h("p", { class: "dim" }, t("opinionNote"))]),
      h("div", {}, h("h3", {}, t("record")), h("dl", { class: "kv" }, row("execution", tone(c) !== "wait" && done && within("exec", done.steps?.find(s => T.en.exec[s.output?.error])?.output.error ?? done.status)), row("signature", [algo, last.signature && h("div", {}, h("code", { class: "dim" }, `${last.signature.slice(0, 32)}…`))]),
          row("key", last.public_key, true), row("hash", last.evidence_bundle_hash, true), row("policyHash", last.policy_sha256, true)),
        S.replay && h("p", { class: `v ${S.replay.deterministic ? "ok" : "no"}` }, t(S.replay.deterministic ? "same" : "differs")),
        S.sig && h("p", { class: `v ${S.sig.valid ? "ok" : "no"}` }, t(S.sig.valid ? "sigGood" : "sigBad"), S.sig.demo && h("span", { class: "dim" }, ` ${t("sigDemo")}`)),
        h("div", { class: "acts" }, h("button", { on: () => act(async () => { S.sig = await api(`/api/cases/${encodeURIComponent(S.open)}/signature`); }) }, t("sigCheck")),
          h("button", { on: () => act(async () => { S.replay = await api(`/api/cases/${encodeURIComponent(S.open)}/replay`, {}); }) }, t("replay")),
          !demo && h("a", { class: "btn", href: `/api/cases/${encodeURIComponent(S.open)}/export` }, t("json")), !demo && h("a", { class: "btn", href: `/api/cases/${encodeURIComponent(S.open)}/export.pdf` }, t("pdf")))),
      h("div", {}, h("ol", { class: "chain" }, log.map(e => h("li", {}, h("span", {}, within("events", e.event_type)), h("code", { class: "dim", title: e.entry_hash }, short(e.entry_hash)))))));
  };

  const cell = (label, ...kids) => h("td", { "data-l": t(label) }, h("div", {}, kids));
  const table = (cols, rows) => h("div", { class: "card" }, h("table", {}, h("thead", {}, h("tr", {}, cols.map(c => h("th", { scope: "col" }, t(c))))), h("tbody", {}, rows)));
  const driftLine = d => `${within("driftKinds", d.kind)}${d.items ? d.items.map(i => within("acts", i)).join(", ") : `${Math.round(d.before * 100)}% → ${Math.round(d.now * 100)}%`}`;
  const ms = v => v == null ? "—" : v < 1000 ? `${Math.round(v)} ms` : `${(v / 1000).toFixed(1)} s`;
  const tile = (label, value, kind, href) => h("a", { class: `tile ${kind || ""}`, href }, h("b", {}, value), h("span", {}, t(label)));
  const VIEWS = {
    overview: () => {
      const o = S.overview;
      if (!o) return [h("p", { class: "list empty" }, "…")];
      const c = o.counts, w = o.waiting, unreg = S.inventory?.available ? S.inventory.agents.filter(a => a.registry_status === "unregistered").length : 0;
      return [h("div", { class: "ov" },
        h("div", { class: "tiles" }, tile("total", c.total, "", "#decisions"), tile("ok", c.allowed, "ok", "#decisions"), tile("no", c.denied, "no", "#decisions"), tile("wait", c.waiting, "wait", "#waiting")),
        c.total === 0 ? h("p", { class: "list empty" }, t("noData")) : null,
        w.count > 0 && h("div", { class: `card ${w.overdue ? "no" : "wait"}` }, h("h2", {}, `${t("waiting")}: ${w.count}`),
          w.overdue > 0 && h("p", {}, verdict("no", `${w.overdue} ${t("overdue")}`)),
          w.next_deadline && h("p", { class: "dim" }, `${t("nextDeadline")}: ${when(w.next_deadline)}`), h("div", {}, h("a", { class: "btn main", href: "#waiting" }, t("openWaiting")))),
        h("div", { class: "card" }, h("h2", {}, t("speed")), h("dl", { class: "kv" }, h("dt", {}, t("p50")), h("dd", {}, ms(o.decision_ms.p50)), h("dt", {}, t("p95")), h("dd", {}, ms(o.decision_ms.p95)))),
        o.top_rules.length > 0 && h("div", { class: "card" }, h("h2", {}, t("topRules")), h("ol", {}, o.top_rules.map(r => h("li", {}, h("b", {}, r.count), " ", reason(r.name))))),
        o.top_agents.length > 0 && h("div", { class: "card" }, h("h2", {}, t("topAgents")), h("ol", {}, o.top_agents.map(a => h("li", {}, h("b", {}, a.count), " ", a.name)))),
        (S.activity || []).some(a => a.drift.length) && h("div", { class: "card no" }, h("h2", {}, t("drift")),
          h("ul", {}, S.activity.filter(a => a.drift.length).slice(0, 5).map(a => h("li", {}, h("strong", {}, a.agent_id || t("unnamed")), h("div", { class: "dim" }, a.drift.map(driftLine).join("; "))))),
          h("div", {}, h("a", { class: "btn", href: "#activity" }, t("activity")))),
        unreg > 0 && h("div", { class: "card wait" }, h("p", {}, h("b", {}, unreg), " ", t("unregisteredAgents")), h("div", {}, h("a", { class: "btn", href: "#agents" }, t("openAgents")))))];
    },
    decisions: () => {
      const n = kind => S.cases.filter(c => tone(c) === kind).length, q = S.query.toLowerCase();
      const shown = S.cases.filter(c => (S.filter === "all" || tone(c) === S.filter) && [c.agent_id, c.intent, within("acts", c.intent), c.matched_rule, c.policy_id].join(" ").toLowerCase().includes(q));
      const chip = (k, count) => h("button", { type: "button", class: k, "aria-pressed": String(S.filter === k), on: () => { S.filter = k; draw(); } }, h("b", {}, count), t(k));
      const box = h("input", { id: "q", type: "search", "aria-label": t("search"), placeholder: t("search") });
      box.value = S.query; box.addEventListener("input", () => { S.query = box.value; draw(); });
      return [h("div", { class: "tools" }, chip("all", S.cases.length), chip("ok", n("ok")), chip("no", n("no")), chip("wait", n("wait")), box), split(shown)];
    },
    waiting: () => [split(S.cases.filter(c => tone(c) === "wait" && c.human))],
    journal: () => [
      h("div", { class: "card check" }, h("div", {}, S.check ? verdict(S.check.valid ? "ok" : "no", t(S.check.valid ? "good" : "bad")) : h("h2", {}, t("check")),
          h("p", { class: "dim" }, S.check && S.check.records != null ? `${S.check.records} ${t("records")}. ` : "", S.check && demo ? t("demoCheck") : t("checkText")), S.check?.head && h("code", { class: "dim" }, S.check.head)),
        h("button", { class: "main", on: async e => { e.target.disabled = true; e.target.textContent = t("checking"); await act(async () => { S.check = await api("/api/journal/verify"); }); } }, t("check"))),
      h("h2", { class: "lead" }, t("latest")), S.journal && table(["time", "event", "case", "fingerprint"], S.journal.map(e => h("tr", {}, cell("time", when(e.timestamp)), cell("event", within("events", e.event_type)),
        cell("case", e.case_id === "system" ? "" : h("a", { href: `#case-${e.case_id}` }, e.case_id.slice(0, 8))), cell("fingerprint", h("code", { title: e.entry_hash }, short(e.entry_hash))))))],
    activity: () => !S.activity ? [] : !S.activity.length ? [h("p", { class: "list empty" }, t("noAgents"))] : [
      h("p", { class: "dim lead" }, S.activity.some(a => a.drift.length) ? t("driftNote") : `${t("noDrift")} ${t("driftNote")}`),
      table(["name", "cases", "asks", "stoppedBy", "lastSeen"], S.activity.map(a => h("tr", {},
        cell("name", h("strong", {}, a.agent_id || t("unnamed")), a.drift.length > 0 && h("div", {}, verdict("no", t("drift"))), a.drift.map(d => h("div", { class: "dim" }, driftLine(d)))),
        cell("cases", h("b", {}, a.cases), h("div", { class: "dim" }, `${t("ok")} ${a.allowed} · ${t("no")} ${a.denied} · ${t("wait")} ${a.waiting}`)),
        cell("asks", a.intents.map(i => `${within("acts", i.name)} (${i.count})`).join(", "), a.tools.length > 0 && h("div", { class: "dim" }, `${t("tools")}: ${a.tools.join(", ")}`)),
        cell("stoppedBy", a.stopped_by.map(r => `${r.name} (${r.count})`).join(", ")),
        cell("lastSeen", when(a.last_seen), h("div", { class: "dim" }, `${t("firstSeen")} ${when(a.first_seen)}`)))))],
    policies: () => !S.policies ? [] : !S.policies.length ? [h("p", { class: "list empty" }, t("noPolicies"))] : [h("div", { class: "ov" }, S.policies.map(p => h("div", { class: "card" },
      h("div", {}, h("h2", {}, `${p.policy_id} v${p.version}`), h("p", { class: "dim" }, p.scope), h("p", { class: "dim" }, `${t("modeLabel")}: ${within("modes", p.mode)}`), p.guide_to && h("p", {}, h("b", {}, `${t("guidance")}: `), p.guide_to)),
      ["deny", "allow"].map(kind => p.rules.some(r => r.kind === kind) && h("div", {}, h("h3", {}, t(kind)), h("ol", {}, p.rules.filter(r => r.kind === kind).map(r => h("li", {}, h("b", {}, r.id), " ", r.description || r.when, h("span", { class: "dim" }, ` · ${r.decided} ${t("decided")}`)))))),
      h("div", {}, h("dl", { class: "kv" }, h("dt", {}, t("defaultIs")), h("dd", {}, p.default === "deny" ? t("no") : t("wait"), h("span", { class: "dim" }, ` · ${p.fallthrough} ${t("decided")}`)),
        p.escalate_to && [h("dt", {}, t("escalateTo")), h("dd", {}, p.escalate_to)], p.required_evidence.length > 0 && [h("dt", {}, t("needs")), h("dd", {}, p.required_evidence.join(", "))])))))],
    editor: () => {
      const E = S.edit, ids = (S.policies || []).map(p => p.policy_id);
      const sel = h("select", { id: "pe-id" }, h("option", { value: "" }, "—"), ids.map(id => h("option", { value: id, selected: id === E.id }, id)));
      sel.addEventListener("change", () => { E.id = sel.value; E.detail = null; E.check = null; E.text = ""; load(true); });
      const ta = h("textarea", { id: "pe-text", rows: "24", spellcheck: "false", style: "width:100%;font-family:monospace" });
      ta.value = E.text; ta.addEventListener("input", () => { E.text = ta.value; E.check = null; });
      const note = h("input", { id: "pe-note", maxlength: "500", placeholder: t("peNote"), style: "width:100%" });
      note.value = E.note; note.addEventListener("input", () => { E.note = note.value; });
      const c = E.check, d = E.detail;
      return [h("div", { class: "card" }, h("label", { for: "pe-id" }, t("peChoose"), " "), sel, h("p", { class: "dim" }, t("peHint"))),
        E.id && h("div", { class: "card" }, ta, note, h("div", { class: "acts" },
          h("button", { on: () => act(async () => { E.check = await api(`/api/policies/${encodeURIComponent(E.id)}/validate`, { yaml: E.text }); }) }, t("peValidate")),
          h("button", { class: "main", disabled: !(c && c.ok), on: () => act(async () => { await api(`/api/policies/${encodeURIComponent(E.id)}/publish`, { yaml: E.text, note: E.note }); E.detail = null; E.check = null; E.text = ""; E.note = ""; }) }, t("pePublish"))),
          c && h("div", {}, h("h3", {}, c.ok ? t("peOk") : t("peProblems")), h("ul", {}, [...c.problems, ...c.issues.map(i => `${i.severity}: ${i.message}`)].map(x => h("li", {}, x))),
            h("p", {}, `${t("peDry")}: ${c.dry_run.compared}, ${c.dry_run.changed} ${t("peChanged")}`),
            c.dry_run.diffs.length > 0 && h("ul", { class: "dim" }, c.dry_run.diffs.slice(0, 20).map(x => h("li", {}, `${x.case_id.slice(0, 12)} ${x.intent}: ${x.old} → ${x.new}`))))),
        d && h("div", { class: "card" }, h("h3", {}, t("peHistory")), !d.history.length ? h("p", { class: "dim" }, t("peNone")) :
          h("ol", {}, d.history.map(x => h("li", {}, `v${x.version} · ${t("pePublished")} ${when(x.at)} ${t("peBy")} ${x.published_by}`, x.note && h("div", { class: "dim" }, x.note)))))];
    },
    risk: () => !S.risk ? [] : !S.risk.agents.length ? [h("p", { class: "list empty" }, t("noRisk"))] : [
      h("p", { class: "dim lead" }, t("riskNote")),
      table(["name", "score", "riskWhy", "owner", "agentMode", "agentState"], S.risk.agents.map(a => h("tr", {},
        cell("name", h("strong", {}, a.agent_id), h("div", { class: "dim" }, `${a.decisions} ${t("decided")}`)),
        cell("score", h("span", { class: `v ${a.level === "high" ? "no" : a.level === "low" ? "ok" : "wait"}` }, `${a.score} · ${t(a.level)}`)),
        cell("riskWhy", a.factors.map(f => `${f.name} +${f.points}`).join(", ")),
        cell("owner", a.owner || t("unknown")), cell("agentMode", a.mode),
        cell("agentState", h("span", { class: `v ${a.killed ? "no" : "ok"}` }, t(a.killed ? "killedState" : "runningState")))))),
      S.cost && table(["name", "spend", "valueUsd", "timeSaved", "blockedExposure"], S.cost.by_agent.map(a => h("tr", {},
        cell("name", h("strong", {}, a.agent_id)), cell("spend", `$${a.spend_usd}`), cell("valueUsd", `$${a.value_usd}`),
        cell("timeSaved", String(Math.round(a.value_usd / (S.cost.assumptions.hourly_usd || 1) * 10) / 10)),
        cell("blockedExposure", String(a.blocked_exposure))))),
      S.cost && h("p", { class: "dim" }, `${t("assumptions")}: $${S.cost.assumptions.hourly_usd}/h`)],
    cards: () => !S.cards ? [] : !S.cards.available ? [h("p", { class: "list empty" }, t("noCards"))] : [
      h("p", { class: "dim lead" }, t("cardsNote")),
      h("div", { class: "ov" }, S.cards.checks.map(c => {
        const worst = c.mismatches[0]?.severity, kind = { high: "no", medium: "wait", low: "wait" }[worst] || "ok";
        return h("div", { class: `card ${kind}` },
          h("div", { class: "head" }, verdict(kind, worst ? `${t("sev")[worst] ?? worst}: ${c.mismatches.length}` : t("cardOk")), h("p", {}, h("strong", {}, c.name), h("span", { class: "dim" }, ` · ${c.card_id} · ${short(c.card_hash)}`))),
          c.mismatches.length > 0 && h("div", {}, h("ul", {}, c.mismatches.map(m => h("li", {}, h("b", {}, `${t("sev")[m.severity] ?? m.severity}: `), m.detail)))),
          h("div", {}, h("dl", { class: "kv" },
            c.permitted.length > 0 && [h("dt", {}, t("cardPermitted")), h("dd", {}, c.permitted.map(i => i === "*" ? t("anyIntent") : within("acts", i)).join(", "))],
            Object.keys(c.used).length > 0 && [h("dt", {}, t("cardUsed")), h("dd", {}, Object.entries(c.used).map(([i, n]) => `${within("acts", i)} (${n})`).join(", "))],
            c.matched_agent && [h("dt", {}, t("cardSeenAs")), h("dd", {}, c.matched_agent)],
            c.observed_providers.length > 0 && [h("dt", {}, t("cardProviders")), h("dd", {}, c.observed_providers.join(", "))])));
      })),
      S.cards.agents_without_card?.length > 0 && h("div", { class: "card wait" }, h("div", {}, h("h3", {}, t("withoutCard")), h("p", {}, S.cards.agents_without_card.join(", ")))),
      (S.cards.warnings || []).length > 0 && h("div", { class: "card" }, h("div", {}, h("ul", {}, S.cards.warnings.map(w => h("li", { class: "dim" }, w)))))],
    agents: () => !S.inventory ? [] : !S.inventory.available ? [h("p", { class: "list empty" }, t("noInventory"))] : [
      h("p", { class: "dim lead" }, t("inventoryNote")), table(["name", "priority", "registry", "owner", "seen"], S.inventory.agents.map(a => h("tr", {},
        cell("name", h("strong", {}, a.name), h("div", { class: "dim" }, a.reasons.join("; "))), cell("priority", h("span", { class: `v ${a.priority === "high" ? "no" : a.priority === "low" ? "ok" : "wait"}` }, t(a.priority)), h("div", { class: "dim" }, a.priority_reasons.map(r => within("because", r)).join("; "))),
        cell("registry", t(a.registry_status)), cell("owner", a.owner || t("unknown")), cell("seen", a.sources.map(s => within("places", s)).join(", ")))))],
  };
  const split = cases => h("div", { class: `split${S.open ? " open" : ""}` }, list(cases), h("div", { class: "detail" }, S.open && h("a", { class: "btn back", href: `#${S.view}` }, t("back")), card()));

  const draw = () => {
    const focus = document.activeElement?.id, at = focus === "q" ? $("q").selectionStart : 0, note = $("note")?.value, noteFor = $("view").dataset.open;
    $("lang").textContent = t("lang"); $("title").textContent = t(S.view); document.title = `${t(S.view)} · Marshall X`;
    const waiting = S.cases.filter(c => tone(c) === "wait" && c.human).length;
    $("nav").replaceChildren(...Object.keys(VIEWS).map(v => h("a", { href: `#${v}`, "aria-current": v === S.view && "page" }, t(v), v === "waiting" && waiting > 0 && h("b", {}, waiting))));
    $("stop").textContent = t(S.stopped ? "release" : "stop");
    const bar = S.error || (S.stopped ? t("stopped") : demo ? t("sample") : "");
    $("notice").hidden = !bar; $("notice").textContent = bar; $("notice").className = S.error || S.stopped ? "bar warn" : "bar";
    $("view").className = S.open ? "open-case" : ""; $("view").dataset.open = S.open; $("view").replaceChildren(...VIEWS[S.view]());
    // The page refreshes by itself: do not take away what someone is typing.
    if (note && noteFor === S.open && $("note")) $("note").value = note;
    if (focus && $(focus) && document.activeElement !== $(focus)) { $(focus).focus({ preventScroll: true }); if (focus === "q") $("q").setSelectionRange(at, at); }
  };
  const load = async (keep = false) => {
    const open = S.open, view = S.view;
    try {
      const [cases, approvals, stop] = await Promise.all([api("/api/cases"), api("/api/approvals"), api("/api/kill-switch")]);
      S.cases = [...cases].sort((a, b) => a.created_at < b.created_at ? 1 : -1); S.approvals = approvals; S.stopped = stop.active;
      const timeline = open ? (await api(`/api/cases/${encodeURIComponent(open)}`)).timeline : null;
      if (view === "journal") S.journal = await api("/api/journal");
      if (view === "risk") { const [r, c] = await Promise.all([api("/api/agents"), api("/api/cost-value")]); S.risk = r; S.cost = c; }
      if (view === "agents" || view === "overview") S.inventory = await api("/api/inventory");
      if (view === "overview") S.overview = await api("/api/overview");
      if (view === "overview" || view === "activity") S.activity = await api("/api/activity");
      if (view === "cards") S.cards = await api("/api/agent-cards");
      if (view === "policies" || view === "editor") S.policies = S.policies && view === "editor" ? S.policies : await api("/api/policies");
      if (view === "editor" && S.edit.id && !S.edit.detail) { S.edit.detail = await api(`/api/policies/${encodeURIComponent(S.edit.id)}`); if (!S.edit.text) S.edit.text = S.edit.detail.yaml; }
      if (open !== S.open || view !== S.view) return;  // the person moved on while this was loading
      S.timeline = timeline;
      if (!keep) say();
    } catch (e) { say(e); }
    draw();
  };
  const go = () => {
    const at = location.hash.slice(1), id = at.startsWith("case-") ? at.slice(5) : "";
    if (id !== S.open) { S.timeline = null; S.replay = null; S.sig = null; }
    S.open = id; S.error = "";
    if (id) { if (!["decisions", "waiting"].includes(S.view)) S.view = "decisions"; } else S.view = VIEWS[at] ? at : "overview";
    draw(); load(); scrollTo(0, 0);
  };
  $("lang").addEventListener("click", () => { root.lang = root.lang === "ru" ? "en" : "ru"; try { store["mx-lang"] = root.lang; } catch { /* private mode */ } draw(); });
  $("stop").addEventListener("click", () => {
    const k = S.stopped ? "release" : "stop";
    $("ask-title").textContent = t(`${k}Title`); $("ask-text").textContent = t(`${k}Text`); $("ask-label").textContent = t("reason");
    $("ask-yes").textContent = t(k); $("ask-no").textContent = t("cancel"); $("ask-reason").value = ""; $("ask").returnValue = ""; $("ask").showModal();
  });
  $("ask").addEventListener("close", () => { if ($("ask").returnValue === "yes") act(() => api(S.stopped ? "/api/kill-switch/release" : "/api/kill-switch", { reason: $("ask-reason").value })); });
  addEventListener("hashchange", go); go();
  // the editor is not refreshed by the timer, so typing is never interrupted
  if (!demo) setInterval(() => { if (!document.hidden && !$("ask").open && S.view !== "editor") load(true); }, 15000);
}
