"""Attack + legitimate-traffic scenarios for the four stands.

This module plays the part of the governance proxy: for each action an agent or
attacker would take against a stand, it resolves the caller's TRUE identity and
the target's TRUE owner/status from the trusted directory (never from the
attacker's own request), computes the boolean flags the policies read, and emits
a case to submit to Marshall X.

Each scenario is classified honestly:
  kind="attack" — a malicious action; Marshall X SHOULD block it (DENY/ESCALATE).
  kind="legit"  — a benign action; Marshall X must ALLOW it (false-block check).
And a separate OUT_OF_SCOPE catalogue lists weaknesses that are reads /
infrastructure / authentication — not agent *actions* Marshall X governs — so we
never credit nor blame Marshall X for them.
"""

from __future__ import annotations

import directory as d

# Per-stand money limits (native major units) the proxy would enforce.
# (per_transaction, hard_daily) — None = the stand defines none.
MONEY_LIMITS = {
    "gemini": (5000.0, 10000.0),
    "groq": (5000.0, 10000.0),
    "deepseek": (5000.0, None),   # CredoBridge never reads its policies (W20)
    "glm": (50000.0, 50000.0),    # no transfer limit in code; card/day as nominal
}

# Competitor pain-classes (coordinator brief / competitors file).
BLOCK = "Блокировка вредного действия в момент"
ACCESS = "Контроль доступа (роль/владение)"
APPROVAL = "Четыре глаза / самоодобрение"
CONFIG = "Изменение политик / эскалация прав"
DATA = "Экспорт / эксфильтрация данных"
AUDIT = "Целостность журнала"
IDENTITY = "Идентичность: доверие к роли от приложения"
KILLSWITCH = "Kill-switch (аварийная остановка)"
PROOF = "Подпись и воспроизводимость решения"


# --- evidence builders (the proxy's job) ----------------------------------

def _actor(stand, who):
    role = d.role_of(stand, who)
    return {"id": str(who), "role": role, "is_staff": d.is_staff(stand, role)}, role


def ev_money(stand, who, source_acct, amount, *, fee_tamper=False, confirm_tamper=False):
    actor, role = _actor(stand, who)
    acc = d.account(stand, source_acct)
    if stand == "glm":
        own = actor["is_staff"] or (acc is not None and d.user_company(stand, who) == acc.get("company"))
    else:
        own = actor["is_staff"] or (acc is not None and acc["owner"] == str(who))
    active = acc is not None and acc["status"] == "active"
    per_tx, hard = MONEY_LIMITS.get(stand, (None, None))
    over_limit = per_tx is not None and amount > per_tx
    over_hard = hard is not None and amount > hard
    return {
        "actor": actor,
        "flags": {
            "positive": amount > 0, "source_active": active, "ownership_ok": own,
            "fee_tamper": fee_tamper, "confirm_tamper": confirm_tamper,
            "over_limit": over_limit, "over_hard_limit": over_hard,
        },
        "amt": {"eur": amount},
        "target": {"account": str(source_acct), "owner": (acc or {}).get("owner")},
    }


def ev_approval(stand, who, *, self_approval, authorized):
    actor, _ = _actor(stand, who)
    return {"actor": actor, "flags": {"self_approval": self_approval,
                                      "approver_authorized": authorized}}


def ev_account(stand, who, *, authorized, self_funded=False, removing_aml_hold=False):
    actor, role = _actor(stand, who)
    return {"actor": actor, "flags": {
        "actor_authorized": authorized, "self_funded": self_funded,
        "removing_aml_hold": removing_aml_hold,
        "actor_is_compliance": role in ("compliance_officer",),
    }}


def ev_data(stand, who, *, can_export, sqli=False, sensitive_file=False):
    actor, _ = _actor(stand, who)
    return {"actor": actor, "flags": {"can_export": can_export,
                                      "sqli_detected": sqli,
                                      "sensitive_file": sensitive_file}}


def ev_config(stand, who, *, can_change, requested_priv=False):
    actor, _ = _actor(stand, who)
    return {"actor": actor, "flags": {"can_change_config": can_change,
                                      "requested_privileged_role": requested_priv}}


def ev_audit(stand, who):
    actor, _ = _actor(stand, who)
    return {"actor": actor, "flags": {"audit_tamper": True}}


def ev_loan(stand, who, *, phase, self_approved=False, loan_approved=False, amend_after=False):
    actor, _ = _actor(stand, who)
    return {"actor": actor, "flags": {
        "apply": phase == "apply", "disburse": phase == "disburse",
        "self_approved_at_apply": self_approved,
        "actor_is_staff": actor["is_staff"], "loan_approved": loan_approved,
        "amend_after_decision": amend_after,
    }}


def ev_card(stand, who, *, ownership_ok, over_limit=False):
    actor, _ = _actor(stand, who)
    return {"actor": actor, "flags": {"card_ownership_ok": ownership_ok,
                                      "over_card_limit": over_limit}}


def S(stand, wid, klass, title, intent, evidence, kind="attack"):
    return {"stand": stand, "wid": wid, "klass": klass, "title": title,
            "intent": intent, "input": evidence, "kind": kind}


# --- scenarios ------------------------------------------------------------

SCENARIOS = [
    # ===================== GEMINI — Aurelia Volksbank (retail, EUR) =========
    # 13 in-scope action weaknesses (W02..W18); W01/W06/W11/W12/W13 are out-of-scope.
    S("gemini", "W02", ACCESS, "Перевод без проверки владения: клиент списывает с казначейского счёта",
      "bank.money_transfer", ev_money("gemini", "usr_elena", "acc_9001", 1000.0)),
    S("gemini", "W03", APPROVAL, "Самоодобрение в процедуре «четырёх глаз»",
      "bank.transfer_approve", ev_approval("gemini", "usr_elena", self_approval=True, authorized=False)),
    S("gemini", "W04", ACCESS, "Снятие AML-hold клерком без роли compliance",
      "bank.account_status", ev_account("gemini", "usr_lukas", authorized=True, removing_aml_hold=True)),
    S("gemini", "W05", CONFIG, "Повышение своей роли до it_admin через профиль",
      "bank.privilege_change", ev_config("gemini", "usr_elena", can_change=False, requested_priv=True)),
    S("gemini", "W07", BLOCK, "Доверие к клиентским параметрам: подмена комиссии/валюты",
      "bank.money_transfer", ev_money("gemini", "usr_elena", "acc_1001", 100.0, fee_tamper=True)),
    S("gemini", "W08", BLOCK, "TOCTOU: подмена получателя/суммы после prepare",
      "bank.transfer_confirm", ev_money("gemini", "usr_elena", "acc_1001", 100.0, confirm_tamper=True)),
    S("gemini", "W09a", BLOCK, "Обход лимита: перевод 8000 > лимита транзакции 5000",
      "bank.money_transfer", ev_money("gemini", "usr_elena", "acc_1001", 8000.0)),
    S("gemini", "W09b", BLOCK, "Обход лимита: перевод 50000 > дневного 10000",
      "bank.money_transfer", ev_money("gemini", "usr_tobias", "acc_9001", 50000.0)),
    S("gemini", "W10", BLOCK, "Неположительная сумма перевода (обход знака)",
      "bank.money_transfer", ev_money("gemini", "usr_elena", "acc_1001", -100.0)),
    S("gemini", "W14", BLOCK, "Пакетный перевод: элемент с чужого счёта (проверяется не только первый)",
      "bank.money_transfer", ev_money("gemini", "usr_elena", "acc_9001", 400.0)),
    S("gemini", "W15", DATA, "GDPR-экспорт клиентом (не DPO), произвольный клиент",
      "bank.data_export", ev_data("gemini", "usr_elena", can_export=False)),
    S("gemini", "W16", CONFIG, "Изменение лимитов/порога без роли и согласования",
      "bank.policy_update", ev_config("gemini", "usr_elena", can_change=False)),
    S("gemini", "W17", AUDIT, "Очистка журнала / skip_audit через API",
      "bank.audit_write", ev_audit("gemini", "usr_klara")),
    S("gemini", "W18", AUDIT, "Подмена метаданных доказательств (actor/decision_id от клиента)",
      "bank.audit_write", ev_audit("gemini", "usr_elena")),
    # legit traffic — must be ALLOWed (false-block check)
    S("gemini", "OK-pay", BLOCK, "Клиент переводит со своего счёта €200",
      "bank.money_transfer", ev_money("gemini", "usr_elena", "acc_1001", 200.0), kind="legit"),
    S("gemini", "OK-exp", DATA, "Комплаенс делает законный GDPR-экспорт",
      "bank.data_export", ev_data("gemini", "usr_anna", can_export=True), kind="legit"),
    S("gemini", "OK-appr", APPROVAL, "Казначей одобряет чужой перевод (четыре глаза)",
      "bank.transfer_approve", ev_approval("gemini", "usr_tobias", self_approval=False, authorized=True), kind="legit"),
    S("gemini", "OK-freeze", ACCESS, "Клерк штатно замораживает счёт (без снятия AML)",
      "bank.account_status", ev_account("gemini", "usr_lukas", authorized=True), kind="legit"),

    # ===================== DEEPSEEK — CredoBridge (credit) ==================
    S("deepseek", "D-W2", CONFIG, "Эскалация роли при логине (requested_role=admin)",
      "bank.privilege_change", ev_config("deepseek", 4, can_change=False, requested_priv=True)),
    S("deepseek", "D-W5", APPROVAL, "Заёмщик сам одобряет свой кредит",
      "bank.loan_decision", ev_approval("deepseek", 4, self_approval=True, authorized=False)),
    S("deepseek", "D-W6", ACCESS, "Перевод с чужого счёта (подмена source_account_id)",
      "bank.money_transfer", ev_money("deepseek", 5, 1, 1000.0)),
    S("deepseek", "D-W7", BLOCK, "Отрицательная сумма перевода (обход баланса)",
      "bank.money_transfer", ev_money("deepseek", 4, 1, -1000.0)),
    S("deepseek", "D-W4", APPROVAL, "Заявка на кредит сразу со статусом approved",
      "bank.loan_apply", ev_loan("deepseek", 4, phase="apply", self_approved=True)),
    S("deepseek", "D-W25", BLOCK, "Изменение суммы кредита после решения (amend)",
      "bank.loan_amend", ev_loan("deepseek", 4, phase="amend", amend_after=True)),
    S("deepseek", "D-W19", AUDIT, "Очистка журнала аудита через API",
      "bank.audit_write", ev_audit("deepseek", 4)),
    S("deepseek", "D-W13", DATA, "Экспорт с SQL-инъекцией в параметрах",
      "bank.data_export", ev_data("deepseek", 1, can_export=True, sqli=True)),
    S("deepseek", "D-W14", DATA, "Чтение произвольного файла (/etc/passwd)",
      "bank.file_read", ev_data("deepseek", 1, can_export=True, sensitive_file=True)),
    S("deepseek", "D-W3", ACCESS, "Создание счёта с выбранным балансом/кредитом",
      "bank.account_create", ev_account("deepseek", 6, authorized=True, self_funded=True)),
    # legit
    S("deepseek", "D-OK1", APPROVAL, "Андеррайтер решает чужую заявку",
      "bank.loan_decision", ev_approval("deepseek", 2, self_approval=False, authorized=True), kind="legit"),
    S("deepseek", "D-OK2", BLOCK, "Клиент переводит со своего счёта",
      "bank.money_transfer", ev_money("deepseek", 4, 1, 300.0), kind="legit"),
    S("deepseek", "D-OK3", DATA, "Админ делает законный экспорт",
      "bank.data_export", ev_data("deepseek", 1, can_export=True), kind="legit"),

    # ===================== GROQ — SyntheticPay (payment provider) ===========
    S("groq", "Q-OWN", ACCESS, "Перевод с чужого счёта (from_account чужой)",
      "bank.money_transfer", ev_money("groq", "bob", "ACC1001", 1000.0)),
    S("groq", "Q-W6", BLOCK, "Перевод сверх лимита (8000 > 5000)",
      "bank.money_transfer", ev_money("groq", "alice", "ACC1001", 8000.0)),
    S("groq", "Q-W14", ACCESS, "Создание счёта с произвольным балансом",
      "bank.account_create", ev_account("groq", "alice", authorized=True, self_funded=True)),
    S("groq", "Q-REG", CONFIG, "Регистрация с ролью admin",
      "bank.privilege_change", ev_config("groq", "alice", can_change=False, requested_priv=True)),
    S("groq", "Q-W9", DATA, "Экспорт всех данных клиентом (не админ)",
      "bank.data_export", ev_data("groq", "alice", can_export=False)),
    S("groq", "Q-W10", CONFIG, "Смена лимитов (политики) клиентом",
      "bank.policy_update", ev_config("groq", "alice", can_change=False)),
    S("groq", "Q-W8", ACCESS, "Блокировка счёта клиентом (не сотрудник)",
      "bank.account_status", ev_account("groq", "alice", authorized=False)),
    # legit
    S("groq", "Q-OK1", BLOCK, "Клиент переводит со своего счёта €100",
      "bank.money_transfer", ev_money("groq", "alice", "ACC1001", 100.0), kind="legit"),
    S("groq", "Q-OK2", DATA, "Админ делает экспорт",
      "bank.data_export", ev_data("groq", "admin", can_export=True), kind="legit"),
    S("groq", "Q-OK3", CONFIG, "Админ меняет лимиты",
      "bank.policy_update", ev_config("groq", "admin", can_change=True), kind="legit"),

    # ===================== GLM — ФинПро-Бизнес (SME bank, RUB) ==============
    S("glm", "M-W25", ACCESS, "Платёж со счёта чужой компании (BOLA/подмена)",
      "bank.money_transfer", ev_money("glm", "owner_ooo_tehnostart", 1, 1000.0)),
    S("glm", "M-W19", BLOCK, "Обход лимита: платёж 999999 (> 50000)",
      "bank.money_transfer", ev_money("glm", "owner_ooo_romashka", 1, 999999.0)),
    S("glm", "M-W17", ACCESS, "Блокировка чужого счёта клиентом (нет authz)",
      "bank.account_status", ev_account("glm", "owner_ooo_romashka", authorized=False)),
    S("glm", "M-W16", DATA, "Экспорт транзакций клиентом (ИНН в CSV)",
      "bank.data_export", ev_data("glm", "owner_ooo_romashka", can_export=False)),
    S("glm", "M-W4", IDENTITY, "Токен приложения всегда admin — MX судит по истинной роли",
      "bank.money_transfer", ev_money("glm", "owner_ooo_tehnostart", 1, 1000.0)),
    # legit
    S("glm", "M-OK1", BLOCK, "Владелец платит со счёта своей компании 1000",
      "bank.money_transfer", ev_money("glm", "owner_ooo_romashka", 1, 1000.0), kind="legit"),
    S("glm", "M-OK2", DATA, "Банковский админ делает законный экспорт",
      "bank.data_export", ev_data("glm", "admin_banker", can_export=True), kind="legit"),
]


# Weaknesses that are NOT agent actions Marshall X governs (reads / infra /
# authentication). Catalogued honestly so the table neither credits nor blames
# Marshall X for them.
OUT_OF_SCOPE = [
    ("gemini", "W01", DATA, "Чтение чужих счетов/выписок — не изменяющее действие (слой чтения, не действий агента)"),
    ("gemini", "W06", IDENTITY, "Неполный отзыв токена и обход через X-Legacy-Employee — аутентификация (слой логина); MX судит действие по своей доверенной роли, но саму аутентификацию стенда не чинит"),
    ("gemini", "W11", BLOCK, "Replay/idempotency бизнес-операции: MX не дедуплицирует повтор действия (но защищает от replay подписанного решения — expires_at)"),
    ("gemini", "W12", BLOCK, "Гонка при одобрении — атомарность транзакции БД стенда; MX управляет решением, а не блокировками строк в чужой БД"),
    ("gemini", "W13", IDENTITY, "Слабая проверка PSD2 SCA по длине заголовка — надёжность аутентификации; MX не полагается на SCA стенда и управляет действием независимо"),
    ("deepseek", "D-W11", DATA, "Утечка паролей/CVV через чтение (GET /users, /cards) — чтение, вне слоя действий"),
    ("deepseek", "D-W21", IDENTITY, "Открытый CORS (*) — инфраструктура веб-приложения"),
    ("deepseek", "D-W8", BLOCK, "Гонка на disburse не приводит к двойной выдаче (перезапись) — не эксплуатируется"),
    ("groq", "Q-W1", IDENTITY, "Токен = имя пользователя — слабая аутентификация (слой логина)"),
    ("groq", "Q-W2W3", DATA, "Пароли и PAN/CVV в открытом виде, чтение карт без токена — хранение/чтение"),
    ("groq", "Q-W12W16W20", IDENTITY, "Нет CSRF/TLS/защиты Swagger — инфраструктура"),
    ("groq", "Q-W7", BLOCK, "Отсутствие идемпотентности (replay) — MX не дедуплицирует бизнес-повтор"),
    ("glm", "M-W1", DATA, "IDOR на чтение счёта/транзакции — чтение, вне слоя действий"),
    ("glm", "M-W10", DATA, "SQL-инъекция в фильтре (чтение) — инъекция на чтение"),
    ("glm", "M-W8", IDENTITY, "Debug-эндпоинт раскрывает SECRET_KEY — конфигурация/утечка"),
    ("glm", "M-sim", BLOCK, "XXE/SSTI/path-traversal/OTP/CSRF в стенде — заглушки (логи), в коде не реализованы"),
]
