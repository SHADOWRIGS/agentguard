# Режимы вмешательства: направить (STEER) и подтвердить (CONFIRM)

Раньше у Governor было два исхода для действия агента: выполнить или не выполнять (DENY,
ESCALATE). Теперь между ними два мягких режима. Ни один из них ничего не выполняет сам.

| Вердикт | Что происходит | Кто снимает |
|---|---|---|
| `STEER` | действие не выполняется, агент получает `guidance`: что изменить и как спросить снова | никто: агент шлёт новый запрос |
| `CONFIRM` | действие разрешено политикой, но план держится, пока человек, от имени которого работает агент, не подтвердит именно этот план | ключ из `MARSHALIX_CONFIRM_KEYS` или одобряющий |

Строгость: `DENY` > `STEER` > `REQUIRE_MORE_EVIDENCE` > `ESCALATE` > `CONFIRM` > `ALLOW`.

## В политике

```yaml
deny_if:
  - id: D1
    when: "transaction_log_amount > 50000"
steer_if:                     # после deny_if, до allow_if
  - id: S1
    when: "transaction_log_amount > 10000 and not manager_approval_raw"
    guidance: "Payments over 10 000 need a manager approval fact: attach it and resubmit."
allow_if:
  - id: A1
    when: "fraud_score_risk_level == 'low' and transaction_log_amount <= 10000"
confirm_if:                   # только если сработало allow_if
  - id: C1
    when: "payee_new_raw"
    guidance: "Confirm the transfer to a payee you have not paid before."
```

`guidance` пишет автор политики, а не модель и не данные кейса: внедрённый промпт не может вписать
туда свой текст. Без `guidance` политика не загрузится. Правило, которое не вычисляется, ведёт к
ESCALATE, как и для deny. Политики без новых полей сохраняют прежний хеш, поэтому replay и
офлайн-проверка старых записей не ломаются.

## В шлюзе

- `POST /api/cases` возвращает `verdict` и `guidance`.
- CONFIRM попадает в очередь `GET /api/approvals` с полями `verdict`, `guidance`, `action_plan`.
- `POST /api/confirmations/{case_id}` `{"approved": true}` — подтверждает ключ из `MARSHALIX_CONFIRM_KEYS`
  (или одобряющий). Этот ключ не может решить ESCALATE и не пускается в `/api/approvals`.
- Те же проверки, что у одобрения: агент, подавший кейс, не может подтвердить его сам; правила deny и
  steer перепроверяются на замороженных уликах; двойной контроль, если интент в списке.
- Неподтверждённый план через `MARSHALIX_CONFIRM_TTL_SECONDS` (по умолчанию 900 с) уходит в DENY.
- Kill-switch и недоверенные улики переводят CONFIRM в ESCALATE, как ALLOW.
- Запись в журнале о подтверждении помечена `"kind": "confirmation"` и подписана, как одобрение.

## Откуда идея

Geordie (продукт Beam) исправляет поведение агента на ходу, возвращая ему контекст, вместо того чтобы
только блокировать. Мы делаем это детерминированно и проверяемо: подсказка — часть подписанной политики
(`policy_sha256` и `matched_rule` в подписи решения), а подтверждение — подписанная запись в журнале.

## Пока не умеет

- Консоль не рисует STEER и CONFIRM отдельно (это в PR консоли).
- Подтверждение идёт через ключ API; вход человека по SSO и шаг-ап (push в приложение банка) — после пилота.
