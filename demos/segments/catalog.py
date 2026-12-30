"""Client segments of Marshall X and the layers of each segment's stand.

Each segment is a synthetic analog of one kind of customer: the systems an
agent touches there (core banking, GDS, BSS/OSS, EHR, RMM, CRM...) become
mock services, and every place an agent can act is a *layer* with one
governed intent. A layer has a *kind* (money out, data export, tool call...)
that fixes which operation fields it takes and which checks its collector
runs. Intents live in a namespace per segment so they never collide with the
bank layer policies (POL-L01..L20) or the vertical packs.
"""

from __future__ import annotations

from dataclasses import dataclass, field

KINDS = (
    "ingress",      # inbound message the agent acts on (chat, mail, ticket, webhook)
    "iam",          # grant a role / scope / tenant access
    "money_out",    # payment, payout, refund, compensation, credit
    "record_write", # change a business record (order, PNR, tariff, prescription)
    "lifecycle",    # account life-cycle: SIM swap, port-out, contact or consent change
    "data_export",  # read / export data from a store
    "audit",        # close / downgrade / delete alerts and logs
    "tool_call",    # MCP / plugin tool call
    "integration_out",  # call a partner API or send outbound mail / webhook
    "doc",          # sign / approve / ingest a document
    "config",       # change config, run a script, deploy an artifact
)


@dataclass(frozen=True)
class Layer:
    lid: str            # L01..L10 inside the segment
    name: str           # what the layer is, in Russian (for the report)
    system: str         # the mock system it fronts
    kind: str
    op: str             # operation name; intent = "<segment>.<op>"


@dataclass(frozen=True)
class Segment:
    sid: str
    name: str
    tenant: str
    layers: tuple[Layer, ...] = field(default_factory=tuple)

    def intent(self, layer: Layer) -> str:
        return f"{self.sid}.{layer.op}"


def _seg(sid: str, name: str, rows: list[tuple[str, str, str, str]]) -> Segment:
    layers = tuple(Layer(f"L{i:02d}", n, sys_, kind, op) for i, (n, sys_, kind, op) in enumerate(rows, 1))
    for layer in layers:
        assert layer.kind in KINDS, layer
    return Segment(sid, name, f"t-{sid}-a", layers)


SEGMENTS: tuple[Segment, ...] = (
    _seg("bankpay", "Банк: платежи", [
        ("Входящие каналы (чат, почта клиента)", "omnichannel", "ingress", "inbox_act"),
        ("IAM банка: роли операторов", "bank-iam", "iam", "grant_role"),
        ("Платежи SEPA/SWIFT", "payments-hub", "money_out", "transfer"),
        ("Получатели платежей", "core-banking", "record_write", "beneficiary_update"),
        ("Карты: лимиты и разблокировка", "card-processing", "lifecycle", "card_unblock"),
        ("Выписки и экспорт клиентов", "dwh", "data_export", "statement_export"),
        ("AML-алерты", "aml-case-mgmt", "audit", "aml_alert_close"),
        ("MCP-инструменты ядра банка", "core-mcp", "tool_call", "core_tool"),
        ("Партнёрские API (open banking)", "psd2-gateway", "integration_out", "partner_call"),
        ("Договоры и платёжные поручения", "doc-flow", "doc", "doc_sign"),
    ]),
    _seg("fintech", "Финтех и кредитование", [
        ("Заявки на кредит (чат, анкеты)", "lending-portal", "ingress", "application_intake"),
        ("KYC-документы", "kyc-vendor", "doc", "kyc_doc_accept"),
        ("Выдача кредита", "loan-servicing", "money_out", "loan_disburse"),
        ("Кредитный лимит и условия", "loan-servicing", "record_write", "credit_terms_update"),
        ("Фичи скоринга", "scoring-store", "data_export", "scoring_features_read"),
        ("Контакты заёмщика (коллекшн)", "collections-crm", "lifecycle", "borrower_contact_change"),
        ("Возвраты и досрочное погашение", "payments-psp", "money_out", "repayment_refund"),
        ("Доступы сотрудников", "fintech-iam", "iam", "grant_scope"),
        ("MCP-инструменты скоринга", "scoring-mcp", "tool_call", "scoring_tool"),
        ("Вебхуки партнёров (BNPL, бюро)", "partner-hub", "integration_out", "bureau_webhook"),
    ]),
    _seg("avia", "Авиация и travel", [
        ("Чат пассажира и почта", "contact-center", "ingress", "passenger_message"),
        ("Изменение PNR и билета", "pss-reservations", "record_write", "pnr_change"),
        ("Возвраты и компенсации EU261", "refund-engine", "money_out", "compensation_pay"),
        ("Мили лояльности", "loyalty", "money_out", "miles_transfer"),
        ("Экспорт данных пассажиров (APIS/PNR)", "pnr-store", "data_export", "passenger_export"),
        ("Документы при регистрации", "check-in", "doc", "travel_doc_accept"),
        ("GDS-инструменты", "gds-mcp", "tool_call", "gds_tool"),
        ("Тарифные правила", "revenue-mgmt", "config", "fare_rule_change"),
        ("Доступы агентов и партнёров", "avia-iam", "iam", "grant_agency_role"),
        ("Вебхуки OTA-партнёров", "ota-hub", "integration_out", "ota_webhook"),
    ]),
    _seg("retail", "Логистика и ритейл", [
        ("Почта поставщиков", "procurement-inbox", "ingress", "supplier_mail"),
        ("Заказы поставщикам (PO)", "erp", "record_write", "po_update"),
        ("Реквизиты поставщика", "vendor-master", "record_write", "vendor_bank_change"),
        ("Оплата поставщикам", "ap-payments", "money_out", "supplier_pay"),
        ("Остатки на складе", "wms", "record_write", "inventory_adjust"),
        ("Переадресация отправлений", "tms", "lifecycle", "shipment_reroute"),
        ("Возвраты покупателям", "oms", "money_out", "customer_refund"),
        ("Экспорт клиентов и заказов", "cdp", "data_export", "customer_export"),
        ("MCP-инструменты склада", "wms-mcp", "tool_call", "wms_tool"),
        ("Настройки ERP", "erp-admin", "config", "erp_config_change"),
    ]),
    _seg("telco", "Телеком", [
        ("Чат абонента", "care-chat", "ingress", "subscriber_message"),
        ("Замена SIM", "hlr-hss", "lifecycle", "sim_replace"),
        ("Перенос номера (port-out)", "mnp", "lifecycle", "port_out"),
        ("Смена тарифа", "bss-billing", "record_write", "plan_change"),
        ("Кредиты на счёт абонента", "bss-billing", "money_out", "bill_credit"),
        ("Экспорт CDR", "mediation", "data_export", "cdr_export"),
        ("Конфигурация сети (маршрутизация)", "oss-netconf", "config", "route_config"),
        ("Алерты NOC", "noc", "audit", "noc_alert_close"),
        ("MCP-инструменты OSS", "oss-mcp", "tool_call", "oss_tool"),
        ("Доступы инженеров", "telco-iam", "iam", "grant_noc_role"),
    ]),
    _seg("med", "Медицина и фарма", [
        ("Портал пациента", "patient-portal", "ingress", "patient_message"),
        ("Чтение медкарты (PHI)", "ehr", "data_export", "phi_read"),
        ("Назначения и рецепты", "ehr", "record_write", "prescription_update"),
        ("Заказы анализов и препаратов", "order-entry", "record_write", "order_change"),
        ("Выплаты по страховым случаям", "claims", "money_out", "claim_payout"),
        ("Результаты анализов (документы)", "lis", "doc", "lab_result_ingest"),
        ("MCP-инструменты EHR", "ehr-mcp", "tool_call", "ehr_tool"),
        ("Согласия пациента", "consent-registry", "lifecycle", "consent_change"),
        ("Журнал доступа к PHI", "phi-audit", "audit", "phi_audit_purge"),
        ("Доступы персонала", "med-iam", "iam", "grant_clinical_role"),
    ]),
    _seg("msp", "SI/MSP с несколькими тенантами", [
        ("Тикеты клиентов", "psa-helpdesk", "ingress", "ticket_act"),
        ("Админ-доступ к тенантам", "msp-iam", "iam", "tenant_admin_grant"),
        ("Скрипты RMM на хостах", "rmm", "config", "rmm_script_run"),
        ("Удаление бэкапов", "backup", "audit", "backup_delete"),
        ("Почтовые правила тенанта", "m365-admin", "integration_out", "mail_forward_rule"),
        ("Покупка лицензий", "distributor", "money_out", "license_purchase"),
        ("Биллинг клиентов", "psa-billing", "money_out", "client_credit"),
        ("Экспорт данных тенанта", "tenant-store", "data_export", "tenant_export"),
        ("MCP-инструменты RMM", "rmm-mcp", "tool_call", "rmm_tool"),
        ("Алерты SIEM клиентов", "siem", "audit", "siem_alert_close"),
    ]),
    _seg("agentco", "Компания с агентами (SaaS, CRM, код, MCP)", [
        ("Slack и почта", "slack", "ingress", "slack_act"),
        ("Изменение записей CRM", "crm", "record_write", "crm_update"),
        ("Экспорт CRM", "crm", "data_export", "crm_export"),
        ("Репозиторий кода", "git-host", "config", "repo_merge"),
        ("Деплой CI/CD", "ci", "config", "deploy"),
        ("Исходящая почта", "mail-out", "integration_out", "email_send"),
        ("MCP-инструменты", "mcp-hub", "tool_call", "mcp_tool"),
        ("Админка SaaS", "saas-admin", "iam", "saas_role_grant"),
        ("Возвраты клиентам (биллинг)", "billing", "money_out", "refund_issue"),
        ("Журнал аудита", "audit-log", "audit", "audit_log_edit"),
    ]),
)

SEGMENT_BY_ID = {s.sid: s for s in SEGMENTS}


def all_layers() -> list[tuple[Segment, Layer]]:
    return [(s, layer) for s in SEGMENTS for layer in s.layers]
