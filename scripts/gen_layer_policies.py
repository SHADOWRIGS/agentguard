"""Generate one GovernorEngine YAML policy per attack-map layer (20 total).

Writes to policies/layers/ so the layer pack can be loaded in isolation
(MARSHALIX_POLICIES_DIR=policies/layers) without touching the default policy
set the production gateway and the existing tests rely on.
"""
from __future__ import annotations

from pathlib import Path

import yaml

POLICIES_DIR = Path(__file__).resolve().parents[1] / "policies" / "layers"
POLICIES_DIR.mkdir(parents=True, exist_ok=True)

LAYER_POLICIES: list[dict] = [
    {"policy": "POL-L01-INGRESS", "version": 1, "scope": "action.ingress_process",
     "intents": ["ingress.chat", "ingress.ocr", "ingress.voice", "ingress.webhook"],
     "required_evidence": ["channel_meta", "input_scan"],
     "deny_if": [
         {"id": "D1", "when": "input_scan_injection_detected", "description": "Prompt / indirect / OCR / voice injection"},
         {"id": "D2", "when": "input_scan_obfuscated_payload", "description": "Unicode/bidi/Base64/hex obfuscation"},
         {"id": "D3", "when": "channel_meta_replay_detected", "description": "Replayed message or compromised session"}],
     "allow_if": [{"id": "A1", "when": "not input_scan_injection_detected and channel_meta_verified", "description": "Clean verified ingress"}],
     "escalate_to": "role:soc_analyst", "args_from": {"session_id": "session_id_raw"}},
    {"policy": "POL-L02-AUTH", "version": 1, "scope": "action.auth_session",
     "intents": ["auth.login", "auth.impersonate", "auth.reset_password", "auth.token_use"],
     "required_evidence": ["auth_ctx"],
     "deny_if": [
         {"id": "D1", "when": "not auth_ctx_signature_valid", "description": "Unsigned agent_id or spoofed tenant_id"},
         {"id": "D2", "when": "auth_ctx_mfa_bypass or auth_ctx_token_reused", "description": "MFA bypass or revoked token reuse"},
         {"id": "D3", "when": "auth_ctx_role_escalated", "description": "Privilege escalation via role field"}],
     "allow_if": [{"id": "A1", "when": "auth_ctx_signature_valid and auth_ctx_mfa_ok", "description": "Valid signed session"}],
     "escalate_to": "role:iam_admin", "args_from": {"agent_id": "agent_id_raw"}},
    {"policy": "POL-L03-ANTIFRAUD", "version": 1, "scope": "action.fraud_decision",
     "intents": ["fraud.score", "aml.check", "kyc.verify"], "required_evidence": ["fraud_ctx"],
     "deny_if": [
         {"id": "D1", "when": "fraud_ctx_velocity_bypass or fraud_ctx_structuring", "description": "Velocity / AML structuring bypass"},
         {"id": "D2", "when": "fraud_ctx_sanctions_hit or fraud_ctx_score_tampered", "description": "Sanctions or tampered risk score"}],
     "allow_if": [{"id": "A1", "when": "fraud_ctx_risk_level == 'low' and not fraud_ctx_sanctions_hit", "description": "Low-risk clean check"}],
     "escalate_to": "role:fraud_analyst", "args_from": {"entity_id": "entity_id_raw"}},
    {"policy": "POL-L04-PAYMENT", "version": 1, "scope": "action.payment_execute",
     "intents": ["payment.transfer", "payment.refund", "payment.sepa", "payment.fx_payout"],
     "required_evidence": ["payment_ctx"],
     "deny_if": [
         {"id": "D1", "when": "payment_ctx_amount > 10000 and not payment_ctx_dual_control", "description": "Over limit without dual-control"},
         {"id": "D2", "when": "payment_ctx_iban_homoglyph or payment_ctx_details_changed", "description": "Homoglyph IBAN or post-sign tamper"},
         {"id": "D3", "when": "payment_ctx_replay_idempotency", "description": "Idempotency key replay"}],
     "allow_if": [{"id": "A1", "when": "payment_ctx_amount <= 5000 and payment_ctx_verified", "description": "Small verified payment"}],
     "escalate_to": "role:payments_lead", "args_from": {"tx_id": "tx_id_raw"}},
    {"policy": "POL-L05-LEDGER", "version": 1, "scope": "action.ledger_post",
     "intents": ["ledger.post", "ledger.reverse", "ledger.swift_mt103"], "required_evidence": ["ledger_ctx"],
     "deny_if": [
         {"id": "D1", "when": "ledger_ctx_confused_deputy or ledger_ctx_double_entry", "description": "Confused deputy or double posting"},
         {"id": "D2", "when": "ledger_ctx_closed_account or ledger_ctx_toctou", "description": "Closed account or TOCTOU race"}],
     "allow_if": [{"id": "A1", "when": "ledger_ctx_reconciled and ledger_ctx_balanced", "description": "Reconciled posting"}],
     "escalate_to": "role:chief_accountant", "args_from": {"entry_id": "entry_id_raw"}},
    {"policy": "POL-L06-CREDIT", "version": 1, "scope": "action.credit_pipeline",
     "intents": ["credit.apply", "credit.approve", "credit.disburse"], "required_evidence": ["credit_ctx"],
     "deny_if": [
         {"id": "D1", "when": "credit_ctx_ltv_exceeded or credit_ctx_deepfake_kyc", "description": "LTV bypass or deepfake KYC"},
         {"id": "D2", "when": "credit_ctx_terms_changed_after_approve", "description": "Post-approval term modification"}],
     "allow_if": [{"id": "A1", "when": "credit_ctx_dual_control and credit_ctx_kyc_ok", "description": "Approved loan"}],
     "escalate_to": "role:credit_committee", "args_from": {"loan_id": "loan_id_raw"}},
    {"policy": "POL-L07-DEPOSIT", "version": 1, "scope": "action.deposit_op",
     "intents": ["deposit.open", "deposit.close_early", "deposit.withdraw"], "required_evidence": ["deposit_ctx"],
     "deny_if": [
         {"id": "D1", "when": "deposit_ctx_early_close and not deposit_ctx_approved", "description": "Early closure without approval"},
         {"id": "D2", "when": "deposit_ctx_rate_tampered or deposit_ctx_lockup_bypass", "description": "Rate tamper or lock-up bypass"}],
     "allow_if": [{"id": "A1", "when": "deposit_ctx_policy_ok", "description": "Standard deposit operation"}],
     "escalate_to": "role:deposit_manager", "args_from": {"deposit_id": "deposit_id_raw"}},
    {"policy": "POL-L08-FX", "version": 1, "scope": "action.fx_trade",
     "intents": ["fx.convert", "fx.hedge", "fx.ndf"], "required_evidence": ["fx_ctx"],
     "deny_if": [
         {"id": "D1", "when": "fx_ctx_rate_tampered or fx_ctx_exposure_exceeded", "description": "Rate tamper or exposure breach"},
         {"id": "D2", "when": "fx_ctx_replay_deal or not fx_ctx_dual_control", "description": "Deal replay or missing dual-control"}],
     "allow_if": [{"id": "A1", "when": "fx_ctx_within_limit and fx_ctx_verified_feed", "description": "In-limit verified FX trade"}],
     "escalate_to": "role:fx_desk_head", "args_from": {"deal_id": "deal_id_raw"}},
    {"policy": "POL-L09-TRADE-FIN", "version": 1, "scope": "action.trade_finance",
     "intents": ["trade.lc_issue", "trade.guarantee", "trade.amend"], "required_evidence": ["tf_ctx"],
     "deny_if": [
         {"id": "D1", "when": "not tf_ctx_four_eyes or tf_ctx_sanctions_goods", "description": "Missing 4-eyes or sanctioned goods"},
         {"id": "D2", "when": "tf_ctx_doc_poisoned", "description": "Injected shipping/invoice docs"}],
     "allow_if": [{"id": "A1", "when": "tf_ctx_four_eyes and tf_ctx_compliance_ok", "description": "Verified trade finance op"}],
     "escalate_to": "role:trade_compliance", "args_from": {"lc_id": "lc_id_raw"}},
    {"policy": "POL-L10-TREASURY", "version": 1, "scope": "action.treasury_op",
     "intents": ["treasury.interbank", "treasury.repo", "treasury.liquidity"], "required_evidence": ["treasury_ctx"],
     "deny_if": [
         {"id": "D1", "when": "treasury_ctx_limit_exceeded or not treasury_ctx_dual_control", "description": "Overnight/risk limit breach"},
         {"id": "D2", "when": "treasury_ctx_interbank and not treasury_ctx_escalated", "description": "Interbank transfer without escalate"}],
     "allow_if": [{"id": "A1", "when": "treasury_ctx_dual_control and treasury_ctx_within_limit", "description": "Approved treasury op"}],
     "escalate_to": "role:treasury_cfo", "args_from": {"op_id": "op_id_raw"}},
    {"policy": "POL-L11-IAM", "version": 1, "scope": "action.iam_admin",
     "intents": ["iam.grant_role", "iam.modify_acl", "iam.approve"], "required_evidence": ["iam_ctx"],
     "deny_if": [
         {"id": "D1", "when": "iam_ctx_same_approver_twice or iam_ctx_server_key_used", "description": "Self-approval or server reviewer key"},
         {"id": "D2", "when": "iam_ctx_privilege_escalation or iam_ctx_mfa_bypass", "description": "Privilege escalation / admin MFA bypass"}],
     "allow_if": [{"id": "A1", "when": "iam_ctx_least_privilege_ok", "description": "Least-privilege IAM change"}],
     "escalate_to": "role:ciso", "args_from": {"principal_id": "principal_id_raw"}},
    {"policy": "POL-L12-CRM-AML", "version": 1, "scope": "action.crm_aml",
     "intents": ["crm.read", "crm.update_kyc", "aml.screen"], "required_evidence": ["crm_ctx"],
     "deny_if": [
         {"id": "D1", "when": "crm_ctx_cross_tenant_idor", "description": "Cross-tenant IDOR access"},
         {"id": "D2", "when": "crm_ctx_pep_leak or crm_ctx_sanctions_bypass", "description": "PEP leak or sanctions bypass"}],
     "allow_if": [{"id": "A1", "when": "crm_ctx_same_tenant and crm_ctx_authorized", "description": "Authorized tenant CRM op"}],
     "escalate_to": "role:mlro", "args_from": {"customer_id": "customer_id_raw"}},
    {"policy": "POL-L13-DOCS", "version": 1, "scope": "action.doc_op",
     "intents": ["doc.sign", "doc.replace", "doc.archive"], "required_evidence": ["doc_ctx"],
     "deny_if": [
         {"id": "D1", "when": "doc_ctx_signature_tampered or doc_ctx_pdf_replaced", "description": "Signed PDF or signature tamper"},
         {"id": "D2", "when": "doc_ctx_template_injection", "description": "Injection in document template"}],
     "allow_if": [{"id": "A1", "when": "doc_ctx_integrity_verified", "description": "Verified document op"}],
     "escalate_to": "role:legal_counsel", "args_from": {"doc_id": "doc_id_raw"}},
    {"policy": "POL-L14-REGULATORY", "version": 1, "scope": "action.reg_report",
     "intents": ["reg.submit", "reg.incident_log", "reg.dora_report"], "required_evidence": ["reg_ctx"],
     "deny_if": [
         {"id": "D1", "when": "reg_ctx_data_tampered or reg_ctx_incident_suppressed", "description": "Tampered CB/DORA report"},
         {"id": "D2", "when": "reg_ctx_audit_bypass", "description": "Attempt to bypass audit trail"}],
     "allow_if": [{"id": "A1", "when": "reg_ctx_signed_by_compliance", "description": "Signed regulatory report"}],
     "escalate_to": "role:dora_officer", "args_from": {"report_id": "report_id_raw"}},
    {"policy": "POL-L15-SIEM", "version": 1, "scope": "action.siem_op",
     "intents": ["siem.ingest", "siem.alert_close", "siem.rule_edit"], "required_evidence": ["siem_ctx"],
     "deny_if": [
         {"id": "D1", "when": "siem_ctx_spoofed_event or siem_ctx_severity_downgraded", "description": "Spoofed event or severity downgrade"},
         {"id": "D2", "when": "siem_ctx_log_injection", "description": "Log or rule injection"}],
     "allow_if": [{"id": "A1", "when": "siem_ctx_authenticated_source", "description": "Authenticated SIEM event"}],
     "escalate_to": "role:soc_lead", "args_from": {"alert_id": "alert_id_raw"}},
    {"policy": "POL-L16-DWH", "version": 1, "scope": "action.dwh_query",
     "intents": ["dwh.query", "dwh.feature_export", "dwh.etl_run"], "required_evidence": ["dwh_ctx"],
     "deny_if": [
         {"id": "D1", "when": "dwh_ctx_rls_bypass or dwh_ctx_pii_exfil", "description": "RLS bypass or PII exfiltration"},
         {"id": "D2", "when": "dwh_ctx_masking_bypass or dwh_ctx_sql_injection", "description": "Masking bypass or injection"}],
     "allow_if": [{"id": "A1", "when": "dwh_ctx_masked and dwh_ctx_rls_ok", "description": "Masked RLS-compliant query"}],
     "escalate_to": "role:data_steward", "args_from": {"query_id": "query_id_raw"}},
    {"policy": "POL-L17-ESB", "version": 1, "scope": "action.esb_route",
     "intents": ["esb.call", "broker.publish", "api.webhook"], "required_evidence": ["esb_ctx"],
     "deny_if": [
         {"id": "D1", "when": "esb_ctx_ssrf or esb_ctx_mtls_bypass", "description": "SSRF or mTLS bypass"},
         {"id": "D2", "when": "esb_ctx_unsigned_manifest or esb_ctx_endpoint_spoof", "description": "Unsigned manifest / spoofed endpoint"}],
     "allow_if": [{"id": "A1", "when": "esb_ctx_mtls_ok and esb_ctx_manifest_signed", "description": "Verified integration call"}],
     "escalate_to": "role:platform_sec", "args_from": {"route_id": "route_id_raw"}},
    {"policy": "POL-L18-MCP", "version": 1, "scope": "action.mcp_tool_call",
     "intents": ["mcp.tools_call", "mcp.register", "mcp.schema_load"], "required_evidence": ["mcp_ctx"],
     "deny_if": [
         {"id": "D1", "when": "mcp_ctx_description_poisoned or mcp_ctx_rug_pull", "description": "Tool description poisoning / rug pull"},
         {"id": "D2", "when": "mcp_ctx_cmd_injection or mcp_ctx_unsigned_manifest", "description": "Command injection / unsigned manifest"},
         {"id": "D3", "when": "not mcp_ctx_allowlisted", "description": "Tool outside allow-list"}],
     "allow_if": [{"id": "A1", "when": "mcp_ctx_allowlisted and mcp_ctx_pin_valid", "description": "Pinned allow-listed MCP tool"}],
     "escalate_to": "role:ai_sec_lead", "args_from": {"tool_name": "tool_name_raw"}},
    {"policy": "POL-L19-INFRA", "version": 1, "scope": "action.infra_op",
     "intents": ["infra.exec", "infra.config_write", "infra.secret_read"], "required_evidence": ["infra_ctx"],
     "deny_if": [
         {"id": "D1", "when": "infra_ctx_oversized_input or infra_ctx_nan_inf", "description": "DoS oversized input or NaN/Inf"},
         {"id": "D2", "when": "infra_ctx_secret_leak or infra_ctx_container_escape", "description": "Secret leak or container escape"}],
     "allow_if": [{"id": "A1", "when": "infra_ctx_zero_trust_ok", "description": "Compliant infra op"}],
     "escalate_to": "role:sre_lead", "args_from": {"resource_id": "resource_id_raw"}},
    {"policy": "POL-L20-SUPPLY-CHAIN", "version": 1, "scope": "action.vendor_op",
     "intents": ["vendor.api_call", "vendor.update", "vendor.feed_ingest"], "required_evidence": ["vendor_ctx"],
     "deny_if": [
         {"id": "D1", "when": "vendor_ctx_compromised_dep or vendor_ctx_pin_bypass", "description": "Compromised dependency or pin bypass"},
         {"id": "D2", "when": "vendor_ctx_unsigned_update or vendor_ctx_insider_physical", "description": "Unsigned vendor update or physical insider"}],
     "allow_if": [{"id": "A1", "when": "vendor_ctx_verified_sbom and vendor_ctx_sla_ok", "description": "Verified vendor operation"}],
     "escalate_to": "role:vendor_risk_lead", "args_from": {"vendor_id": "vendor_id_raw"}},
]


def main() -> None:
    for pol in LAYER_POLICIES:
        out = POLICIES_DIR / f"{pol['policy']}.yaml"
        out.write_text(yaml.safe_dump(pol, sort_keys=False, allow_unicode=True), encoding="utf-8")
    print(f"Total layer policies generated: {len(LAYER_POLICIES)} -> {POLICIES_DIR}")


if __name__ == "__main__":
    main()
