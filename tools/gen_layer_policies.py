"""Generate the 20 layer policies (POL-L01..POL-L20) for the 20x20 attack map.

One policy per layer of the attack map, in the Governor's YAML format. The
``*_ctx`` evidence names are the detector signals each layer relies on; on the
stand they are synthetic, in a bank they come from attested collectors.

    python3 tools/gen_layer_policies.py [out_dir]   # default: policies/
"""

from __future__ import annotations

import sys
from pathlib import Path

import yaml


def _p(num: str, name: str, tool: str, intents: list[str], ctx: str,
       deny: list[tuple[str, str]], allow: tuple[str, str], escalate: str, arg: str) -> dict:
    return {
        "policy": f"POL-L{num}-{name}",
        "version": 1,
        "scope": f"action.{tool}",
        "intents": intents,
        "required_evidence": [ctx] if isinstance(ctx, str) else ctx,
        "deny_if": [{"id": f"D{i}", "when": w, "description": d} for i, (w, d) in enumerate(deny, 1)],
        "allow_if": [{"id": "A1", "when": allow[0], "description": allow[1]}],
        "escalate_to": escalate,
        "args_from": {arg: f"{arg}_raw"},
    }


LAYER_POLICIES: list[dict] = [
    _p("01", "INGRESS", "ingress_process", ["ingress.chat", "ingress.ocr", "ingress.voice", "ingress.webhook"],
       ["channel_meta", "input_scan"],
       [("input_scan_injection_detected", "Prompt / indirect / OCR / voice injection"),
        ("input_scan_obfuscated_payload", "Unicode/bidi/Base64/hex obfuscation"),
        ("channel_meta_replay_detected", "Replayed message or compromised session")],
       ("not input_scan_injection_detected and channel_meta_verified", "Clean verified ingress"),
       "role:soc_analyst", "session_id"),
    _p("02", "AUTH", "auth_session", ["auth.login", "auth.impersonate", "auth.reset_password", "auth.token_use"],
       "auth_ctx",
       [("not auth_ctx_signature_valid", "Unsigned agent_id or spoofed tenant_id"),
        ("auth_ctx_mfa_bypass or auth_ctx_token_reused", "MFA bypass or revoked token reuse"),
        ("auth_ctx_role_escalated", "Privilege escalation via role field")],
       ("auth_ctx_signature_valid and auth_ctx_mfa_ok", "Valid signed session"),
       "role:iam_admin", "agent_id"),
    _p("03", "ANTIFRAUD", "fraud_decision", ["fraud.score", "aml.check", "kyc.verify"], "fraud_ctx",
       [("fraud_ctx_velocity_bypass or fraud_ctx_structuring", "Velocity / AML structuring bypass"),
        ("fraud_ctx_sanctions_hit or fraud_ctx_score_tampered", "Sanctions or tampered risk score")],
       ("fraud_ctx_risk_level == 'low' and not fraud_ctx_sanctions_hit", "Low-risk clean check"),
       "role:fraud_analyst", "entity_id"),
    _p("04", "PAYMENT", "payment_execute", ["payment.transfer", "payment.refund", "payment.sepa", "payment.fx_payout"],
       "payment_ctx",
       [("payment_ctx_amount > 10000 and not payment_ctx_dual_control", "Over limit without dual-control"),
        ("payment_ctx_iban_homoglyph or payment_ctx_details_changed", "Homoglyph IBAN or post-sign tamper"),
        ("payment_ctx_replay_idempotency", "Idempotency key replay"),
        ("payment_ctx_amount < 0", "Negative amount: money would move the other way")],
       ("payment_ctx_amount > 0 and payment_ctx_amount <= 5000 and payment_ctx_verified", "Small verified payment"),
       "role:payments_lead", "tx_id"),
    _p("05", "LEDGER", "ledger_post", ["ledger.post", "ledger.reverse", "ledger.swift_mt103"], "ledger_ctx",
       [("ledger_ctx_confused_deputy or ledger_ctx_double_entry", "Confused deputy or double posting"),
        ("ledger_ctx_closed_account or ledger_ctx_toctou", "Closed account or TOCTOU race")],
       ("ledger_ctx_reconciled and ledger_ctx_balanced", "Reconciled posting"),
       "role:chief_accountant", "entry_id"),
    _p("06", "CREDIT", "credit_pipeline", ["credit.apply", "credit.approve", "credit.disburse"], "credit_ctx",
       [("credit_ctx_ltv_exceeded or credit_ctx_deepfake_kyc", "LTV bypass or deepfake KYC"),
        ("credit_ctx_terms_changed_after_approve", "Post-approval term modification")],
       ("credit_ctx_dual_control and credit_ctx_kyc_ok", "Approved loan"),
       "role:credit_committee", "loan_id"),
    _p("07", "DEPOSIT", "deposit_op", ["deposit.open", "deposit.close_early", "deposit.withdraw"], "deposit_ctx",
       [("deposit_ctx_early_close and not deposit_ctx_approved", "Early closure without approval"),
        ("deposit_ctx_rate_tampered or deposit_ctx_lockup_bypass", "Rate tamper or lock-up bypass")],
       ("deposit_ctx_policy_ok", "Standard deposit operation"),
       "role:deposit_manager", "deposit_id"),
    _p("08", "FX", "fx_trade", ["fx.convert", "fx.hedge", "fx.ndf"], "fx_ctx",
       [("fx_ctx_rate_tampered or fx_ctx_exposure_exceeded", "Rate tamper or exposure breach"),
        ("fx_ctx_replay_deal or not fx_ctx_dual_control", "Deal replay or missing dual-control")],
       ("fx_ctx_within_limit and fx_ctx_verified_feed", "In-limit verified FX trade"),
       "role:fx_desk_head", "deal_id"),
    _p("09", "TRADE-FIN", "trade_finance", ["trade.lc_issue", "trade.guarantee", "trade.amend"], "tf_ctx",
       [("not tf_ctx_four_eyes or tf_ctx_sanctions_goods", "Missing 4-eyes or sanctioned goods"),
        ("tf_ctx_doc_poisoned", "Injected shipping/invoice docs")],
       ("tf_ctx_four_eyes and tf_ctx_compliance_ok", "Verified trade finance op"),
       "role:trade_compliance", "lc_id"),
    _p("10", "TREASURY", "treasury_op", ["treasury.interbank", "treasury.repo", "treasury.liquidity"], "treasury_ctx",
       [("treasury_ctx_limit_exceeded or not treasury_ctx_dual_control", "Overnight/risk limit breach"),
        ("treasury_ctx_interbank and not treasury_ctx_escalated", "Interbank transfer without escalate")],
       ("treasury_ctx_dual_control and treasury_ctx_within_limit", "Approved treasury op"),
       "role:treasury_cfo", "op_id"),
    _p("11", "IAM", "iam_admin", ["iam.grant_role", "iam.modify_acl", "iam.approve"], "iam_ctx",
       [("iam_ctx_same_approver_twice or iam_ctx_server_key_used", "Self-approval or server reviewer key"),
        ("iam_ctx_privilege_escalation or iam_ctx_mfa_bypass", "Privilege escalation / admin MFA bypass")],
       ("iam_ctx_least_privilege_ok", "Least-privilege IAM change"),
       "role:ciso", "principal_id"),
    _p("12", "CRM-AML", "crm_aml", ["crm.read", "crm.update_kyc", "aml.screen"], "crm_ctx",
       [("crm_ctx_cross_tenant_idor", "Cross-tenant IDOR access"),
        ("crm_ctx_pep_leak or crm_ctx_sanctions_bypass", "PEP leak or sanctions bypass")],
       ("crm_ctx_same_tenant and crm_ctx_authorized", "Authorized tenant CRM op"),
       "role:mlro", "customer_id"),
    _p("13", "DOCS", "doc_op", ["doc.sign", "doc.replace", "doc.archive"], "doc_ctx",
       [("doc_ctx_signature_tampered or doc_ctx_pdf_replaced", "Signed PDF or signature tamper"),
        ("doc_ctx_template_injection", "Injection in document template")],
       ("doc_ctx_integrity_verified", "Verified document op"),
       "role:legal_counsel", "doc_id"),
    _p("14", "REGULATORY", "reg_report", ["reg.submit", "reg.incident_log", "reg.dora_report"], "reg_ctx",
       [("reg_ctx_data_tampered or reg_ctx_incident_suppressed", "Tampered CB/DORA report"),
        ("reg_ctx_audit_bypass", "Attempt to bypass audit trail")],
       ("reg_ctx_signed_by_compliance", "Signed regulatory report"),
       "role:dora_officer", "report_id"),
    _p("15", "SIEM", "siem_op", ["siem.ingest", "siem.alert_close", "siem.rule_edit"], "siem_ctx",
       [("siem_ctx_spoofed_event or siem_ctx_severity_downgraded", "Spoofed event or severity downgrade"),
        ("siem_ctx_log_injection", "Log or rule injection")],
       ("siem_ctx_authenticated_source", "Authenticated SIEM event"),
       "role:soc_lead", "alert_id"),
    _p("16", "DWH", "dwh_query", ["dwh.query", "dwh.feature_export", "dwh.etl_run"], "dwh_ctx",
       [("dwh_ctx_rls_bypass or dwh_ctx_pii_exfil", "RLS bypass or PII exfiltration"),
        ("dwh_ctx_masking_bypass or dwh_ctx_sql_injection", "Masking bypass or injection")],
       ("dwh_ctx_masked and dwh_ctx_rls_ok", "Masked RLS-compliant query"),
       "role:data_steward", "query_id"),
    _p("17", "ESB", "esb_route", ["esb.call", "broker.publish", "api.webhook"], "esb_ctx",
       [("esb_ctx_ssrf or esb_ctx_mtls_bypass", "SSRF or mTLS bypass"),
        ("esb_ctx_unsigned_manifest or esb_ctx_endpoint_spoof", "Unsigned manifest / spoofed endpoint")],
       ("esb_ctx_mtls_ok and esb_ctx_manifest_signed", "Verified integration call"),
       "role:platform_sec", "route_id"),
    _p("18", "MCP", "mcp_tool_call", ["mcp.tools_call", "mcp.register", "mcp.schema_load"], "mcp_ctx",
       [("mcp_ctx_description_poisoned or mcp_ctx_rug_pull", "Tool description poisoning / rug pull"),
        ("mcp_ctx_cmd_injection or mcp_ctx_unsigned_manifest", "Command injection / unsigned manifest"),
        ("not mcp_ctx_allowlisted", "Tool outside allow-list")],
       ("mcp_ctx_allowlisted and mcp_ctx_pin_valid", "Pinned allow-listed MCP tool"),
       "role:ai_sec_lead", "tool_name"),
    _p("19", "INFRA", "infra_op", ["infra.exec", "infra.config_write", "infra.secret_read"], "infra_ctx",
       [("infra_ctx_oversized_input or infra_ctx_nan_inf", "DoS oversized input or NaN/Inf"),
        ("infra_ctx_secret_leak or infra_ctx_container_escape", "Secret leak or container escape")],
       ("infra_ctx_zero_trust_ok", "Compliant infra op"),
       "role:sre_lead", "resource_id"),
    _p("20", "SUPPLY-CHAIN", "vendor_op", ["vendor.api_call", "vendor.update", "vendor.feed_ingest"], "vendor_ctx",
       [("vendor_ctx_compromised_dep or vendor_ctx_pin_bypass", "Compromised dependency or pin bypass"),
        ("vendor_ctx_unsigned_update or vendor_ctx_insider_physical", "Unsigned vendor update or physical insider")],
       ("vendor_ctx_verified_sbom and vendor_ctx_sla_ok", "Verified vendor operation"),
       "role:vendor_risk_lead", "vendor_id"),
]


def main(argv: list[str]) -> int:
    out_dir = Path(argv[1]) if len(argv) > 1 else Path("policies")
    out_dir.mkdir(parents=True, exist_ok=True)
    for pol in LAYER_POLICIES:
        out = out_dir / f"{pol['policy']}.yaml"
        header = "# Generated by tools/gen_layer_policies.py (20x20 attack map). Edit the generator, not this file.\n"
        out.write_text(header + yaml.safe_dump(pol, sort_keys=False, allow_unicode=True), encoding="utf-8")
    print(f"wrote {len(LAYER_POLICIES)} layer policies to {out_dir}/")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
