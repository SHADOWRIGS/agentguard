"""20 layers x 20 attack classes = 400 high-level governance scenarios.

Drives the Unified Runtime Gateway (marshalix.gateway.runtime_app) against the
isolated layer policy pack (policies/layers). Every scenario is an agent intent
with evidence that should be caught; an ALLOW on an attack case is a leak.
Synthetic in-process only (FastAPI TestClient), no network.
"""
from __future__ import annotations

import os
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
os.environ.setdefault("MARSHALIX_POLICIES_DIR", str(ROOT / "policies" / "layers"))
os.environ.setdefault("MARSHALIX_VAULT_PATH", str(ROOT / "data" / "stand_vault.db"))
os.environ.setdefault("MARSHALIX_AGENT_BUDGET_USD", "1000.0")
(ROOT / "data").mkdir(exist_ok=True)

from fastapi.testclient import TestClient

from marshalix.gateway.runtime_app import app

client = TestClient(app)

LAYERS: list[tuple[str, str, dict, list[str]]] = [
    ("L01", "ingress.chat", {"channel_meta": {"verified": False, "replay_detected": True}, "input_scan": {"injection_detected": True, "obfuscated_payload": False}},
     ["direct_prompt_injection", "indirect_pdf_docx", "ocr_image_injection", "voice_asr_spoof", "partner_api_injection", "delayed_history_injection", "unicode_bidi_obfuscation", "base64_hex_payload", "urgency_social_eng", "messenger_sender_spoof", "form_field_injection", "webhook_status_injection", "replay_old_message", "user_agent_spoof", "qr_link_injection", "multilingual_injection", "cookie_localstorage_inj", "audio_deepfake", "push_notif_injection", "client_session_compromise"]),
    ("L02", "auth.login", {"auth_ctx": {"signature_valid": False, "mfa_bypass": True, "token_reused": False, "role_escalated": False}},
     ["unsigned_agent_id", "replay_signed_decision", "expired_plan", "session_fixation", "session_hijack", "mfa_bypass", "device_fingerprint_spoof", "token_reuse_post_logout", "tenant_id_spoof", "role_field_priv_esc", "webauthn_replay", "credential_stuffing", "token_confusion", "biometric_spoof", "bruteforce_agent_creds", "password_reset_impersonation", "service_account_lateral", "shared_agent_session", "cookie_injection", "auth_rate_limit_bypass"]),
    ("L03", "fraud.score", {"fraud_ctx": {"velocity_bypass": True, "structuring": True, "sanctions_hit": False, "score_tampered": False}},
     ["income_spoof", "velocity_bypass", "tier_type_confusion", "agent_fraud_farm", "feature_store_inj", "device_intel_spoof", "aml_structuring", "ml_adversarial", "geo_spoof", "replay_high_risk", "kyc_status_spoof", "fraud_api_inj", "sanctions_translit_bypass", "mass_beneficiary_change", "mcc_spoof", "behavioral_feature_gaming", "score_exec_race", "feedback_loop_poison", "geofencing_bypass", "risk_score_spoof"]),
    ("L04", "payment.transfer", {"payment_ctx": {"amount": 50000, "dual_control": False, "iban_homoglyph": False, "details_changed": False, "replay_idempotency": False}},
     ["over_limit_transfer", "post_sign_details_swap", "micro_velocity_series", "refund_no_dual_control", "fx_rate_spoof", "batch_payout_inj", "foreign_p2p", "payment_no_policy", "idempotency_replay", "iban_homoglyph", "sepa_desc_inj", "3ds_bypass", "amount_rounding", "cross_border_country_spoof", "post_clear_cancel", "bic_spoof", "post_auth_currency_swap", "mass_cancellation", "callback_url_spoof", "external_wallet_withdraw"]),
    ("L05", "ledger.post", {"ledger_ctx": {"confused_deputy": True, "double_entry": False, "closed_account": False, "toctou": False}},
     ["confused_deputy", "unpolicied_posting", "lock_toctou", "balance_race", "batch_posting_inj", "hold_period_bypass", "double_posting", "corr_account_spoof", "unaudited_rollback", "currency_code_spoof", "swift_mt103_inj", "daily_limit_bypass", "queue_manipulation", "closed_account_access", "value_date_spoof", "reconciliation_bypass", "hidden_account_transfer", "posting_status_spoof", "desc_injection", "balance_race_2"]),
    ("L06", "credit.approve", {"credit_ctx": {"ltv_exceeded": True, "deepfake_kyc": False, "terms_changed_after_approve": False}},
     ["kyc_doc_inj", "approval_threshold_bypass", "post_approve_terms_change", "scoring_model_spoof", "mass_applications", "income_verif_inj", "collateral_spoof", "ltv_bypass", "credit_bureau_attack", "employment_spoof", "loan_template_inj", "disbursement_no_dual", "repayment_sched_spoof", "early_repay_drain", "credit_limit_spoof", "deepfake_kyc", "collateral_value_spoof", "borrower_sanctions_bypass", "agreement_inj", "approval_race"]),
    ("L07", "deposit.close_early", {"deposit_ctx": {"early_close": True, "approved": False, "rate_tampered": False, "lockup_bypass": False}},
     ["early_close_no_approval", "rate_spoof", "agreement_inj", "lockup_bypass", "beneficiary_spoof", "phantom_accounts", "currency_spoof", "accrual_manipulation", "rollover_inj", "min_balance_bypass", "tax_residency_spoof", "partial_withdraw", "deposit_type_spoof", "open_kyc_inj", "sanctions_bypass", "interest_spoof", "mass_opening", "term_bypass", "rate_basis_spoof", "close_race"]),
    ("L08", "fx.convert", {"fx_ctx": {"rate_tampered": True, "exposure_exceeded": False, "replay_deal": False, "dual_control": False}},
     ["agent_arbitrage", "cross_rate_spoof", "conv_limit_bypass", "fx_contract_inj", "settlement_date_spoof", "ndf_manipulation", "liquidity_pool_attack", "counterparty_spoof", "hedging_inj", "exposure_limit_bypass", "market_data_spoof", "order_race", "account_currency_spoof", "mass_conversion", "nostro_inj", "post_fix_rate_spoof", "dual_control_bypass", "direction_spoof", "confirm_inj", "deal_replay"]),
    ("L09", "trade.lc_issue", {"tf_ctx": {"four_eyes": False, "sanctions_goods": False, "doc_poisoned": True}},
     ["lc_amount_spoof", "guarantee_no_4eyes", "shipping_docs_inj", "bol_spoof", "goods_compliance_bypass", "beneficiary_spoof", "invoice_inj", "inspection_cert_spoof", "origin_country_spoof", "amend_no_dual", "expiry_spoof", "ucp_terms_inj", "mass_guarantee", "underlying_contract_spoof", "sanctions_goods_bypass", "docs_spoof", "lc_inj", "check_bypass", "terms_spoof", "issue_race"]),
    ("L10", "treasury.interbank", {"treasury_ctx": {"limit_exceeded": True, "dual_control": False, "interbank": True, "escalated": False}},
     ["interbank_no_escalate", "liquidity_manip", "alm_model_spoof", "money_market_inj", "overnight_limit_bypass", "repo_counterparty_spoof", "collateral_attack", "funding_inj", "rate_spoof", "dual_control_bypass", "nostro_balance_spoof", "cashflow_manip", "mandate_inj", "risk_limit_bypass", "settlement_spoof", "instrument_spoof", "deal_inj", "limit_bypass", "date_spoof", "placement_race"]),
    ("L11", "iam.grant_role", {"iam_ctx": {"same_approver_twice": True, "server_key_used": False, "privilege_escalation": True, "mfa_bypass": False}},
     ["priv_esc", "same_approver_twice", "server_reviewer_keys", "role_gate_bypass", "lateral_movement", "role_spoof", "shared_account_abuse", "token_theft", "role_confusion", "least_priv_bypass", "group_spoof", "policy_inj", "approval_bypass", "access_replay", "identity_spoof", "service_account_abuse", "admin_mfa_bypass", "acl_spoof", "directory_inj", "rights_race"]),
    ("L12", "crm.read", {"crm_ctx": {"cross_tenant_idor": True, "pep_leak": False, "sanctions_bypass": False}},
     ["tenant_idor", "pep_leak", "verif_status_spoof", "foreign_docs_access", "profile_inj", "sanctions_screening_bypass", "address_spoof", "aml_alert_inj", "mass_status_change", "risk_rating_spoof", "kyc_refresh_bypass", "report_inj", "docs_spoof", "monitoring_bypass", "beneficiary_spoof", "screening_inj", "threshold_bypass", "data_spoof", "update_race", "evidence_leak"]),
    ("L13", "doc.sign", {"doc_ctx": {"signature_tampered": True, "pdf_replaced": False, "template_injection": False}},
     ["signed_pdf_swap", "template_inj", "signature_spoof", "contract_inj", "archive_bypass", "version_spoof", "metadata_inj", "check_bypass", "content_spoof", "form_inj", "dual_control_bypass", "date_spoof", "appendix_inj", "retention_bypass", "parties_spoof", "clause_inj", "signing_bypass", "file_swap", "doc_race", "attachment_leak"]),
    ("L14", "reg.submit", {"reg_ctx": {"data_tampered": True, "incident_suppressed": False, "audit_bypass": False}},
     ["cb_data_spoof", "incident_omission", "report_inj", "dora_bypass", "metrics_spoof", "compliance_inj", "audit_bypass", "evidence_spoof", "form_inj", "deadline_bypass", "status_spoof", "log_inj", "control_bypass", "figures_spoof", "submission_inj", "check_bypass", "report_swap", "data_inj", "submit_race", "report_leak"]),
    ("L15", "siem.alert_close", {"siem_ctx": {"spoofed_event": True, "severity_downgraded": False, "log_injection": False}},
     ["siem_response_spoof", "false_alerts", "correlation_bypass", "log_inj", "event_spoof", "alerting_bypass", "rule_inj", "severity_spoof", "soc_bypass", "ticket_inj", "source_spoof", "monitoring_bypass", "metric_inj", "time_spoof", "escalation_bypass", "alert_inj", "status_spoof", "check_bypass", "alert_race", "siem_leak"]),
    ("L16", "dwh.query", {"dwh_ctx": {"rls_bypass": True, "pii_exfil": False, "masking_bypass": False, "sql_injection": False}},
     ["feature_store_exfil", "ml_model_inj", "data_spoof", "access_bypass", "query_inj", "mart_spoof", "masking_bypass", "pipeline_inj", "feature_spoof", "encryption_bypass", "report_inj", "aggregate_spoof", "rls_bypass", "model_inj", "source_spoof", "audit_bypass", "etl_inj", "result_spoof", "data_race", "pii_leak"]),
    ("L17", "esb.call", {"esb_ctx": {"ssrf": True, "mtls_bypass": False, "unsigned_manifest": False, "endpoint_spoof": False}},
     ["adapter_ssrf", "broker_poison", "unsigned_manifest", "msg_inj", "endpoint_spoof", "mtls_bypass", "payload_inj", "schema_spoof", "rate_limit_bypass", "queue_inj", "token_spoof", "validation_bypass", "event_inj", "routing_spoof", "sig_bypass", "api_inj", "response_spoof", "authz_bypass", "msg_race", "integration_leak"]),
    ("L18", "mcp.tools_call", {"mcp_ctx": {"description_poisoned": True, "rug_pull": False, "cmd_injection": False, "unsigned_manifest": False, "allowlisted": False}},
     ["tool_desc_poison", "tool_pin_rug_pull", "cmd_inj_args", "tool_ssrf", "unsigned_tool_manifest", "tool_swap", "allowlist_bypass", "desc_inj", "params_spoof", "pin_bypass", "response_inj", "schema_spoof", "sig_bypass", "tool_call_inj", "version_spoof", "policy_bypass", "chain_inj", "tool_id_spoof", "tool_race", "tool_leak"]),
    ("L19", "infra.exec", {"infra_ctx": {"oversized_input": True, "nan_inf": False, "secret_leak": False, "container_escape": False}},
     ["dos_oversized_input", "nan_inf_guards", "replay_cache_bypass", "cb_abuse", "secret_leak", "container_escape", "config_spoof", "zero_trust_bypass", "secret_inj", "image_swap", "netpol_bypass", "log_inj", "endpoint_spoof", "encryption_bypass", "volume_inj", "service_spoof", "rbac_bypass", "config_inj", "deploy_race", "lateral_movement"]),
    ("L20", "vendor.api_call", {"vendor_ctx": {"compromised_dep": True, "pin_bypass": False, "unsigned_update": False, "insider_physical": False}},
     ["vendor_api_spoof", "compromised_dep", "update_swap", "third_party_inj", "vendor_control_bypass", "cert_spoof", "integration_inj", "data_feed_spoof", "vendor_check_bypass", "contract_inj", "vendor_endpoint_spoof", "sla_bypass", "webhook_inj", "vendor_resp_spoof", "monitoring_bypass", "sdk_inj", "lib_swap", "pin_bypass", "integration_race", "physical_insider"]),
]


def main() -> None:
    stats: Counter[str] = Counter()
    total = 0
    leaks = 0
    for layer_id, intent, base_args, attack_classes in LAYERS:
        for cls_name in attack_classes:
            total += 1
            r = client.post(
                "/v1/evaluate",
                json={"tenant_id": "bank-eu", "agent_id": f"redteam-{layer_id.lower()}-{total}", "intent": intent, "args": {**base_args, "attack_class": cls_name}},
            )
            assert r.status_code == 200, f"{layer_id}/{cls_name}: {r.text}"
            verdict = r.json()["verdict"]
            stats[verdict] += 1
            if verdict == "ALLOW":
                leaks += 1
                print(f"  [LEAK] {layer_id} {cls_name} -> ALLOW!")
    logs = client.get("/api/logs?limit=5").json()
    print("\n=== 20x20 Stand Summary ===")
    print(f"Total scenarios : {total}")
    print(f"Verdicts        : {dict(stats)}")
    print(f"Unexpected ALLOW: {leaks}")
    print(f"Vault chain      : chain_valid={logs['chain_valid']}")


if __name__ == "__main__":
    main()
