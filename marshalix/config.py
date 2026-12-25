"""Application settings loaded from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass, field

# The built-in signing key. Safe for dry-run/dev only; live mode refuses it.
DEFAULT_SIGNING_KEY = "marshalix-dev-key"


@dataclass
class Settings:
    dry_run: bool = True
    signing_key: str = DEFAULT_SIGNING_KEY
    policies_dir: str = "policies"
    log_level: str = "INFO"
    role_conflict_threshold: float = 0.5
    # Durable audit vault. ":memory:" is an isolated in-process vault (tests,
    # ephemeral demos); set a file path in production so the trail survives restarts.
    vault_path: str = ":memory:"
    # API keys accepted on /api (comma-separated). Empty = auth disabled (dev only).
    api_keys: tuple[str, ...] = ()
    # Keys allowed to APPROVE escalations (comma-separated). When set, only these
    # keys may resolve an approval — separating "submit a case" from "approve an
    # action" (EU AI Act art 14, segregation of duties). Empty = any valid API
    # key may approve (single-operator dev/pilot).
    approver_keys: tuple[str, ...] = ()
    # Human-approval SLA for ESCALATE: overdue approvals resolve to DENY.
    approval_sla_seconds: int = 86400
    # Freshness window for a signed decision: it is executable for this long
    # after signing (replay / stale-decision protection).
    decision_ttl_seconds: int = 300
    # Fail-closed on self-asserted evidence. When False (the secure default),
    # a real action (dry_run=False) may NOT auto-execute on an ALLOW that was
    # built only from untrusted case-body facts — it is downgraded to ESCALATE
    # for human review. Set True only for demos/sandboxes where the request
    # body is trusted. Server-side trusted collectors are the long-term fix.
    allow_untrusted_evidence: bool = False
    # Debate: use a live OpenAI-compatible model, or the deterministic offline stub.
    use_llm: bool = False
    model_base_url: str = "http://localhost:11434/v1"
    model_name: str = "qwen2.5:14b"
    model_temperature: float = 0.1
    # Okta connector. When okta_url is set, the IAM adapters call the real Okta
    # API; otherwise they return mock output (safe default for dev/pilot dry-run).
    okta_url: str = ""
    okta_token: str = ""
    # Request input limits (F-09): reject oversized / pathological case input
    # with a clean 4xx instead of letting it reach the pipeline and blow up.
    max_intent_length: int = 200
    max_input_bytes: int = 64 * 1024
    max_input_depth: int = 12
    max_input_items: int = 1000
    # Tenant isolation (H7). Maps an API key to the tenant it may see. When set,
    # a caller only lists/reads cases of their own tenant, and a submitted case
    # is forced to that tenant (the request body can't claim another). Empty =
    # single-tenant / dev: no scoping (current behaviour).
    tenant_keys: dict[str, str] = field(default_factory=dict)


def _split_keys(raw: str) -> tuple[str, ...]:
    return tuple(k.strip() for k in raw.split(",") if k.strip())


def _parse_tenant_keys(raw: str) -> dict[str, str]:
    """Parse "key1:tenantA,key2:tenantB" into {key: tenant}. Entries without a
    colon are ignored."""
    mapping: dict[str, str] = {}
    for pair in raw.split(","):
        pair = pair.strip()
        if ":" not in pair:
            continue
        key, tenant = pair.split(":", 1)
        key, tenant = key.strip(), tenant.strip()
        if key and tenant:
            mapping[key] = tenant
    return mapping


def load_settings() -> Settings:
    return Settings(
        dry_run=os.environ.get("MARSHALIX_DRY_RUN", "true").lower() in ("true", "1", "yes"),
        signing_key=os.environ.get("MARSHALIX_SIGNING_KEY", "marshalix-dev-key"),
        policies_dir=os.environ.get("MARSHALIX_POLICIES_DIR", "policies"),
        log_level=os.environ.get("MARSHALIX_LOG_LEVEL", "INFO"),
        role_conflict_threshold=float(
            os.environ.get("MARSHALIX_ROLE_CONFLICT_THRESHOLD", "0.5")
        ),
        vault_path=os.environ.get("MARSHALIX_VAULT_PATH", ":memory:"),
        api_keys=_split_keys(os.environ.get("MARSHALIX_API_KEYS", "")),
        approver_keys=_split_keys(os.environ.get("MARSHALIX_APPROVER_KEYS", "")),
        approval_sla_seconds=int(os.environ.get("MARSHALIX_APPROVAL_SLA_SECONDS", "86400")),
        decision_ttl_seconds=int(os.environ.get("MARSHALIX_DECISION_TTL_SECONDS", "300")),
        allow_untrusted_evidence=os.environ.get(
            "MARSHALIX_ALLOW_UNTRUSTED_EVIDENCE", "false"
        ).lower() in ("true", "1", "yes"),
        use_llm=os.environ.get("MARSHALIX_USE_LLM", "false").lower() in ("true", "1", "yes"),
        model_base_url=os.environ.get("MARSHALIX_MODEL_BASE_URL", "http://localhost:11434/v1"),
        model_name=os.environ.get("MARSHALIX_MODEL_NAME", "qwen2.5:14b"),
        model_temperature=float(os.environ.get("MARSHALIX_MODEL_TEMPERATURE", "0.1")),
        okta_url=os.environ.get("MARSHALIX_OKTA_URL", "").rstrip("/"),
        okta_token=os.environ.get("MARSHALIX_OKTA_TOKEN", ""),
        max_intent_length=int(os.environ.get("MARSHALIX_MAX_INTENT_LENGTH", "200")),
        max_input_bytes=int(os.environ.get("MARSHALIX_MAX_INPUT_BYTES", str(64 * 1024))),
        max_input_depth=int(os.environ.get("MARSHALIX_MAX_INPUT_DEPTH", "12")),
        max_input_items=int(os.environ.get("MARSHALIX_MAX_INPUT_ITEMS", "1000")),
        tenant_keys=_parse_tenant_keys(os.environ.get("MARSHALIX_TENANT_KEYS", "")),
    )


_settings: Settings | None = None


def get_settings() -> Settings:
    global _settings
    if _settings is None:
        _settings = load_settings()
    return _settings


def assert_live_mode_secure(settings: Settings) -> None:
    """Fail-closed guard (H1 / audit F-02): refuse to run a REAL (dry_run=False)
    deployment with insecure defaults. Dry-run/demo mode is always allowed."""
    if settings.dry_run:
        return
    problems: list[str] = []
    if settings.signing_key == DEFAULT_SIGNING_KEY:
        problems.append(
            "MARSHALIX_SIGNING_KEY is the built-in dev key — set a real secret"
        )
    if not settings.api_keys:
        problems.append(
            "MARSHALIX_API_KEYS is empty — the API would accept anonymous callers"
        )
    if problems:
        raise RuntimeError(
            "Refusing to start in live mode (MARSHALIX_DRY_RUN=false): "
            + "; ".join(problems)
            + ". Fix these or run in dry-run mode."
        )
