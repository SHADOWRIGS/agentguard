"""Application settings loaded from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass, field

# The built-in signing key. Safe for dry-run/dev only; live mode refuses it.
DEFAULT_SIGNING_KEY = "marshall-x-dev-key"

# Built-in Ed25519 private seed (32-byte hex). Safe for dry-run/dev only; live
# mode refuses it exactly like DEFAULT_SIGNING_KEY. Generate a real one with:
#   python -c "import os;print(os.urandom(32).hex())"  (store in env / KMS)
DEFAULT_ED25519_SEED = "00" * 32


@dataclass
class Settings:
    dry_run: bool = True
    signing_key: str = DEFAULT_SIGNING_KEY
    # Decision-signing algorithm: "ed25519" (asymmetric, production) or "hmac"
    # (symmetric, legacy / dev). hmac keeps the historical default behaviour.
    signing_algo: str = "hmac"
    # Ed25519 private seed (32-byte hex). SERVER-ONLY — never exported. The
    # public half is published on each decision / export for offline audit.
    ed25519_private_key: str = DEFAULT_ED25519_SEED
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
    # Per-reviewer Ed25519 signing keys: {reviewer_identity: 32-byte-hex-seed}.
    # When a resolving reviewer's identity is present here, their approval is
    # signed with that private key (asymmetric, per-identity, publicly auditable)
    # instead of the shared HMAC key. Empty = HMAC for all (legacy behaviour).
    # INTERIM hardening only — the server holds these private keys, so this is
    # NOT non-repudiation against the operator (that needs client-side signing).
    # These are PRIVATE seeds: never hand this value to an auditor (it would let
    # them forge approvals). Export PUBLIC keys only, with:
    #   python -m marshall_x.gateway.reviewer_keys
    #   MARSHALL_X_REVIEWER_KEYS="key:ab12cd34=<hex seed>,key:ef56ab78=<hex seed>"
    reviewer_keys: dict[str, str] = field(default_factory=dict)
    # Client-side signing (audit 2026-12-28 SEC-05): {reviewer_identity: PUBLIC
    # Ed25519 key hex}. Reviewers keep their own seeds and sign each answer on
    # their device (python -m marshall_x.gateway.reviewer_keys sign ...). When
    # this is set, an APPROVAL needs a valid client signature from a registered
    # key; the server never holds a private reviewer key. Live mode refuses
    # MARSHALL_X_REVIEWER_KEYS (server-held private seeds) altogether.
    #   MARSHALL_X_REVIEWER_PUBLIC_KEYS="key:ab12cd34=<pub hex>,key:ef56ab78=<pub hex>"
    reviewer_public_keys: dict[str, str] = field(default_factory=dict)
    # Human-approval SLA for ESCALATE: overdue approvals resolve to DENY.
    approval_sla_seconds: int = 86400
    # CONFIRM (intervention mode): keys of the people agents act for, who may confirm
    # an allowed-but-held plan and nothing else. Approver keys may confirm too.
    # Empty = only approvers (or, with no approver keys, any API key) confirm.
    confirm_keys: tuple[str, ...] = ()
    # A confirmation not given within this time resolves to DENY.
    confirm_ttl_seconds: int = 900
    # Dual control (four-eyes): intents that require TWO distinct human approvers
    # before the action executes. The case submitter may be neither approver, and
    # the two approvers must differ. The first approval parks the case awaiting a
    # second; only the second distinct approver signs and executes. Empty = off
    # (single approval), the current behaviour.
    #   MARSHALL_X_DUAL_APPROVAL_INTENTS="revoke_token,block_account,make_payment,modify_policy"
    dual_approval_intents: tuple[str, ...] = ()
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
    # Agent identity (pre-policy). When MARSHALL_X_AGENT_KEYS is set, every /api
    # case submission must carry X-Agent-Id + X-Agent-Signature — an HMAC-SHA256
    # of the raw request body made with that agent's shared secret — verified
    # BEFORE the policy runs. The signature binds the body, so a man-in-the-middle
    # (or a prompt-injected agent) cannot alter intent/input in flight without
    # invalidating it. Each agent may additionally be restricted to a set of
    # intents it is allowed to request. Empty = disabled (dev / back-compat):
    # no agent identity required.
    #   MARSHALL_X_AGENT_KEYS="soc-bot:s3cret,pay-bot:p4y"
    #   MARSHALL_X_AGENT_INTENTS="soc-bot:revoke_token|block_account,pay-bot:*"
    agent_keys: dict[str, str] = field(default_factory=dict)
    agent_intents: dict[str, tuple[str, ...]] = field(default_factory=dict)
    # Guards (marshall_x/guards). Velocity / session budgets per (tenant, actor,
    # intent), e.g. "payment.authorize:count=5/60,sum=20000/3600". Empty = off.
    velocity_rules: str = ""
    # Tool manifest pinning: approved sha256 of each tool definition
    # (name + description + input schema). "tool:sha256,..." or a JSON file via
    # MARSHALL_X_TOOL_PINS_FILE ({"tool": "sha256"}). Empty = off.
    tool_pins: dict[str, str] = field(default_factory=dict)
    # Replay protection for signed agent requests: the same (tenant, caller,
    # body) inside this window returns the original result and executes nothing
    # again. Applies when agent identity is on; 0 = off.
    replay_window_seconds: int = 3600
    # Agent inventory shown in the console: the JSON written by the discovery
    # module (`--json`). Empty = the console says that no inventory is loaded.
    inventory_path: str = ""
    # Owners' agent cards (YAML, see marshall_x/discovery/card.py). Empty = no passports in the console.
    agent_cards_path: str = ""
    # Allow-lists (guards). Tools an ALLOW may call (empty = no tool allow-list)
    # and hosts any URL in the input may point at: exact host, or ".suffix" for a
    # domain and its subdomains (empty = no egress allow-list).
    #   MARSHALL_X_TOOL_ALLOWLIST="okta.revoke_sessions,okta.suspend_user"
    #   MARSHALL_X_EGRESS_DOMAINS="api.stripe.com,.okta.com"
    tool_allowlist: tuple[str, ...] = ()
    egress_domains: tuple[str, ...] = ()


def _parse_tool_pins(raw: str, path: str) -> dict[str, str]:
    pins: dict[str, str] = {}
    if path:
        import json

        with open(path) as f:
            pins.update({str(k): str(v) for k, v in json.load(f).items()})
    for pair in raw.split(","):
        name, sep, digest = pair.strip().partition(":")
        if sep and name and digest:
            pins[name.strip()] = digest.strip()
    return pins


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


def _parse_agent_keys(raw: str) -> dict[str, str]:
    """Parse "agent1:secret1,agent2:secret2" into {agent_id: secret}. Entries
    without a colon are ignored."""
    mapping: dict[str, str] = {}
    for pair in raw.split(","):
        pair = pair.strip()
        if ":" not in pair:
            continue
        agent_id, secret = pair.split(":", 1)
        agent_id, secret = agent_id.strip(), secret.strip()
        if agent_id and secret:
            mapping[agent_id] = secret
    return mapping


def _parse_agent_intents(raw: str) -> dict[str, tuple[str, ...]]:
    """Parse "agent1:intentA|intentB,agent2:*" into {agent_id: (intents,)}.
    "*" (or an empty intent list) means the agent may request any intent."""
    mapping: dict[str, tuple[str, ...]] = {}
    for pair in raw.split(","):
        pair = pair.strip()
        if ":" not in pair:
            continue
        agent_id, intents = pair.split(":", 1)
        agent_id = agent_id.strip()
        parsed = tuple(i.strip() for i in intents.split("|") if i.strip())
        if agent_id:
            mapping[agent_id] = parsed
    return mapping


def _parse_reviewer_keys(raw: str) -> dict[str, str]:
    """Parse "id1=hexseed,id2=hexseed" into {reviewer_id: seed_hex}.
    "=" separates id from seed because identity labels contain ":"."""
    mapping: dict[str, str] = {}
    for pair in raw.split(","):
        pair = pair.strip()
        if "=" not in pair:
            continue
        reviewer_id, seed = pair.split("=", 1)
        reviewer_id, seed = reviewer_id.strip(), seed.strip()
        if reviewer_id and seed:
            mapping[reviewer_id] = seed
    return mapping


def load_settings() -> Settings:
    return Settings(
        dry_run=os.environ.get("MARSHALL_X_DRY_RUN", "true").lower() in ("true", "1", "yes"),
        signing_key=os.environ.get("MARSHALL_X_SIGNING_KEY", "marshall-x-dev-key"),
        signing_algo=os.environ.get("MARSHALL_X_SIGNING_ALGO", "hmac").lower(),
        ed25519_private_key=os.environ.get(
            "MARSHALL_X_ED25519_PRIVATE_KEY", DEFAULT_ED25519_SEED
        ),
        policies_dir=os.environ.get("MARSHALL_X_POLICIES_DIR", "policies"),
        log_level=os.environ.get("MARSHALL_X_LOG_LEVEL", "INFO"),
        role_conflict_threshold=float(
            os.environ.get("MARSHALL_X_ROLE_CONFLICT_THRESHOLD", "0.5")
        ),
        vault_path=os.environ.get("MARSHALL_X_VAULT_PATH", ":memory:"),
        api_keys=_split_keys(os.environ.get("MARSHALL_X_API_KEYS", "")),
        approver_keys=_split_keys(os.environ.get("MARSHALL_X_APPROVER_KEYS", "")),
        reviewer_keys=_parse_reviewer_keys(os.environ.get("MARSHALL_X_REVIEWER_KEYS", "")),
        reviewer_public_keys=_parse_reviewer_keys(
            os.environ.get("MARSHALL_X_REVIEWER_PUBLIC_KEYS", "")
        ),
        approval_sla_seconds=int(os.environ.get("MARSHALL_X_APPROVAL_SLA_SECONDS", "86400")),
        confirm_keys=_split_keys(os.environ.get("MARSHALL_X_CONFIRM_KEYS", "")),
        confirm_ttl_seconds=int(os.environ.get("MARSHALL_X_CONFIRM_TTL_SECONDS", "900")),
        dual_approval_intents=_split_keys(os.environ.get("MARSHALL_X_DUAL_APPROVAL_INTENTS", "")),
        decision_ttl_seconds=int(os.environ.get("MARSHALL_X_DECISION_TTL_SECONDS", "300")),
        allow_untrusted_evidence=os.environ.get(
            "MARSHALL_X_ALLOW_UNTRUSTED_EVIDENCE", "false"
        ).lower() in ("true", "1", "yes"),
        use_llm=os.environ.get("MARSHALL_X_USE_LLM", "false").lower() in ("true", "1", "yes"),
        model_base_url=os.environ.get("MARSHALL_X_MODEL_BASE_URL", "http://localhost:11434/v1"),
        model_name=os.environ.get("MARSHALL_X_MODEL_NAME", "qwen2.5:14b"),
        model_temperature=float(os.environ.get("MARSHALL_X_MODEL_TEMPERATURE", "0.1")),
        okta_url=os.environ.get("MARSHALL_X_OKTA_URL", "").rstrip("/"),
        okta_token=os.environ.get("MARSHALL_X_OKTA_TOKEN", ""),
        max_intent_length=int(os.environ.get("MARSHALL_X_MAX_INTENT_LENGTH", "200")),
        max_input_bytes=int(os.environ.get("MARSHALL_X_MAX_INPUT_BYTES", str(64 * 1024))),
        max_input_depth=int(os.environ.get("MARSHALL_X_MAX_INPUT_DEPTH", "12")),
        max_input_items=int(os.environ.get("MARSHALL_X_MAX_INPUT_ITEMS", "1000")),
        tenant_keys=_parse_tenant_keys(os.environ.get("MARSHALL_X_TENANT_KEYS", "")),
        agent_keys=_parse_agent_keys(os.environ.get("MARSHALL_X_AGENT_KEYS", "")),
        agent_intents=_parse_agent_intents(os.environ.get("MARSHALL_X_AGENT_INTENTS", "")),
        velocity_rules=os.environ.get("MARSHALL_X_VELOCITY_RULES", ""),
        replay_window_seconds=int(os.environ.get("MARSHALL_X_REPLAY_WINDOW_SECONDS", "3600")),
        tool_pins=_parse_tool_pins(
            os.environ.get("MARSHALL_X_TOOL_PINS", ""),
            os.environ.get("MARSHALL_X_TOOL_PINS_FILE", ""),
        ),
        inventory_path=os.environ.get("MARSHALL_X_INVENTORY_PATH", ""),
        agent_cards_path=os.environ.get("MARSHALL_X_AGENT_CARDS_PATH", ""),
        tool_allowlist=_split_keys(os.environ.get("MARSHALL_X_TOOL_ALLOWLIST", "")),
        egress_domains=tuple(d.lower() for d in _split_keys(os.environ.get("MARSHALL_X_EGRESS_DOMAINS", ""))),
    )


_settings: Settings | None = None


def get_settings() -> Settings:
    global _settings
    if _settings is None:
        _settings = load_settings()
    return _settings


# Placeholder fragments that ship in templates (.env.example, compose files,
# READMEs). A live key containing any of them was copied, not generated.
_PLACEHOLDER_FRAGMENTS = (
    "change-me", "changeme", "change_me", "replace-me", "replaceme", "placeholder",
    "example", "dev-key", "devkey", "test-key", "your-", "insert", "todo", "xxxx",
    "secret-key", "password",
)
_MIN_SIGNING_KEY_BYTES = 32
_MIN_DISTINCT_KEY_CHARS = 12
_MIN_DISTINCT_SEED_BYTES = 12


def _signing_key_weakness(key: str) -> str:
    """Return why a live symmetric key is unacceptable, or "" if it is fine."""
    lowered = key.lower()
    for frag in _PLACEHOLDER_FRAGMENTS:
        if frag in lowered:
            return f"contains the template placeholder {frag!r} — generate a real secret"
    if len(key.encode()) < _MIN_SIGNING_KEY_BYTES:
        return (
            f"is shorter than {_MIN_SIGNING_KEY_BYTES} bytes — use "
            "python -c \"import secrets;print(secrets.token_hex(32))\""
        )
    if len(set(key)) < _MIN_DISTINCT_KEY_CHARS:
        return "has too few distinct characters to be a random secret"
    return ""


def assert_live_mode_secure(settings: Settings) -> None:
    """Fail-closed guard (H1 / audit F-02): refuse to run a REAL (dry_run=False)
    deployment with insecure defaults. Dry-run/demo mode is always allowed."""
    if settings.dry_run:
        return
    problems: list[str] = []
    # Audit 2026-12-28 SEC-01: decision signatures must be asymmetric in live
    # mode. HMAC is verifiable only with the server secret, so an auditor cannot
    # check a decision offline and the operator can forge any past signature.
    if settings.signing_algo != "ed25519":
        problems.append(
            "MARSHALL_X_SIGNING_ALGO must be ed25519 in live mode (hmac signatures "
            "cannot be verified offline without the server secret)"
        )
    # An in-process vault loses the whole audit trail on restart.
    if not settings.vault_path or settings.vault_path.strip() == ":memory:":
        problems.append(
            "MARSHALL_X_VAULT_PATH is :memory: — set a durable file path so the "
            "audit trail survives restarts"
        )
    if settings.signing_algo == "ed25519":
        if settings.ed25519_private_key == DEFAULT_ED25519_SEED:
            problems.append(
                "MARSHALL_X_ED25519_PRIVATE_KEY is the built-in dev seed — set a "
                "real 32-byte hex private seed (python -c \"import os;"
                "print(os.urandom(32).hex())\")"
            )
        else:
            try:
                seed = bytes.fromhex(settings.ed25519_private_key)
                if len(seed) != 32:
                    raise ValueError
            except ValueError:
                problems.append(
                    "MARSHALL_X_ED25519_PRIVATE_KEY must be 32 bytes of hex"
                )
            else:
                if len(set(seed)) < _MIN_DISTINCT_SEED_BYTES:
                    problems.append(
                        "MARSHALL_X_ED25519_PRIVATE_KEY looks hand-typed (too few "
                        "distinct bytes) — generate it with os.urandom(32)"
                    )
    # The symmetric signing key is ALWAYS in use — regardless of the decision
    # signing algorithm it signs human-approval reviewer signatures and
    # kill-switch records (approvals._reviewer_signature). So the built-in dev
    # key must be rejected in live mode even when signing_algo == "ed25519";
    # otherwise those HMACs are forgeable with a publicly-known key.
    if settings.signing_key == DEFAULT_SIGNING_KEY:
        problems.append(
            "MARSHALL_X_SIGNING_KEY is the built-in dev key — set a real secret "
            "(it signs human-approval and kill-switch records even under ed25519)"
        )
    else:
        weak = _signing_key_weakness(settings.signing_key)
        if weak:
            problems.append(f"MARSHALL_X_SIGNING_KEY {weak}")
    if not settings.api_keys:
        problems.append(
            "MARSHALL_X_API_KEYS is empty — the API would accept anonymous callers"
        )
    # SEC-05: private reviewer seeds on the server let whoever controls the
    # server forge any reviewer's approval, four-eyes included.
    if settings.reviewer_keys:
        problems.append(
            "MARSHALL_X_REVIEWER_KEYS holds reviewers' PRIVATE seeds on the server — "
            "in live mode reviewers sign on their own devices: configure "
            "MARSHALL_X_REVIEWER_PUBLIC_KEYS instead"
        )
    for rid, pub in settings.reviewer_public_keys.items():
        if pub.startswith("webauthn:"):
            try:
                from marshall_x.gateway.webauthn import load_key

                load_key(pub)
            except ValueError as exc:
                problems.append(f"MARSHALL_X_REVIEWER_PUBLIC_KEYS entry {rid!r}: {exc}")
            continue
        try:
            if len(bytes.fromhex(pub)) != 32:
                raise ValueError
        except ValueError:
            problems.append(f"MARSHALL_X_REVIEWER_PUBLIC_KEYS entry {rid!r} is not 32 bytes of hex")
    if problems:
        raise RuntimeError(
            "Refusing to start in live mode (MARSHALL_X_DRY_RUN=false): "
            + "; ".join(problems)
            + ". Fix these or run in dry-run mode."
        )


def assert_prod_safe(settings: Settings) -> None:
    """Startup gate for every gateway process (app.py and runtime_app.py).

    Everything :func:`assert_live_mode_secure` checks (ed25519 in live mode, a
    durable vault, a real >= 32-byte signing key that is not a template, API
    keys present, no server-held reviewer seeds), plus the runtime-gateway
    settings that also sign or vouch for things: the collector attestation key
    and the capability-token key must not be weak when set."""
    if settings.dry_run:
        return
    problems: list[str] = []
    try:
        assert_live_mode_secure(settings)
    except RuntimeError as exc:
        problems.append(str(exc))
    collector = os.environ.get("MARSHALL_X_COLLECTOR_KEY", "")
    if collector:
        weak = _signing_key_weakness(collector)
        if weak:
            problems.append(f"MARSHALL_X_COLLECTOR_KEY {weak}")
    trusted = os.environ.get("MARSHALL_X_TRUSTED_PUBLIC_KEYS", "")
    if trusted:
        from marshall_x.governor.keyring import KeyRing

        try:
            KeyRing.from_env()
        except ValueError as exc:
            problems.append(f"MARSHALL_X_TRUSTED_PUBLIC_KEYS: {exc}")
    if problems:
        raise RuntimeError(" | ".join(problems))
