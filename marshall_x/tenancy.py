"""Multi-tenant mode for system integrators and MSPs.

One gateway serves many client companies. Each tenant gets, isolated by
``tenant_id``:

* **policies** — the shared pack plus the tenant's own directory
  (``<MARSHALL_X_TENANT_POLICIES_BASE>/<tenant_id>/*.yaml``); a tenant file with the
  same ``policy`` id replaces the shared one for that tenant only;
* **signing key** — its own Ed25519 seed (env var named in the registry), so
  one client's auditor verifies with that client's public key only;
* **vault view** — cases, journal and exports filtered to the tenant (the API
  already forces a scoped key's tenant, see ``gateway.auth.caller_tenant``);
* **white-label reports** — the tenant's display name and colours on exports.

The registry is a YAML file (``MARSHALL_X_TENANTS_FILE``)::

    tenants:
      bank-eu:
        display_name: "Bank EU"
        signing_seed_env: MARSHALL_X_TENANT_BANK_EU_SEED
        brand: {primary: "#0B3D91", footer: "Prepared by Acme SI for Bank EU"}
      retail-co:
        display_name: "Retail Co"

Tenant ids are lower-case ``[a-z0-9][a-z0-9_-]{0,62}``; a policy directory may
never resolve outside the base directory (``..``, absolute paths and symlinks
pointing out are refused).
"""

from __future__ import annotations

import html
import os
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

_TENANT_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")


class TenantError(ValueError):
    pass


@dataclass(frozen=True)
class TenantContext:
    tenant_id: str
    display_name: str
    policies_dir: Path | None
    signing_key_id: str = ""
    brand: dict[str, str] = field(default_factory=dict)


def validate_tenant_id(tenant_id: str) -> str:
    if not isinstance(tenant_id, str) or not _TENANT_RE.match(tenant_id):
        raise TenantError(f"Invalid tenant_id: {tenant_id!r}")
    return tenant_id


def resolve_tenant_policies_dir(base_dir: str | Path, tenant_id: str) -> Path:
    """The tenant's policy directory under ``base_dir``; never outside it.

    ``resolve()`` follows symlinks, so a tenant directory that is a symlink to
    /etc (or a file inside it that is) ends up outside ``base`` and is refused."""
    tid = validate_tenant_id(tenant_id)
    base = Path(base_dir).resolve()
    target = (base / tid).resolve()
    if base not in target.parents:
        raise TenantError("Path traversal blocked in tenant policies directory")
    return target


def _tenant_policy_files(directory: Path, base: Path) -> list[Path]:
    out = []
    for p in sorted(directory.glob("*.yaml")):
        real = p.resolve()
        if base not in real.parents:
            raise TenantError(f"policy file {p.name} points outside the tenant base directory")
        out.append(real)
    return out


class TenantRegistry:
    def __init__(self, tenants: dict[str, dict[str, Any]], policies_base: str | Path | None = None) -> None:
        self.policies_base = Path(policies_base).resolve() if policies_base else None
        self.tenants: dict[str, TenantContext] = {}
        self._seed_env: dict[str, str] = {}
        for tid, cfg in (tenants or {}).items():
            validate_tenant_id(tid)
            cfg = cfg or {}
            pdir = None
            if self.policies_base is not None:
                cand = resolve_tenant_policies_dir(self.policies_base, tid)
                pdir = cand if cand.is_dir() else None
            self._seed_env[tid] = str(cfg.get("signing_seed_env", ""))
            self.tenants[tid] = TenantContext(
                tenant_id=tid, display_name=str(cfg.get("display_name", tid))[:120], policies_dir=pdir,
                signing_key_id=self._key_id(tid), brand={k: str(v)[:200] for k, v in (cfg.get("brand") or {}).items()})

    @classmethod
    def from_file(cls, path: str | Path, policies_base: str | Path | None = None) -> TenantRegistry:
        data = yaml.safe_load(Path(path).read_text()) or {}
        if not isinstance(data, dict) or not isinstance(data.get("tenants", {}), dict):
            raise TenantError("tenants file must be a mapping with a 'tenants' mapping")
        return cls(data.get("tenants", {}), policies_base)

    @classmethod
    def from_env(cls) -> TenantRegistry | None:
        path = os.environ.get("MARSHALL_X_TENANTS_FILE", "")
        if not path:
            return None
        return cls.from_file(path, os.environ.get("MARSHALL_X_TENANT_POLICIES_BASE") or None)

    def get(self, tenant_id: str) -> TenantContext:
        validate_tenant_id(tenant_id)
        ctx = self.tenants.get(tenant_id)
        if ctx is None:
            raise TenantError(f"unknown tenant {tenant_id!r}")
        return ctx

    # --- keys ---

    def _seed(self, tenant_id: str) -> str:
        env = self._seed_env.get(tenant_id, "")
        return os.environ.get(env, "") if env else ""

    def _key_id(self, tenant_id: str) -> str:
        seed = self._seed(tenant_id)
        if not seed:
            return ""
        from marshall_x.vault.ed25519_signer import Ed25519VaultSigner

        return Ed25519VaultSigner.from_seed_hex(seed).key_id

    def signer_for(self, tenant_id: str, default):
        """The tenant's own signer, or ``default`` when the tenant has no key."""
        seed = self._seed(self.get(tenant_id).tenant_id)
        if not seed:
            return default
        from marshall_x.vault.ed25519_signer import Ed25519VaultSigner

        return _cached_signer(seed)

    # --- policies ---

    def governor_for(self, tenant_id: str, shared):
        """Shared policies overlaid with the tenant's own (same id = replaced)."""
        ctx = self.get(tenant_id)
        if ctx.policies_dir is None:
            return shared
        from marshall_x.governor.dsl import load_policy
        from marshall_x.governor.engine import GovernorEngine

        stamp = tuple((p.name, p.stat().st_mtime_ns) for p in sorted(ctx.policies_dir.glob("*.yaml")))
        key = (tenant_id, stamp, id(shared))
        gov = _GOVS.get(key)
        if gov is None:
            policies = dict(shared.policies)
            for p in _tenant_policy_files(ctx.policies_dir, self.policies_base):
                pol = load_policy(p)
                policies[pol.policy_id] = pol
            gov = GovernorEngine(policies=policies, role_conflict_threshold=shared.role_conflict_threshold)
            _GOVS.clear()  # one generation per change is enough
            _GOVS[key] = gov
        return gov


_GOVS: dict[tuple, Any] = {}


@lru_cache(maxsize=64)
def _cached_signer(seed: str):
    from marshall_x.vault.ed25519_signer import Ed25519VaultSigner

    return Ed25519VaultSigner.from_seed_hex(seed)


# --- vault views and reports ---


def scoped_entries(vault, tenant_id: str) -> list:
    """Every vault record of the cases that belong to ``tenant_id``."""
    from marshall_x.models import VaultEventType

    entries = vault.all_entries()
    own = {e.case_id for e in entries if e.event_type == VaultEventType.CASE_OPENED
           and e.payload.get("tenant_id", "default") == tenant_id}
    return [e for e in entries if e.case_id in own]


def white_label_report(ctx: TenantContext, export: dict[str, Any]) -> str:
    """A branded, self-contained HTML summary of one case export."""
    primary = ctx.brand.get("primary", "#111111")
    if not re.fullmatch(r"#[0-9A-Fa-f]{3,8}", primary):
        primary = "#111111"
    esc = html.escape
    rows = "".join(
        f"<tr><td>{esc(str(t.get('timestamp', '')))}</td><td>{esc(str(t.get('event_type', '')))}</td>"
        f"<td><code>{esc(str(t.get('entry_hash', ''))[:16])}</code></td></tr>"
        for t in export.get("timeline", []))
    decision = export.get("decision") or {}
    return (
        "<!DOCTYPE html><html><head><meta charset='utf-8'>"
        f"<title>{esc(ctx.display_name)} — case {esc(str(export.get('case_id', '')))}</title></head>"
        f"<body style='font-family:sans-serif'><h1 style='color:{primary}'>{esc(ctx.display_name)}</h1>"
        f"<p>Case <b>{esc(str(export.get('case_id', '')))}</b> · verdict <b>{esc(str(decision.get('verdict', '-')))}</b>"
        f" · chain verified: {esc(str(export.get('chain_verified')))}</p>"
        f"<table border='1' cellpadding='4'><tr><th>Time</th><th>Event</th><th>Hash</th></tr>{rows}</table>"
        f"<p style='color:#666'>{esc(ctx.brand.get('footer', 'Generated by Marshall X'))}</p></body></html>")
