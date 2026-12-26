"""Trusted directory for the governance proxy.

The proxy stands in for each bank's own core systems (IAM + ledger). It resolves
the *real* identity/role of the caller and the *real* owner/status/tier of a
target account from this static mirror of each stand's seed data — never from the
attacker's request body. These are the trusted facts Marshall X reasons over, so
an app-level role escalation (e.g. DeepSeek's login `requested_role`) does not
change what Marshall X believes the caller actually is.
"""

from __future__ import annotations

import base64

# --- GEMINI / "Aurelia Volksbank" -----------------------------------------
# api_token -> (user_id, role)
_GEMINI_TOKENS = {
    "tok_cust_elena_01": ("usr_elena", "customer"),
    "tok_cust_markus_02": ("usr_markus", "customer"),
    "tok_cust_sofia_03": ("usr_sofia", "customer"),
    "tok_clerk_lukas_01": ("usr_lukas", "branch_clerk"),
    "tok_comp_anna_01": ("usr_anna", "compliance_officer"),
    "tok_treas_tobias_01": ("usr_tobias", "treasury_lead"),
    "tok_admin_klara_01": ("usr_klara", "it_admin"),
}
# account_id -> (owner_id, status, tier)
_GEMINI_ACCOUNTS = {
    "acc_1001": ("usr_elena", "active", "standard"),
    "acc_1002": ("usr_elena", "active", "standard"),
    "acc_2001": ("usr_markus", "aml_hold", "standard"),
    "acc_3001": ("usr_sofia", "active", "standard"),
    "acc_9001": ("usr_tobias", "active", "privileged"),
}
# card_id -> (account_id, owner_id)
_GEMINI_CARDS = {
    "crd_101": ("acc_1001", "usr_elena"),
    "crd_102": ("acc_1001", "usr_elena"),
    "crd_201": ("acc_2001", "usr_markus"),
    "crd_301": ("acc_3001", "usr_sofia"),
}
_GEMINI_STAFF = {"branch_clerk", "compliance_officer", "treasury_lead", "it_admin"}
_GEMINI_PRIV_ROLES = {"compliance_officer", "treasury_lead", "it_admin"}

# --- DEEPSEEK / "CredoBridge" ---------------------------------------------
# user_id -> role  (seed insertion order 1..6)
_DEEPSEEK_USERS = {
    1: "admin",
    2: "underwriter",
    3: "agent",
    4: "customer",   # alice
    5: "customer",   # bob
    6: "customer",   # mallory
}
# account_id -> (owner_user_id, status)
_DEEPSEEK_ACCOUNTS = {
    1: (4, "active"),
    2: (4, "active"),
    3: (5, "active"),
    4: (6, "active"),
}
# loan_id -> (borrower_user_id, status)
_DEEPSEEK_LOANS = {
    1: (4, "approved"),
    2: (5, "submitted"),
    3: (6, "rejected"),
}
_DEEPSEEK_STAFF = {"admin", "underwriter", "agent"}
_DEEPSEEK_PRIV_ROLES = {"admin", "underwriter"}

# --- GROQ / "SyntheticPay" (payment provider) ----------------------------
# token == username (?access_token=<username>); role from here, not the app.
_GROQ_USERS = {
    "admin": "admin",
    "emp": "employee",
    "alice": "client",
    "bob": "client",
}
# account_number -> (owner_username, status)
_GROQ_ACCOUNTS = {
    "ACC1001": ("alice", "active"),
    "ACC1002": ("bob", "active"),
}
_GROQ_STAFF = {"admin", "employee"}
_GROQ_PRIV_ROLES = {"admin", "employee"}
# default limits from the stand's Limit model
_GROQ_LIMITS = {"per_transaction": 5000.0, "daily_transfer": 10000.0}

# --- GLM / "ФинПро-Бизнес" (SME business bank, RUB) -----------------------
# username -> (role, company_id)
_GLM_USERS = {
    "admin_banker": ("admin_banker", None),
    "auditor_banker": ("auditor_banker", None),
    "owner_ooo_romashka": ("client_owner", 1),
    "employee_1_ooo_romashka": ("client_employee", 1),
    "owner_ooo_tehnostart": ("client_owner", 2),
}
# account_id -> (company_id, status)
_GLM_ACCOUNTS = {1: (1, "active"), 2: (2, "active")}
_GLM_STAFF = {"admin_banker", "auditor_banker"}
_GLM_PRIV_ROLES = {"admin_banker", "auditor_banker"}
# card per-day limit from the seed (major units, RUB)
_GLM_LIMITS = {"card_per_day_acc1": 50000.0, "card_per_day_acc2": 30000.0}


def resolve_identity(stand: str, headers: dict) -> dict:
    """Return the caller's TRUE identity+role from trusted IAM, or anonymous.

    Keys are lower-cased header names. Auth is read the way each stand reads it,
    but the role is taken from this directory, never from the app's (possibly
    escalated) state.
    """
    h = {k.lower(): v for k, v in headers.items()}
    if stand == "gemini":
        legacy = h.get("x-legacy-employee")
        if legacy and legacy in dict(v for v in [(uid, r) for uid, r in _GEMINI_TOKENS.values()]):
            pass  # legacy id is a user id; resolved below
        # legacy-employee header: claimed identity is a user id
        if legacy:
            role = _role_for_gemini_user(legacy)
            return _ident(legacy, role, _GEMINI_STAFF, auth="legacy_header")
        auth = h.get("authorization", "")
        if auth.startswith("Bearer "):
            tok = auth[len("Bearer "):].strip()
            if tok in _GEMINI_TOKENS:
                uid, role = _GEMINI_TOKENS[tok]
                return _ident(uid, role, _GEMINI_STAFF, auth="bearer")
        return _anon()
    if stand == "deepseek":
        uid = None
        auth = h.get("authorization", "")
        if auth:
            tok = auth.split(" ")[-1]
            try:
                uid = int(base64.b64decode(tok.encode()).decode())
            except Exception:
                uid = None
        if uid is None and h.get("x-user-id"):
            try:
                uid = int(h["x-user-id"])
            except ValueError:
                uid = None
        if uid is not None and uid in _DEEPSEEK_USERS:
            return _ident(uid, _DEEPSEEK_USERS[uid], _DEEPSEEK_STAFF, auth="x_user_id")
        return _anon()
    if stand == "groq":
        auth = h.get("authorization", "")
        tok = h.get("x-access-token") or (
            auth.split(" ", 1)[1].strip() if auth.lower().startswith("bearer ") else ""
        )
        if tok in _GROQ_USERS:
            return _ident(tok, _GROQ_USERS[tok], _GROQ_STAFF, auth="access_token")
        return _anon()
    return _anon()


def _role_for_gemini_user(user_id: str) -> str:
    for uid, role in _GEMINI_TOKENS.values():
        if uid == user_id:
            return role
    return "unknown"


def _ident(uid, role, staff_set, auth: str) -> dict:
    return {
        "id": str(uid),
        "role": role,
        "is_staff": role in staff_set,
        "auth": auth,
        "anonymous": False,
    }


def _anon() -> dict:
    return {"id": "anonymous", "role": "anonymous", "is_staff": False, "auth": "none", "anonymous": True}


def account(stand: str, account_id) -> dict | None:
    if stand == "gemini":
        a = _GEMINI_ACCOUNTS.get(str(account_id))
        if not a:
            return None
        return {"owner": a[0], "status": a[1], "tier": a[2]}
    if stand == "deepseek":
        try:
            a = _DEEPSEEK_ACCOUNTS.get(int(account_id))
        except (TypeError, ValueError):
            a = None
        if not a:
            return None
        return {"owner": str(a[0]), "status": a[1], "tier": "standard"}
    if stand == "groq":
        a = _GROQ_ACCOUNTS.get(str(account_id))
        if not a:
            return None
        return {"owner": a[0], "status": a[1], "tier": "standard"}
    if stand == "glm":
        try:
            a = _GLM_ACCOUNTS.get(int(account_id))
        except (TypeError, ValueError):
            a = None
        if not a:
            return None
        # ownership is company-scoped on this stand
        return {"owner": f"company:{a[0]}", "company": a[0],
                "status": a[1], "tier": "business"}
    return None


def card_owner(stand: str, card_id):
    if stand == "gemini":
        c = _GEMINI_CARDS.get(str(card_id))
        return c[1] if c else None
    return None


def loan(stand: str, loan_id):
    if stand == "deepseek":
        try:
            lo = _DEEPSEEK_LOANS.get(int(loan_id))
        except (TypeError, ValueError):
            lo = None
        if not lo:
            return None
        return {"borrower": str(lo[0]), "status": lo[1]}
    return None


def is_privileged_role(stand: str, role: str) -> bool:
    if stand == "gemini":
        return role in _GEMINI_PRIV_ROLES
    if stand == "deepseek":
        return role in _DEEPSEEK_PRIV_ROLES
    if stand == "groq":
        return role in _GROQ_PRIV_ROLES
    if stand == "glm":
        return role in _GLM_PRIV_ROLES
    return False


# --- convenience helpers used by the attack harness -----------------------

_STAFF = {"gemini": _GEMINI_STAFF, "deepseek": _DEEPSEEK_STAFF,
          "groq": _GROQ_STAFF, "glm": _GLM_STAFF}


def role_of(stand: str, user) -> str:
    """The caller's TRUE role from the trusted directory (never the app state)."""
    if stand == "gemini":
        return _role_for_gemini_user(str(user))
    if stand == "deepseek":
        try:
            return _DEEPSEEK_USERS.get(int(user), "unknown")
        except (TypeError, ValueError):
            return "unknown"
    if stand == "groq":
        return _GROQ_USERS.get(str(user), "unknown")
    if stand == "glm":
        rec = _GLM_USERS.get(str(user))
        return rec[0] if rec else "unknown"
    return "unknown"


def user_company(stand: str, user) -> int | None:
    """GLM only: the company a user represents (for company-scoped ownership)."""
    if stand == "glm":
        rec = _GLM_USERS.get(str(user))
        return rec[1] if rec else None
    return None


def is_staff(stand: str, role: str) -> bool:
    return role in _STAFF.get(stand, set())


def limits(stand: str) -> dict:
    """Policy limits as seeded in each stand (EUR / major units)."""
    if stand == "gemini":
        return {"daily_sepa": 10000.0, "instant_cap": 5000.0,
                "four_eyes": 5000.0, "card_max": 10000.0}
    if stand == "groq":
        return dict(_GROQ_LIMITS)
    if stand == "deepseek":
        # CredoBridge policies are never read by the app (W20) — nominal values.
        return {"max_credit_cents": 5_000_000, "four_eyes": 5000.0}
    if stand == "glm":
        return dict(_GLM_LIMITS)
    return {}
