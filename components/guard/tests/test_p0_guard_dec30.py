"""P0 negative tests for the Guard component (MARSHALL_X_RULES.md, sections 2-4),
on the real FastAPI app, the real approval store and the real audit file.
Written before the fixes; each was red on the code it targets."""

import hmac
import threading
import time

import pytest
from fastapi.testclient import TestClient
from marshall_x_guard import api as api_mod
from marshall_x_guard import approvals as approvals_mod
from marshall_x_guard.api import create_app
from marshall_x_guard.approvals import ApprovalStore
from marshall_x_guard.audit import AuditLog

CONFIRM_BODY = {"user_id": "u", "server": "telegram", "tool": "send_message",
                "arguments": {"chat_id": "@x", "text": "hi"}, "server_risk": "low"}
TOKEN = "t" * 8 + "0123456789abcdef0123456789"


def _app(tmp_path, **kw):
    kw.setdefault("telegram", None)
    return create_app(audit_path=str(tmp_path / "audit.jsonl"), **kw)


# --- fail-closed auth -----------------------------------------------------------

def test_empty_token_refuses_to_start(tmp_path, monkeypatch):
    monkeypatch.delenv("MARSHALL_X_GUARD_TOKEN", raising=False)
    monkeypatch.delenv("MARSHALL_X_GUARD_INSECURE_DEV", raising=False)
    with pytest.raises(RuntimeError):
        _app(tmp_path, api_token="")


def test_empty_token_open_only_with_explicit_dev_flag(tmp_path, monkeypatch):
    monkeypatch.setenv("MARSHALL_X_GUARD_INSECURE_DEV", "1")
    c = TestClient(_app(tmp_path, api_token=""))
    assert c.post("/v1/evaluate", json=CONFIRM_BODY).status_code == 200


def test_token_is_compared_in_constant_time(tmp_path, monkeypatch):
    calls = []
    real = hmac.compare_digest

    def spy(a, b):
        calls.append(1)
        return real(a, b)

    monkeypatch.setattr(api_mod.hmac, "compare_digest", spy)
    c = TestClient(_app(tmp_path, api_token=TOKEN))
    assert c.post("/v1/evaluate", json=CONFIRM_BODY, headers={"Authorization": "Bearer x"}).status_code == 401
    assert c.post("/v1/evaluate", json=CONFIRM_BODY,
                  headers={"Authorization": f"Bearer {TOKEN}"}).status_code == 200
    assert calls, "token check does not use hmac.compare_digest"


# --- /confirm: CSRF and cross-site ----------------------------------------------

def _pending(c):
    r = c.post("/v1/evaluate", json=CONFIRM_BODY, headers={"Authorization": f"Bearer {TOKEN}"}).json()
    assert r["decision"] == "confirm"
    return r


def test_confirm_post_without_page_token_is_refused(tmp_path):
    c = TestClient(_app(tmp_path, api_token=TOKEN))
    r = _pending(c)
    resp = c.post(f"/confirm/{r['approval_id']}/approve")  # what a forged cross-site form sends
    assert resp.status_code == 403, resp.text
    st = c.get(f"/v1/approvals/{r['approval_id']}", headers={"Authorization": f"Bearer {TOKEN}"}).json()
    assert st["status"] == "pending"


def test_confirm_post_from_other_origin_is_refused(tmp_path):
    import re

    c = TestClient(_app(tmp_path, api_token=TOKEN))
    r = _pending(c)
    page = c.get(r["confirm_url"]).text
    csrf = re.search(r'name=csrf value="([^"]+)"', page)
    assert csrf, "confirm page carries no CSRF token"
    resp = c.post(f"/confirm/{r['approval_id']}/approve", data={"csrf": csrf.group(1)},
                  headers={"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"})
    assert resp.status_code == 403, resp.text


def test_confirm_with_page_token_works(tmp_path):
    import re

    c = TestClient(_app(tmp_path, api_token=TOKEN))
    r = _pending(c)
    page = c.get(r["confirm_url"]).text
    csrf = re.search(r'name=csrf value="([^"]+)"', page).group(1)
    other = _pending(TestClient(_app(tmp_path / "b", api_token=TOKEN)))
    # a token from one approval does not work for another
    assert c.post(f"/confirm/{other['approval_id']}/approve", data={"csrf": csrf}).status_code in (403, 404)
    ok = c.post(f"/confirm/{r['approval_id']}/approve", data={"csrf": csrf})
    assert ok.status_code == 200 and "Разрешено" in ok.text


# --- approvals: atomic create ---------------------------------------------------

def test_create_is_atomic_for_the_same_action(monkeypatch):
    store = ApprovalStore()
    real = approvals_mod.secrets.token_urlsafe

    def slow(n):  # widens the gap between "is there one already?" and "insert"
        time.sleep(0.005)
        return real(n)

    monkeypatch.setattr(approvals_mod.secrets, "token_urlsafe", slow)
    barrier = threading.Barrier(32)
    ids, lock = [], threading.Lock()

    def go():
        barrier.wait()
        p = store.create("u", "telegram.send_message", "x", fingerprint="fp-1")
        with lock:
            ids.append(p.id)

    ts = [threading.Thread(target=go) for _ in range(32)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    assert len(set(ids)) == 1, f"{len(set(ids))} pending approvals for one action"
    assert len(store.list_for("u")) == 1


# --- audit: truncation is detected ----------------------------------------------

def _filled(tmp_path, n=5):
    log = AuditLog(tmp_path / "audit.jsonl")
    for i in range(n):
        log.append("evaluate", {"i": i})
    return log


def test_tail_truncation_is_detected(tmp_path):
    log = _filled(tmp_path)
    lines = log.path.read_text().splitlines(keepends=True)
    log.path.write_text("".join(lines[:3]))  # last two records cut off; the chain itself is intact
    assert AuditLog(log.path).verify()["ok"] is False


def test_deleting_the_whole_log_is_detected(tmp_path):
    log = _filled(tmp_path)
    log.path.unlink()
    assert AuditLog(log.path).verify()["ok"] is False


def test_untouched_log_verifies(tmp_path):
    log = _filled(tmp_path)
    assert AuditLog(log.path).verify() == {"ok": True, "records": 5, "keyed": True}


# --- Added after the independent mutation run (checker found these by probing)

def test_cut_tail_and_deleted_checkpoint_is_not_readopted(tmp_path):
    log = _filled(tmp_path)
    lines = log.path.read_text().splitlines(keepends=True)
    log.path.write_text("".join(lines[:3]))
    log.checkpoint_path.unlink()
    again = AuditLog(log.path)  # used to write a fresh checkpoint silently
    assert again.verify()["ok"] is False
    with pytest.raises(RuntimeError):
        again.append("evaluate", {"i": 99})


def test_recomputed_checkpoint_without_the_key_is_detected(tmp_path):
    import hashlib
    import json as _json

    log = _filled(tmp_path)
    lines = log.path.read_text().splitlines(keepends=True)
    log.path.write_text("".join(lines[:3]))
    last = _json.loads(lines[2])["hash"]
    forged = {"records": 3, "hash": last, "mac": hashlib.sha256(f"3|{last}".encode()).hexdigest()}
    log.checkpoint_path.write_text(_json.dumps(forged))
    assert AuditLog(log.path).verify()["ok"] is False


def test_guard_refuses_to_start_without_audit_key(tmp_path, monkeypatch):
    monkeypatch.delenv("MARSHALL_X_GUARD_AUDIT_KEY", raising=False)
    with pytest.raises(RuntimeError):
        _app(tmp_path, api_token=TOKEN)


def test_legacy_journal_adopted_only_with_explicit_flag(tmp_path, monkeypatch):
    log = _filled(tmp_path)
    log.checkpoint_path.unlink()
    assert AuditLog(log.path).verify()["ok"] is False
    monkeypatch.setenv("MARSHALL_X_GUARD_AUDIT_BOOTSTRAP", "1")
    adopted = AuditLog(log.path)
    v = adopted.verify()
    assert v["ok"] is True and v["records"] == 6  # 5 old + the visible checkpoint_bootstrap record
