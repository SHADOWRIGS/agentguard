import json
from pathlib import Path

from fastapi.testclient import TestClient

from marshall_x_guard.api import create_app
from marshall_x_guard.audit import AuditLog
from marshall_x_guard.mcp_proxy import Interceptor


def confirm(c, approval_id, choice):
    """Click a button on the confirm page the way a browser does: with the page's CSRF field."""
    import re as _re

    page = c.get(f"/confirm/{approval_id}").text
    csrf = _re.search(r'name=csrf value="([^"]+)"', page).group(1)
    return c.post(f"/confirm/{approval_id}/{choice}", data={"csrf": csrf})


def make_client(tmp_path, token=""):
    app = create_app(audit_path=str(tmp_path / "audit.jsonl"), api_token=token, insecure_dev=not token)
    return TestClient(app)


def test_health(tmp_path):
    assert make_client(tmp_path).get("/health").json()["ok"] is True


def test_token_required(tmp_path):
    c = make_client(tmp_path, token="s3cret")
    body = {"user_id": "u", "server": "files", "tool": "read_file", "arguments": {}}
    assert c.post("/v1/evaluate", json=body).status_code == 401
    ok = c.post("/v1/evaluate", json=body, headers={"Authorization": "Bearer s3cret"})
    assert ok.status_code == 200 and ok.json()["decision"] == "allow"


def test_confirm_flow_through_web_page(tmp_path):
    c = make_client(tmp_path)
    r = c.post("/v1/evaluate", json={"user_id": "u", "server": "telegram", "tool": "send_message",
                                      "arguments": {"chat_id": "@x", "text": "<b>hi</b>"}, "server_risk": "low"}).json()
    assert r["decision"] == "confirm" and r["approval_id"]
    page = c.get(r["confirm_url"]).text
    assert "Разрешить" in page and "&lt;b&gt;hi&lt;/b&gt;" in page  # текст экранирован
    assert c.get("/v1/approvals", params={"user_id": "u"}).json()[0]["id"] == r["approval_id"]
    done = confirm(c, r["approval_id"], "approve")
    assert "Разрешено" in done.text
    assert c.get(f"/v1/approvals/{r['approval_id']}").json()["status"] == "approved"
    assert c.get("/v1/approvals", params={"user_id": "u"}).json() == []


def test_approval_is_single_use_and_bound_to_exact_action(tmp_path):
    c = make_client(tmp_path)
    body = {"user_id": "u", "server": "telegram", "tool": "send_message",
            "arguments": {"chat_id": "@x", "text": "Акция"}, "server_risk": "low"}
    first = c.post("/v1/evaluate", json=body).json()
    again = c.post("/v1/evaluate", json=body).json()
    assert again["approval_id"] == first["approval_id"]  # повтор до решения — та же ссылка
    confirm(c, first["approval_id"], "approve")
    changed = c.post("/v1/evaluate", json=body | {"arguments": {"chat_id": "@x", "text": "Другое"}}).json()
    assert changed["decision"] == "confirm"           # разрешение не переносится на другое действие
    other_user = c.post("/v1/evaluate", json=body | {"user_id": "v"}).json()
    assert other_user["decision"] == "confirm"        # и на другого человека
    ok = c.post("/v1/evaluate", json=body).json()
    assert ok["decision"] == "allow" and ok["rule"] == "approved_by_user"
    assert c.post("/v1/evaluate", json=body).json()["decision"] == "confirm"  # одноразово
    assert c.get(f"/v1/approvals/{first['approval_id']}").json()["status"] == "used"


def test_audit_chain_and_tamper_detection(tmp_path):
    path = tmp_path / "audit.jsonl"
    c = TestClient(create_app(audit_path=str(path), api_token="", insecure_dev=True))
    for tool in ("read_file", "send_message", "delete_file"):
        c.post("/v1/evaluate", json={"user_id": "u", "server": "s", "tool": tool, "arguments": {"text": "secret data"}})
    v = c.get("/v1/audit/verify").json()
    assert v["ok"] is True and v["records"] == 3
    raw = path.read_text(encoding="utf-8")
    assert "secret data" not in raw  # аргументы в журнал не попадают
    lines = raw.splitlines()
    rec = json.loads(lines[1])
    rec["data"]["decision"] = "allow"
    lines[1] = json.dumps(rec, ensure_ascii=False)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert AuditLog(path).verify() == {"ok": False, "records": 1, "broken_at_line": 2}


def test_approval_expires(tmp_path):
    from marshall_x_guard.approvals import ApprovalStore
    s = ApprovalStore(ttl_seconds=10)
    p = s.create("u", "t", "x")
    assert s.get(p.id, now=p.created + 11).status == "expired"
    assert s.decide(p.id, True).status == "expired"


def _interceptor(verdict, statuses=()):
    statuses = list(statuses)
    return Interceptor("telegram", "u", "low", evaluate=lambda payload: verdict,
                       poll=lambda _id: {"status": statuses.pop(0) if statuses else "pending"},
                       wait_seconds=5, poll_interval=0, sleep=lambda _s: None)


MSG = {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "send_message", "arguments": {"text": "hi"}}}


def test_proxy_passes_other_messages_and_allowed_calls():
    i = _interceptor({"decision": "allow"})
    assert i.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}) is None
    assert i.handle(MSG) is None


def test_proxy_blocks_denied_with_explanation():
    out = _interceptor({"decision": "deny", "explanation": "Нельзя"}).handle(MSG)
    assert out["id"] == 7 and out["result"]["isError"] and out["result"]["content"][0]["text"] == "Нельзя"


def test_proxy_returns_link_immediately_by_default():
    v = {"decision": "confirm", "approval_id": "a1", "confirm_url": "/confirm/a1", "explanation": "Отправить?"}
    i = Interceptor("telegram", "u", "low", evaluate=lambda p: v, poll=lambda _: {"status": "pending"},
                    public_url="https://marshall-x.app")
    text = i.handle(MSG)["result"]["content"][0]["text"]
    assert "https://marshall-x.app/confirm/a1" in text and "повтори" in text


def test_proxy_waits_for_human():
    v = {"decision": "confirm", "approval_id": "a1", "confirm_url": "/confirm/a1", "explanation": "?"}
    assert _interceptor(v, ["pending", "approved"]).handle(MSG) is None
    denied = _interceptor(v, ["pending", "denied"]).handle(MSG)
    assert "не разрешили" in denied["result"]["content"][0]["text"]


def test_proxy_fails_closed_when_guard_down():
    def boom(_):
        raise ConnectionError("down")
    i = Interceptor("s", "u", "low", evaluate=boom, poll=lambda _: {})
    assert "недоступна" in i.handle(MSG)["result"]["content"][0]["text"]


def test_proxy_end_to_end_with_fake_server(tmp_path):
    """Реальный процесс: прокси + фейковый MCP-сервер, Guard подменён на встроенный ответ."""
    import subprocess
    import sys
    fake = tmp_path / "fake_server.py"
    fake.write_text(
        "import sys, json\n"
        "for line in sys.stdin:\n"
        "    m = json.loads(line)\n"
        "    print(json.dumps({'jsonrpc':'2.0','id':m['id'],'result':{'echo':m['method']}}), flush=True)\n",
        encoding="utf-8")
    guard = tmp_path / "guard_stub.py"
    guard.write_text(
        "import json, sys\n"
        "sys.path.insert(0, %r)\n"
        "from marshall_x_guard import mcp_proxy\n"
        "class Stub:\n"
        "    def __init__(self, *a, **k): pass\n"
        "    def evaluate(self, p): return {'decision': 'deny', 'explanation': 'blocked'} if p['tool']=='delete_all' else {'decision':'allow'}\n"
        "    def approval(self, i): return {'status':'pending'}\n"
        "mcp_proxy.GuardClient = Stub\n"
        "raise SystemExit(mcp_proxy.run(sys.argv[1:]))\n" % str(Path(__file__).resolve().parent.parent),
        encoding="utf-8")
    msgs = [
        {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "read_file", "arguments": {}}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "delete_all", "arguments": {}}},
    ]
    proc = subprocess.run(
        [sys.executable, str(guard), "--server", "fake", "--", sys.executable, str(fake)],
        input="".join(json.dumps(m) + "\n" for m in msgs), capture_output=True, text=True, timeout=30)
    replies = {r["id"]: r for r in (json.loads(l) for l in proc.stdout.splitlines() if l.strip())}
    assert replies[1]["result"] == {"echo": "tools/list"}
    assert replies[2]["result"] == {"echo": "tools/call"}
    assert replies[3]["result"]["isError"] and replies[3]["result"]["content"][0]["text"] == "blocked"
