"""Сквозной тест с настоящим MCP-сервером @modelcontextprotocol/server-filesystem.

Запускается, только если есть npx и пакет можно скачать (MARSHALL_X_E2E=1).
Guard поднимается настоящим uvicorn, прокси — настоящим процессом.
"""

import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import httpx
import pytest

pytestmark = pytest.mark.skipif(
    os.environ.get("MARSHALL_X_E2E") != "1" or shutil.which("npx") is None,
    reason="сквозной тест: MARSHALL_X_E2E=1 и npx",
)
GUARD_DIR = Path(__file__).resolve().parent.parent
FS_PACKAGE = "@modelcontextprotocol/server-filesystem@2.4.1"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture()
def guard(tmp_path):
    port = free_port()
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    policy = tmp_path / "policy.yaml"
    policy.write_text((GUARD_DIR / "policies/default.yaml").read_text(encoding="utf-8")
                      .replace("/workspace/{user}", f"{workspace}/{{user}}")
                      .replace("  - /workspace", f"  - {workspace}"), encoding="utf-8")
    env = os.environ | {"MARSHALL_X_GUARD_POLICY": str(policy), "MARSHALL_X_GUARD_AUDIT": str(tmp_path / "audit.jsonl"),
                        "MARSHALL_X_GUARD_TOKEN": ""}
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "--factory", "marshall_x_guard.api:create_app",
                             "--port", str(port)], cwd=GUARD_DIR, env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    url = f"http://127.0.0.1:{port}"
    for _ in range(50):
        try:
            if httpx.get(url + "/health").status_code == 200:
                break
        except httpx.HTTPError:
            time.sleep(0.1)
    yield url, workspace
    proc.terminate()
    proc.wait(5)


class Session:
    def __init__(self, guard_url, workspace, risk, wait=0, command=None, user=None, server="files", actions=None,
                 paths=None):
        actions = json.dumps(actions or {"write_file": "write", "read_text_file": "read"})
        extra = ["--paths", json.dumps(paths)] if paths else []
        command = command or ["npx", "-y", FS_PACKAGE, str(workspace)]
        env = os.environ | ({"MARSHALL_X_USER_ID": user} if user else {})
        self.p = subprocess.Popen(
            [sys.executable, "-m", "marshall_x_guard.mcp_proxy", "--server", server, "--risk", risk,
             "--guard-url", guard_url, "--actions", actions, "--wait", str(wait), *extra, "--", *command],
            cwd=GUARD_DIR, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1,
            env=env)
        self.next_id = 0
        self.send("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                 "clientInfo": {"name": "marshall-x-test", "version": "0"}})
        self.p.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
        self.p.stdin.flush()

    def send(self, method, params):
        self.next_id += 1
        self.p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params}) + "\n")
        self.p.stdin.flush()
        want = self.next_id
        while True:
            line = self.p.stdout.readline()
            if not line:
                raise RuntimeError(self.p.stderr.read())
            msg = json.loads(line)
            if msg.get("id") == want:
                return msg

    def call(self, name, arguments):
        return self.send("tools/call", {"name": name, "arguments": arguments})["result"]

    def close(self):
        self.p.stdin.close()
        self.p.wait(10)


def text(result):
    return " ".join(c.get("text", "") for c in result.get("content", []))


def test_real_filesystem_server_through_guard(guard):
    url, ws = guard
    s = Session(url, ws, risk="low")
    try:
        tools = {t["name"] for t in s.send("tools/list", {})["result"]["tools"]}
        assert {"write_file", "read_text_file"} <= tools  # прокси не мешает обычным сообщениям

        ok = s.call("write_file", {"path": str(ws / "plan.md"), "content": "# План\n"})
        assert not ok.get("isError"), text(ok)
        assert (ws / "plan.md").read_text(encoding="utf-8") == "# План\n"

        blocked = s.call("read_text_file", {"path": str(ws / ".." / ".." / "etc" / "passwd")})
        assert blocked["isError"] and "заблокировал" in text(blocked)

        secret = s.call("write_file", {"path": str(ws / "k.txt"), "content": "sk-ant-" + "x" * 30})
        assert secret["isError"] and not (ws / "k.txt").exists()
    finally:
        s.close()
    assert httpx.get(url + "/v1/audit/verify").json()["ok"] is True


def test_link_click_then_retry(guard):
    """Режим по умолчанию: ссылка сразу в чате, человек нажал, агент повторил."""
    url, ws = guard
    s = Session(url, ws, risk="unverified")
    try:
        args = {"path": str(ws / "later.txt"), "content": "ok"}
        first = s.call("write_file", args)
        assert first["isError"] and "/confirm/" in text(first) and not (ws / "later.txt").exists()
        link = text(first).split("/confirm/")[1].split()[0]
        httpx.post(url + f"/confirm/{link}/approve")
        second = s.call("write_file", args)
        assert not second.get("isError") and (ws / "later.txt").read_text() == "ok"
    finally:
        s.close()


def test_unverified_tool_waits_for_human_click(guard):
    url, ws = guard
    s = Session(url, ws, risk="unverified", wait=20)
    result = {}

    def approve_when_pending():
        for _ in range(100):
            pend = httpx.get(url + "/v1/approvals", params={"user_id": "local"}).json()
            if pend:
                # человек открыл ссылку и нажал «Разрешить»
                assert "Разрешить" in httpx.get(url + f"/confirm/{pend[0]['id']}").text
                httpx.post(url + f"/confirm/{pend[0]['id']}/approve")
                result["clicked"] = True
                return
            time.sleep(0.1)

    t = threading.Thread(target=approve_when_pending)
    t.start()
    try:
        out = s.call("write_file", {"path": str(ws / "approved.txt"), "content": "ok"})
    finally:
        t.join()
        s.close()
    assert result.get("clicked") and not out.get("isError")
    assert (ws / "approved.txt").read_text() == "ok"


# ---------- песочница: мост + у каждого человека своё ----------

MEMORY_PACKAGE = "@modelcontextprotocol/server-memory@2.2.2"


@pytest.fixture()
def sandbox_serve(tmp_path):
    procs = []

    def start(name, *args):
        sock = tmp_path / "run" / name / f"{name}.sock"
        proc = subprocess.Popen([sys.executable, "-c", "from marshall_x_guard.sandbox import run_serve; run_serve()",
                                 "--socket", str(sock), *args], cwd=GUARD_DIR,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        procs.append(proc)
        for _ in range(100):
            if sock.exists():
                break
            time.sleep(0.05)
        return str(sock)

    yield start
    for proc in procs:
        proc.terminate()
        proc.wait(5)


def bridge(sock):
    return [sys.executable, "-c", "from marshall_x_guard.sandbox import run_connect; raise SystemExit(run_connect())", sock]


FS_ACTIONS = {"write_file": "write", "read_text_file": "read", "move_file": "write"}
FS_PATHS = {"write_file": ["path"], "read_text_file": ["path"], "move_file": ["source", "destination"]}


def test_filesystem_sandbox_gives_each_person_own_folder(guard, sandbox_serve):
    url, ws = guard
    sock = sandbox_serve("filesystem", "--user-dir", f"{ws}/{{user}}", "--",
                         "npx", "-y", FS_PACKAGE, f"{ws}/{{user}}")

    def session(user):
        return Session(url, ws, risk="low", command=bridge(sock), user=user, server="filesystem",
                       actions=FS_ACTIONS, paths=FS_PATHS)

    alice = session("alice")
    try:
        ok = alice.call("write_file", {"path": str(ws / "alice" / "plan.md"), "content": "секрет Алисы"})
        assert not ok.get("isError"), text(ok)
        rel = alice.call("write_file", {"path": "notes.md", "content": "относительный путь"})
        assert not rel.get("isError"), text(rel)                     # Guard и сервер считают от папки Алисы
        outside = alice.call("write_file", {"path": str(ws / "shared.md"), "content": "x"})
        assert outside.get("isError") and "личной папки" in text(outside) and not (ws / "shared.md").exists()
    finally:
        alice.close()
    assert (ws / "alice" / "plan.md").read_text(encoding="utf-8") == "секрет Алисы"
    assert (ws / "alice" / "notes.md").read_text(encoding="utf-8") == "относительный путь"

    bob = session("bob")
    try:
        peek = bob.call("read_text_file", {"path": str(ws / "alice" / "plan.md")})
        # чужую папку теперь останавливает уже Guard (раньше — только сервер файлов)
        assert peek.get("isError") and "личной папки" in text(peek) and "секрет" not in text(peek)
        steal = bob.call("move_file", {"source": str(ws / "alice" / "plan.md"), "destination": "loot.md"})
        assert steal.get("isError") and "личной папки" in text(steal)
    finally:
        bob.close()
    assert (ws / "alice" / "plan.md").exists() and not (ws / "bob" / "loot.md").exists()
    audit = (ws.parent / "audit.jsonl").read_text(encoding="utf-8")
    assert audit.count('"rule": "outside_user_root"') == 3 and "plan.md" not in audit
    assert httpx.get(url + "/v1/audit/verify").json()["ok"] is True


def test_memory_sandbox_keeps_memories_apart(guard, sandbox_serve, tmp_path):
    url, ws = guard
    data = tmp_path / "data"
    sock = sandbox_serve("memory", "--user-dir", f"{data}/{{user}}",
                         "--env", f"MEMORY_FILE_PATH={data}/{{user}}/memory.jsonl", "--", "npx", "-y", MEMORY_PACKAGE)
    actions = {"create_entities": "write", "read_graph": "read"}
    alice = Session(url, ws, risk="low", command=bridge(sock), user="alice", server="memory", actions=actions)
    try:
        r = alice.call("create_entities", {"entities": [{"name": "Проект Аврора", "entityType": "project",
                                                          "observations": ["бюджет согласован"]}]})
        assert not r.get("isError"), text(r)
    finally:
        alice.close()
    assert "Аврора" in (data / "alice" / "memory.jsonl").read_text(encoding="utf-8")

    bob = Session(url, ws, risk="low", command=bridge(sock), user="bob", server="memory", actions=actions)
    try:
        graph = bob.call("read_graph", {})
        assert not graph.get("isError") and "Аврора" not in text(graph)
    finally:
        bob.close()
