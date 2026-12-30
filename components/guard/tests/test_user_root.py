"""«Только своя папка»: Guard (второй слой) и отдельный uid на человека в песочнице."""

import os
import shutil
import sys
import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from marshall_x_guard.api import create_app
from marshall_x_guard.mcp_proxy import Interceptor
from marshall_x_guard.policy import Decision, Policy, ToolCall, resolve_in_root
from marshall_x_guard.sandbox import SandboxServer, parse_uid_range, run_serve

from test_egress_sandbox import _serve, _session

POLICY = Path(__file__).resolve().parent.parent / "policies" / "default.yaml"
FS_ACTIONS = {"read_text_file": "read", "read_multiple_files": "read", "write_file": "write",
              "move_file": "write", "copy_file": "write", "list_allowed_directories": "read"}


@pytest.fixture()
def policy():
    return Policy.from_file(POLICY)


def fs(tool, user="alice", path_args=(), action=None, server="filesystem", **arguments):
    return ToolCall(user_id=user, server=server, tool=tool, arguments=arguments, server_risk="low",
                    action_class=action or FS_ACTIONS.get(tool), path_args=list(path_args))


# ---------- разбор пути ----------

@pytest.mark.parametrize("raw,expected", [
    ("/workspace/alice", "/workspace/alice"),
    ("/workspace/alice/", "/workspace/alice"),
    ("/workspace/alice/plan.md", "/workspace/alice/plan.md"),
    ("/workspace//alice/./notes/a.md", "/workspace/alice/notes/a.md"),
    ("plan.md", "/workspace/alice/plan.md"),              # относительный — от папки человека, как у сервера
    ("./notes/../x", None),                               # «..» Guard не разрешает вовсе
    ("", "/workspace/alice"),
    (".", "/workspace/alice"),
    ("/workspace/alice2/x", None),                        # совпадение префикса строки — не та папка
    ("/workspace/alicex", None),
    ("/workspace/bob/plan.md", None),
    ("/workspace", None),
    ("/workspace/", None),
    ("/etc/passwd", None),
    ("~/notes.md", None),                                 # сервер раскрыл бы ~ в домашнюю папку
    ("~alice/x", None),
    ("C:/Users/x", None),
    ("c:x", None),
    ("a\\..\\..\\bob", None),
    ("/workspace/alice/a\x00b", None),
    ("/Workspace/alice/x", None),                         # регистр не угадываем
])
def test_resolve_in_root(raw, expected):
    assert resolve_in_root(raw, "/workspace/alice") == expected


# ---------- Guard ----------

def test_own_folder_is_allowed_for_read_and_write(policy):
    assert policy.evaluate(fs("write_file", path="/workspace/alice/plan.md", content="x")).decision == Decision.ALLOW
    assert policy.evaluate(fs("write_file", path="notes/plan.md", content="x")).decision == Decision.ALLOW
    assert policy.evaluate(fs("read_text_file", path="/workspace/alice/plan.md")).decision == Decision.ALLOW
    assert policy.evaluate(fs("list_allowed_directories")).decision == Decision.ALLOW
    assert policy.evaluate(fs("move_file", source="a.md", destination="/workspace/alice/b.md")).decision == Decision.ALLOW


@pytest.mark.parametrize("tool,args", [
    ("read_text_file", {"path": "/workspace/bob/plan.md"}),              # чтение тоже запрещено
    ("write_file", {"path": "/workspace/bob/plan.md", "content": "x"}),  # раньше: allow (внутри /workspace)
    ("write_file", {"path": "/workspace/alice2/plan.md", "content": "x"}),
    ("write_file", {"path": "/workspace/shared.md", "content": "x"}),
    ("read_multiple_files", {"paths": ["/workspace/alice/a.md", "/workspace/bob/b.md"]}),
    ("move_file", {"source": "/workspace/alice/a.md", "destination": "/workspace/bob/a.md"}),
    ("copy_file", {"source": "/workspace/bob/a.md", "destination": "a.md"}),
    ("read_text_file", {"path": "~/x"}),
    ("read_text_file", {"path": "/tmp/x"}),
])
def test_other_folders_are_denied(policy, tool, args):
    v = policy.evaluate(fs(tool, **args))
    assert v.decision == Decision.DENY and v.rule == "outside_user_root"
    assert "вашей личной папки" in v.explanation


def test_path_args_from_catalog_are_checked_too(policy):
    # новый инструмент с необычным именем аргумента: каталог сказал, что «from» — путь
    call = fs("copy_file", path_args=["from"], **{"from": "/workspace/bob/secret.md", "to_name": "a.md"})
    assert policy.evaluate(call).decision == Decision.DENY
    call = fs("copy_file", path_args=["from"], **{"from": "/workspace/alice/a.md", "to_name": "a.md"})
    assert policy.evaluate(call).decision == Decision.ALLOW


def test_tool_unknown_to_catalog_is_denied_on_scoped_server(policy):
    v = policy.evaluate(fs("zip_folder", action=None, folder="/workspace/bob"))
    assert v.decision == Decision.DENY and "не описан в каталоге" in v.explanation


@pytest.mark.parametrize("user", ["", "..", "a/b", "{{LIBRECHAT_USER_ID}}", "x" * 65])
def test_bad_user_id_is_denied(policy, user):
    v = policy.evaluate(fs("read_text_file", user=user, path="plan.md"))
    assert v.decision == Decision.DENY and v.rule == "outside_user_root"


def test_pro_mode_cannot_open_other_folders():
    p = Policy.from_file(POLICY)
    p.user_overrides = {"alice": {"filesystem.write_file": "allow"}}
    assert p.evaluate(fs("write_file", path="/workspace/bob/x", content="x")).decision == Decision.DENY


def test_other_servers_keep_old_rules(policy):
    call = fs("write_file", server="files", path="/workspace/bob/x", content="x")
    assert policy.evaluate(call).decision == Decision.ALLOW
    # а «paths» теперь всегда считается путём: раньше /etc/passwd в списке проходил мимо жёсткого запрета
    hard = policy.evaluate(fs("read_multiple_files", server="files", paths=["/workspace/a", "/etc/passwd"]))
    assert hard.decision == Decision.DENY and hard.rule == "hard_deny"


@pytest.mark.parametrize("bad", ["workspace/{user}", "/workspace/u{user}", "/workspace/{user}/{user}",
                                 "/workspace", "/workspace/../{user}"])
def test_policy_rejects_bad_user_roots(bad):
    cfg = {"actions": {a: "allow" for a in ("read", "write", "send", "publish", "delete", "pay", "execute", "unknown")},
           "user_scoped_servers": {"filesystem": bad}}
    with pytest.raises(ValueError):
        Policy(cfg)


def test_api_and_proxy_pass_path_args(tmp_path):
    client = TestClient(create_app(Policy.from_file(POLICY), audit_path=str(tmp_path / "a.jsonl"), telegram=None, insecure_dev=True))
    r = client.post("/v1/evaluate", json={"user_id": "alice", "server": "filesystem", "tool": "copy_file",
                                          "action_class": "write", "server_risk": "low", "path_args": ["from"],
                                          "arguments": {"from": "/workspace/bob/a"}})
    assert r.json()["decision"] == "deny"

    seen = {}

    def evaluate(payload):
        seen.update(payload)
        return {"decision": "allow"}

    i = Interceptor("filesystem", "alice", "low", evaluate, lambda _: {}, action_classes={"copy_file": "write"},
                    path_args={"copy_file": ["from"]})
    i.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "copy_file", "arguments": {}}})
    assert seen["path_args"] == ["from"] and seen["action_class"] == "write"


# ---------- песочница: отдельный uid ----------

root_only = pytest.mark.skipif(os.geteuid() != 0 or sys.platform != "linux", reason="нужен root (как мост в контейнере)")


@pytest.fixture()
def base():
    d = Path(tempfile.mkdtemp(prefix="marshall-x-uid-"))
    d.chmod(0o711)       # как /workspace в образе: войти можно, перечислить чужие нельзя
    yield d
    shutil.rmtree(d, ignore_errors=True)


WHO = [sys.executable, "-u", "-c",
       "import os,sys\n"
       "print(os.getuid(), os.getgid(), os.getgroups(), os.getcwd(), oct(os.umask(0)), flush=True)\n"
       "for line in sys.stdin:\n"
       "    try:\n"
       "        print(open(line.strip()).read(), flush=True)\n"
       "    except OSError as e:\n"
       "        print('ERR', e.__class__.__name__, flush=True)\n"]


@root_only
def test_each_person_runs_under_own_uid_and_cannot_read_others(base):
    ws = base / "workspace"
    ws.mkdir(mode=0o711)
    sock = str(base / "s" / "fs.sock")
    server = SandboxServer(sock, WHO, user_dirs=[f"{ws}/{{user}}"], uid_range=(20000, 20999))
    stop = _serve(server)
    try:
        _, a = _session(sock, [], user="alice")
        (ws / "alice" / "plan.md").write_text("секрет Алисы")
        os.chown(ws / "alice" / "plan.md", 20000, 20000)
        os.chmod(ws / "alice" / "plan.md", 0o600)
        _, b = _session(sock, [str(ws / "alice" / "plan.md")], user="bob")
        _, a2 = _session(sock, [str(ws / "alice" / "plan.md")], user="alice")
    finally:
        stop()
    assert a[0] == f"20000 20000 [] {ws}/alice 0o77"
    assert b[0] == f"20001 20001 [] {ws}/bob 0o77"
    assert b[1] == "ERR PermissionError"                          # ядро не пускает Боба в папку Алисы
    assert a2[1] == "секрет Алисы"
    for name, uid in (("alice", 20000), ("bob", 20001)):
        st = (ws / name).lstat()
        assert (st.st_uid, st.st_gid, oct(st.st_mode & 0o777)) == (uid, uid, "0o700")

    # перезапуск: таблицы нет, uid берётся из владельца папки; новый человек — следующий uid
    server2 = SandboxServer(sock, WHO, user_dirs=[f"{ws}/{{user}}"], uid_range=(20000, 20999))
    stop = _serve(server2)
    try:
        _, b = _session(sock, [], user="bob")
        _, c = _session(sock, [], user="carol")
    finally:
        stop()
    assert b[0].startswith("20001 ") and c[0].startswith("20002 ")


@root_only
def test_memory_style_two_folders_share_one_uid(base):
    ws, data = base / "workspace", base / "data"
    ws.mkdir(mode=0o711)
    data.mkdir(mode=0o711)
    server = SandboxServer(str(base / "x.sock"), WHO, user_dirs=[f"{data}/{{user}}", f"{ws}/{{user}}"],
                           uid_range=(30000, 30010))
    server.prepare("alice")
    assert (data / "alice").stat().st_uid == (ws / "alice").stat().st_uid == 30000
    assert server.spawn_options("alice") == {"cwd": f"{data}/alice", "user": 30000, "group": 30000,
                                             "extra_groups": [], "umask": 0o077}


@root_only
def test_suspicious_folders_refuse_the_session(base):
    ws = base / "workspace"
    ws.mkdir(mode=0o711)
    server = SandboxServer(str(base / "x.sock"), WHO, user_dirs=[f"{ws}/{{user}}"], uid_range=(20000, 20001))
    (ws / "root-owned").mkdir()                                    # владелец вне диапазона (например, старая папка)
    with pytest.raises(RuntimeError, match="outside"):
        server.prepare("root-owned")
    (ws / "eve").symlink_to(base)                                  # ссылка вместо папки
    with pytest.raises(RuntimeError, match="not a directory"):
        server.prepare("eve")
    server.prepare("alice")
    server.prepare("bob")
    with pytest.raises(RuntimeError, match="exhausted"):           # диапазон кончился — не делим uid
        server.prepare("carol")
    assert not (ws / "carol").exists()


@root_only
def test_session_with_bad_folder_never_starts_server(base):
    ws = base / "workspace"
    ws.mkdir(mode=0o711)
    (ws / "mallory").mkdir()                                       # root-владелец: подозрительно
    marker = base / "started"
    cmd = [sys.executable, "-c", f"open({str(marker)!r}, 'w').close()"]
    sock = str(base / "s" / "x.sock")
    stop = _serve(SandboxServer(sock, cmd, user_dirs=[f"{ws}/{{user}}"], uid_range=(20000, 20999)))
    try:
        assert _session(sock, [], user="mallory")[1] == []
    finally:
        stop()
    assert not marker.exists()


def test_cwd_is_person_folder_without_uid_range(tmp_path):
    server = SandboxServer(str(tmp_path / "x.sock"), WHO, user_dirs=[f"{tmp_path}/w/{{user}}"])
    server.prepare("alice")
    assert server.spawn_options("alice") == {"cwd": f"{tmp_path}/w/alice"}
    assert SandboxServer(str(tmp_path / "x.sock"), WHO).spawn_options("alice") == {}


@pytest.mark.parametrize("bad", ["0-100", "100-20000", "20000", "a-b", "30000-20000", "20000-20000", "-1-5"])
def test_uid_range_must_be_safe(bad):
    with pytest.raises(ValueError):
        parse_uid_range(bad)
    assert parse_uid_range("20000-59999") == (20000, 59999)


def test_uid_range_needs_user_dir_and_root(tmp_path, monkeypatch):
    with pytest.raises(ValueError, match="user-dir"):
        SandboxServer(str(tmp_path / "x.sock"), WHO, uid_range=(20000, 20999))
    monkeypatch.setattr(os, "geteuid", lambda: 10001)
    with pytest.raises(ValueError, match="root"):
        SandboxServer(str(tmp_path / "x.sock"), WHO, user_dirs=[f"{tmp_path}/{{user}}"], uid_range=(20000, 20999))
    with pytest.raises(SystemExit):
        run_serve(["--socket", str(tmp_path / "x.sock"), "--uid-range", "0-5", "--user-dir", f"{tmp_path}/{{user}}",
                   "--", "true"])
