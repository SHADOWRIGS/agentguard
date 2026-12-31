"""Marshall X Egress (защита от SSRF) и мост в песочницу. Без интернета: DNS и сеть подменены."""

import asyncio
import io
import os
import sys
import threading

import pytest

from marshall_x_guard.egress import EgressPolicy, EgressProxy, Refused, is_public_ip, parse_authority
from marshall_x_guard.sandbox import SandboxServer, connect, hello_line, parse_hello, run_serve


# ---------- какие адреса считаются интернетом ----------

@pytest.mark.parametrize("ip", [
    "127.0.0.1", "127.1.2.3", "10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.1.1", "169.254.169.254",
    "100.100.100.200", "100.64.0.1", "0.0.0.0", "255.255.255.255", "224.0.0.1", "240.0.0.1", "198.18.0.1",
    "192.0.2.1", "::1", "::", "fe80::1", "fc00::1", "fd00:ec2::254", "ff02::1",
    "::ffff:127.0.0.1", "::ffff:10.0.0.1", "64:ff9b::a9fe:a9fe", "2002:c0a8:0101::1", "::127.0.0.1",
    "2001:db8::1", "2001::1", "not-an-ip",
])
def test_private_and_special_addresses_refused(ip):
    assert not is_public_ip(ip)


@pytest.mark.parametrize("ip", ["1.1.1.1", "93.184.215.14", "8.8.8.8", "2606:4700:4700::1111", "::ffff:1.1.1.1",
                                "64:ff9b::101:101", "2002:0101:0101::1"])
def test_public_addresses_allowed(ip):
    assert is_public_ip(ip)


def test_extra_deny_blocks_own_public_ip():
    import ipaddress
    assert not is_public_ip("1.1.1.1", [ipaddress.ip_network("1.1.1.0/24")])
    policy = EgressPolicy.from_env({"MARSHALL_X_EGRESS_DENY": "8.8.8.8/32, 2606:4700::/32", "MARSHALL_X_EGRESS_PORTS": "443"})
    assert policy.ports == {443}
    with pytest.raises(Refused):
        policy.check_ip("8.8.8.8")
    with pytest.raises(Refused):
        policy.check_ip("2606:4700:4700::1111")


# ---------- разбор хоста ----------

@pytest.mark.parametrize("authority,expected", [
    ("example.com:443", ("example.com", 443)), ("Example.COM.:80", ("example.com", 80)),
    ("[2606:4700::1111]:443", ("2606:4700::1111", 443)), ("1.1.1.1:443", ("1.1.1.1", 443)),
])
def test_parse_authority_ok(authority, expected):
    assert parse_authority(authority) == expected


@pytest.mark.parametrize("authority", [
    "user@127.0.0.1:443", "evil.com@127.0.0.1:80", "[127.0.0.1]:443", "[example.com]:443", "[::1:443",
    "example.com", "example.com:", "example.com:99999", "example.com:+80", "exa mple.com:80", "a/b:80",
    "example.com\r\nX: y:80", "::1:443", "127.0.0.1%25eth0:80", "",
])
def test_parse_authority_rejects_tricks(authority):
    with pytest.raises(Refused):
        parse_authority(authority)


# ---------- прокси целиком ----------

class FakeNet:
    """Подменённые DNS и сеть: записывает, куда на самом деле подключились."""

    def __init__(self, dns, upstream_port=None):
        self.dns, self.upstream_port, self.connected = dns, upstream_port, []

    async def resolve(self, host, port):
        answer = self.dns[host]
        if callable(answer):
            return answer()
        return list(answer)

    async def open(self, ip, port):
        self.connected.append((ip, port))
        return await asyncio.open_connection("127.0.0.1", self.upstream_port)


async def _upstream_server(received):
    async def handle(reader, writer):
        data = await reader.readuntil(b"\r\n\r\n")
        received.append(data.decode())
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello")
        await writer.drain()
        writer.close()
    return await asyncio.start_server(handle, "127.0.0.1", 0)


async def _ask(proxy_port, raw):
    reader, writer = await asyncio.open_connection("127.0.0.1", proxy_port)
    writer.write(raw)
    await writer.drain()
    data = await asyncio.wait_for(reader.read(), 5)
    writer.close()
    return data.decode()


def _run(coro):
    return asyncio.run(coro)


def test_http_forward_to_public_host_and_headers_cleaned():
    async def scenario():
        received = []
        up = await _upstream_server(received)
        net = FakeNet({"example.com": ["93.184.215.14"]}, up.sockets[0].getsockname()[1])
        logs = []
        proxy = EgressProxy(resolver=net.resolve, opener=net.open, log=logs.append)
        srv = await proxy.serve("127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        out = await _ask(port, b"GET http://example.com/page?q=secret HTTP/1.1\r\nHost: wrong\r\n"
                               b"Proxy-Authorization: x\r\nUser-Agent: t\r\n\r\n")
        srv.close(); up.close()
        return out, received, net.connected, logs

    out, received, connected, logs = _run(scenario())
    assert out.startswith("HTTP/1.1 200") and out.endswith("hello")
    assert connected == [("93.184.215.14", 80)]                 # подключились к проверенному IP
    req = received[0]
    assert req.startswith("GET /page?q=secret HTTP/1.1\r\n") and "Host: example.com\r\n" in req
    assert "Proxy-Authorization" not in req and "Host: wrong" not in req and "Connection: close" in req
    assert logs == ["[marshall-x-egress] allow example.com:80"]     # без пути и параметров


@pytest.mark.parametrize("request_line,dns", [
    (b"GET http://192.168.1.1/ HTTP/1.1", {}),
    (b"GET http://169.254.169.254/latest/meta-data/ HTTP/1.1", {}),
    (b"GET http://[::ffff:127.0.0.1]/ HTTP/1.1", {}),
    (b"GET http://internal.test/ HTTP/1.1", {"internal.test": ["10.1.2.3"]}),
    (b"GET http://2130706433/ HTTP/1.1", {"2130706433": ["127.0.0.1"]}),          # десятичная запись 127.0.0.1
    (b"GET http://mixed.test/ HTTP/1.1", {"mixed.test": ["93.184.215.14", "127.0.0.1"]}),  # подмешан частный
    (b"CONNECT guard:8787 HTTP/1.1", {"guard": ["172.18.0.5"]}),                 # другой порт
    (b"CONNECT guard:443 HTTP/1.1", {"guard": ["172.18.0.5"]}),                  # сервис docker
    (b"CONNECT example.com:22 HTTP/1.1", {"example.com": ["93.184.215.14"]}),    # не 80/443
    (b"CONNECT user@127.0.0.1:443 HTTP/1.1", {}),
    (b"GET https://example.com/ HTTP/1.1", {}),
    (b"GET /relative HTTP/1.1", {}),
])
def test_ssrf_attempts_refused_without_connecting(request_line, dns):
    async def scenario():
        net = FakeNet(dns)
        proxy = EgressProxy(resolver=net.resolve, opener=net.open, log=lambda _: None)
        srv = await proxy.serve("127.0.0.1", 0)
        out = await _ask(srv.sockets[0].getsockname()[1], request_line + b"\r\nHost: x\r\n\r\n")
        srv.close()
        return out, net.connected

    out, connected = _run(scenario())
    assert out.split(" ")[1] in {"400", "403"}, out
    assert connected == []


def test_dns_rebinding_uses_checked_address():
    """Второй ответ DNS был бы 127.0.0.1, но прокси резолвит один раз и подключается к проверенному IP."""
    answers = iter([["93.184.215.14"], ["127.0.0.1"]])

    async def scenario():
        received = []
        up = await _upstream_server(received)
        net = FakeNet({"rebind.test": lambda: next(answers)}, up.sockets[0].getsockname()[1])
        proxy = EgressProxy(resolver=net.resolve, opener=net.open, log=lambda _: None)
        srv = await proxy.serve("127.0.0.1", 0)
        out = await _ask(srv.sockets[0].getsockname()[1], b"GET http://rebind.test/ HTTP/1.1\r\n\r\n")
        srv.close(); up.close()
        return out, net.connected

    out, connected = _run(scenario())
    assert out.startswith("HTTP/1.1 200") and connected == [("93.184.215.14", 80)]


def test_connect_tunnel_pipes_bytes():
    async def scenario():
        async def echo(reader, writer):
            writer.write(b"pong:" + await reader.read(4))
            await writer.drain()
            writer.close()
        up = await asyncio.start_server(echo, "127.0.0.1", 0)
        net = FakeNet({"example.com": ["93.184.215.14"]}, up.sockets[0].getsockname()[1])
        proxy = EgressProxy(resolver=net.resolve, opener=net.open, log=lambda _: None)
        srv = await proxy.serve("127.0.0.1", 0)
        reader, writer = await asyncio.open_connection("127.0.0.1", srv.sockets[0].getsockname()[1])
        writer.write(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
        head = await reader.readuntil(b"\r\n\r\n")
        writer.write(b"ping")
        await writer.drain()
        body = await asyncio.wait_for(reader.read(), 5)
        writer.close(); srv.close(); up.close()
        return head, body, net.connected

    head, body, connected = _run(scenario())
    assert head.startswith(b"HTTP/1.1 200") and body == b"pong:ping" and connected == [("93.184.215.14", 443)]


def test_unresolvable_and_garbage():
    async def scenario():
        async def fail(host, port):
            raise OSError("nxdomain")
        proxy = EgressProxy(resolver=fail, log=lambda _: None)
        srv = await proxy.serve("127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        a = await _ask(port, b"GET http://nope.invalid/ HTTP/1.1\r\n\r\n")
        b = await _ask(port, b"hello\r\n\r\n")
        c = await _ask(port, b"GET http://example.com/ HTTP/1.1\r\n bad-fold\r\n\r\n")
        srv.close()
        return a, b, c

    a, b, c = _run(scenario())
    assert " 502 " in a and " 400 " in b and " 400 " in c


# ---------- Egress со списком хостов (песочница Telegram) ----------

def _decide(policy, host, port, dns):
    async def scenario():
        net = FakeNet(dns)
        proxy = EgressProxy(policy, resolver=net.resolve, opener=net.open, log=lambda _: None)
        return await proxy.resolve_and_check(host, port)
    return _run(scenario())


TG = EgressPolicy(ports=frozenset({443}), allow_hosts=frozenset({"api.telegram.org"}))


def test_allow_hosts_lets_only_listed_name_through():
    assert _decide(TG, "api.telegram.org", 443, {"api.telegram.org": ["149.154.167.220"]}) == "149.154.167.220"


@pytest.mark.parametrize("host,port,dns", [
    ("example.com", 443, {"example.com": ["93.184.215.14"]}),                 # не в списке
    ("evil.api.telegram.org", 443, {"evil.api.telegram.org": ["1.1.1.1"]}),    # поддомены не считаются
    ("api.telegram.org.evil.com", 443, {"api.telegram.org.evil.com": ["1.1.1.1"]}),
    ("149.154.167.220", 443, {}),                                             # IP-литерал — даже публичный
    ("api.telegram.org", 80, {"api.telegram.org": ["149.154.167.220"]}),       # только 443
    ("api.telegram.org", 443, {"api.telegram.org": ["10.0.0.5"]}),             # имя из списка, но адрес частный
])
def test_allow_hosts_refuses_everything_else(host, port, dns):
    with pytest.raises(Refused):
        _decide(TG, host, port, dns)


def test_allow_hosts_from_env():
    policy = EgressPolicy.from_env({"MARSHALL_X_EGRESS_ALLOW_HOSTS": " API.Telegram.org. ,", "MARSHALL_X_EGRESS_PORTS": "443"})
    assert policy.allow_hosts == {"api.telegram.org"} and policy.ports == {443}
    assert EgressPolicy.from_env({}).allow_hosts == frozenset()                # пусто — любой публичный хост
    for bad in ("149.154.167.220", "user@api.telegram.org", "a b"):
        with pytest.raises((ValueError, Refused)):
            EgressPolicy.from_env({"MARSHALL_X_EGRESS_ALLOW_HOSTS": bad})


# ---------- мост stdio ⇄ unix-сокет ----------

ECHO = [sys.executable, "-u", "-c",
        "import sys,os\nfor l in sys.stdin: print(os.getpid(), l.strip(), flush=True)"]


def _serve(server):
    loop = asyncio.new_event_loop()
    ready = threading.Event()

    def runner():
        asyncio.set_event_loop(loop)
        srv = loop.run_until_complete(server.start())
        ready.set()
        loop.run_forever()
        srv.close()

    t = threading.Thread(target=runner, daemon=True)
    t.start()
    ready.wait(5)

    def stop():
        loop.call_soon_threadsafe(loop.stop)
        t.join(5)
    return stop


@pytest.fixture
def sandbox(tmp_path):
    sock = str(tmp_path / "s" / "echo.sock")
    server = SandboxServer(sock, ECHO, max_sessions=2)
    stop = _serve(server)
    yield sock, server
    stop()


def _session(sock, lines, user="u1"):
    out = io.BytesIO()
    code = connect(sock, stdin=io.BytesIO("".join(f"{l}\n" for l in lines).encode()), stdout=out, user=user)
    return code, out.getvalue().decode().splitlines()


def _raw(sock, data):
    import socket as _s
    c = _s.socket(_s.AF_UNIX, _s.SOCK_STREAM)
    c.connect(sock)
    c.sendall(data)
    c.shutdown(_s.SHUT_WR)
    c.settimeout(10)
    chunks = []
    while chunk := c.recv(4096):
        chunks.append(chunk)
    c.close()
    return b"".join(chunks)


def test_bridge_roundtrip_and_separate_process_per_session(sandbox):
    sock, _ = sandbox
    assert oct(os.stat(sock).st_mode & 0o777) == "0o660"
    code, first = _session(sock, ['{"jsonrpc":"2.0","id":1}', "two"])
    assert code == 0 and [l.split(" ", 1)[1] for l in first] == ['{"jsonrpc":"2.0","id":1}', "two"]
    _, second = _session(sock, ["x"])
    assert first[0].split()[0] != second[0].split()[0]   # у каждой сессии свой процесс


def test_connect_reports_missing_sandbox(tmp_path, capsys):
    assert connect(str(tmp_path / "none.sock"), stdin=io.BytesIO(b""), stdout=io.BytesIO(), user="u1") == 1
    assert "песочница недоступна" in capsys.readouterr().err


def test_serve_refuses_to_replace_non_socket(tmp_path):
    path = tmp_path / "file"
    path.write_text("x")
    with pytest.raises(RuntimeError):
        asyncio.run(SandboxServer(path, ECHO).start())


# ---------- у каждого человека — своё ----------

def test_hello_line_roundtrip_and_rejects_tricks():
    assert parse_hello(hello_line("65a1f0c2e4b0a1b2c3d4e5f6")) == "65a1f0c2e4b0a1b2c3d4e5f6"
    for bad in ("", "..", "../etc", "a/b", "a b", "{{LIBRECHAT_USER_ID}}", "x" * 65, "й"):
        with pytest.raises(ValueError):
            hello_line(bad)
    for raw in (b"Marshall X-SANDBOX/1 user=..\n", b"Marshall X-SANDBOX/1 user=a/b\n", b"Marshall X-SANDBOX/1 user=ok",
                b"HELLO user=ok\n", b"Marshall X-SANDBOX/1 user=\xff\n", b"Marshall X-SANDBOX/1 user=" + b"a" * 200 + b"\n"):
        assert parse_hello(raw) is None, raw


SHOW = [sys.executable, "-u", "-c",
        "import sys,os\nprint(sys.argv[1], os.environ.get('MEMORY_FILE_PATH'), flush=True)\nsys.stdin.read()",
        "/workspace/{user}"]


def test_user_gets_own_args_env_and_private_dir(tmp_path):
    sock = str(tmp_path / "s" / "mem.sock")
    root = tmp_path / "data"
    server = SandboxServer(sock, SHOW, user_dirs=[f"{root}/{{user}}"],
                           env={"MEMORY_FILE_PATH": f"{root}/{{user}}/memory.jsonl"})
    stop = _serve(server)
    try:
        _, a = _session(sock, [], user="alice")
        _, b = _session(sock, [], user="bob")
    finally:
        stop()
    assert a == [f"/workspace/alice {root}/alice/memory.jsonl"]
    assert b == [f"/workspace/bob {root}/bob/memory.jsonl"]
    assert oct((root / "alice").stat().st_mode & 0o777) == "0o700" and (root / "bob").is_dir()


def test_session_without_valid_hello_never_starts_server(tmp_path):
    marker = tmp_path / "started"
    cmd = [sys.executable, "-c", f"open({str(marker)!r}, 'w').close()"]
    sock = str(tmp_path / "s" / "x.sock")
    stop = _serve(SandboxServer(sock, cmd, user_dirs=[f"{tmp_path}/d/{{user}}"]))
    try:
        assert _raw(sock, b'{"jsonrpc":"2.0","id":1}\n') == b""            # сразу JSON-RPC, без «чей сеанс»
        assert _raw(sock, b"Marshall X-SANDBOX/1 user=../../etc\n{}\n") == b""   # попытка выйти из папки
    finally:
        stop()
    assert not marker.exists() and not (tmp_path / "d").exists()


def test_connect_refuses_without_user(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("MARSHALL_X_USER_ID", raising=False)
    assert connect(str(tmp_path / "x.sock"), stdin=io.BytesIO(b""), stdout=io.BytesIO()) == 2
    monkeypatch.setenv("MARSHALL_X_USER_ID", "{{LIBRECHAT_USER_ID}}")   # LibreChat не подставил id
    assert connect(str(tmp_path / "x.sock"), stdin=io.BytesIO(b""), stdout=io.BytesIO()) == 2
    assert "чей это сеанс" in capsys.readouterr().err


@pytest.mark.parametrize("bad", [["/workspace/shared"], ["relative/{user}"]])
def test_user_dir_must_be_absolute_and_per_user(tmp_path, bad):
    with pytest.raises(ValueError):
        SandboxServer(str(tmp_path / "x.sock"), ECHO, user_dirs=bad)
    with pytest.raises(SystemExit):
        run_serve(["--socket", str(tmp_path / "x.sock"), "--user-dir", bad[0], "--", "true"])
