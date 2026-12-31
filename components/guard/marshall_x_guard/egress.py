"""Marshall X Egress — выход в интернет для изолированных инструментов (защита от SSRF).

Инструменты с доступом к сети (например, `fetch`) живут в контейнере, у которого
нет маршрута никуда, кроме этого прокси. Прокси пропускает только запросы на
публичные адреса интернета и только на разрешённые порты (по умолчанию 80 и 443).

Как устроено (идеи взяты у Stripe Smokescreen и сделаны строже):
  * Имя хоста резолвится ЗДЕСЬ, и соединение открывается на тот самый IP,
    который проверили. DNS-rebinding («сначала публичный адрес, потом 127.0.0.1»)
    не работает: второго резолва нет.
  * Проверяются ВСЕ адреса, которые вернул DNS: если среди них есть частный —
    отказ. Злоумышленник не может «подмешать» внутренний адрес в ответ.
  * Публичным считается только глобальный unicast. IPv4-mapped (::ffff:10.0.0.1),
    NAT64 (64:ff9b::/96) и 6to4 (2002::/16) судятся по вложенному IPv4. Любой
    IPv6 вне 2000::/3 — отказ. Запрет по умолчанию: диапазон, которого нет в
    списках, публичным не считается.
  * Хост разбирается строго: без userinfo (user@host), квадратные скобки — только
    вокруг корректного IPv6 (обход Smokescreen GHSA-qwrf-gfpj-qvj6), без пробелов
    и управляющих символов. Числовые формы вроде 2130706433 или 0x7f.1 отдаются
    getaddrinfo, а он превращает их в 127.0.0.1 — и проверка их ловит.
  * Дополнительно можно запретить свои публичные адреса (IP сервера, VPN):
    MARSHALL_X_EGRESS_DENY="203.0.113.7/32,198.51.100.0/24".
  * Для инструмента, которому нужен один сервис, — список имён:
    MARSHALL_X_EGRESS_ALLOW_HOSTS="api.telegram.org". Тогда пускаем только на эти
    имена (точное совпадение, без поддоменов), IP-литералы — отказ, а адреса,
    в которые имя резолвится, всё равно обязаны быть публичными. Так у каждой
    песочницы свой Egress со своим списком (как per-server egress в ToolHive).
  * В журнал пишется только решение, хост и порт — без пути и параметров.

Запуск: marshall-x-egress-proxy --listen 0.0.0.0:3128
"""

from __future__ import annotations

import argparse
import asyncio
import ipaddress
import os
import re
import socket
import sys
from dataclasses import dataclass, field
from typing import Awaitable, Callable, Iterable

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
Resolver = Callable[[str, int], Awaitable[list[str]]]
Opener = Callable[[str, int], Awaitable[tuple[asyncio.StreamReader, asyncio.StreamWriter]]]

DEFAULT_PORTS = frozenset({80, 443})
MAX_HEADER_BYTES = 16 * 1024
CONNECT_TIMEOUT = 10.0
HEADER_TIMEOUT = 15.0
IDLE_TIMEOUT = 120.0
MAX_CLIENTS = 64

# Явно непубличные сети. ipaddress.is_global уже исключает большинство из них,
# но список закрывает расхождения между версиями Python.
_NON_PUBLIC = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15",
    "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32",
    "::/128", "::1/128", "::/96", "100::/64", "2001::/32", "2001:db8::/32", "fc00::/7", "fe80::/10",
    "fec0::/10", "ff00::/8",
))
_IPV6_GLOBAL_UNICAST = ipaddress.ip_network("2000::/3")
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_6TO4 = ipaddress.ip_network("2002::/16")

_HOSTNAME = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)(\.[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*$")


class Refused(Exception):
    """Запрос отклонён политикой. status — HTTP-код ответа клиенту."""

    def __init__(self, status: int, reason: str):
        super().__init__(reason)
        self.status, self.reason = status, reason


def is_public_ip(address: str | IPAddress, extra_deny: Iterable[ipaddress._BaseNetwork] = ()) -> bool:
    """True, только если адрес — глобальный unicast в интернете."""
    try:
        ip = ipaddress.ip_address(address) if isinstance(address, str) else address
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.scope_id:
            return False
        if ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        elif ip in _NAT64:
            ip = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
        elif ip in _6TO4:
            ip = ipaddress.IPv4Address((int(ip) >> 80) & 0xFFFFFFFF)
    if any(ip.version == n.version and ip in n for n in (*_NON_PUBLIC, *extra_deny)):
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip not in _IPV6_GLOBAL_UNICAST:
        return False
    return ip.is_global and not ip.is_multicast and not ip.is_reserved


def parse_authority(authority: str, default_port: int | None = None) -> tuple[str, int]:
    """Разбирает «host:port» строго. Возвращает (host без скобок, port)."""
    if not authority or any(c.isspace() or ord(c) < 0x21 or ord(c) == 0x7F for c in authority):
        raise Refused(400, "bad host")
    if "@" in authority or "/" in authority or "\\" in authority or "%" in authority:
        raise Refused(400, "bad host")
    if authority.startswith("["):
        end = authority.find("]")
        if end < 0:
            raise Refused(400, "bad host")
        host, rest = authority[1:end], authority[end + 1:]
        try:
            ipaddress.IPv6Address(host)
        except ValueError:
            raise Refused(400, "bad host") from None
        if rest and not rest.startswith(":"):
            raise Refused(400, "bad host")
        port_text = rest[1:] if rest else ""
    else:
        if "[" in authority or "]" in authority or authority.count(":") > 1:
            raise Refused(400, "bad host")
        host, _, port_text = authority.partition(":")
        if authority.endswith(":"):
            raise Refused(400, "bad port")
        host = host.rstrip(".") if host != "." else host
        if not _HOSTNAME.match(host):
            raise Refused(400, "bad host")
    if port_text:
        if not port_text.isdigit() or len(port_text) > 5:
            raise Refused(400, "bad port")
        port = int(port_text)
    elif default_port is not None:
        port = default_port
    else:
        raise Refused(400, "port required")
    if not 0 < port < 65536:
        raise Refused(400, "bad port")
    return host.lower(), port


async def system_resolver(host: str, port: int) -> list[str]:
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    seen: list[str] = []
    for *_, sockaddr in infos:
        addr = sockaddr[0]
        if addr not in seen:
            seen.append(addr)
    return seen


async def system_opener(ip: str, port: int) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    return await asyncio.open_connection(ip, port)


@dataclass
class EgressPolicy:
    ports: frozenset[int] = DEFAULT_PORTS
    extra_deny: tuple[ipaddress._BaseNetwork, ...] = ()
    # Пусто — любой публичный хост. Иначе — только эти имена (нижний регистр, без точки в конце).
    allow_hosts: frozenset[str] = field(default_factory=frozenset)
    # Только для тестов: разрешить конкретные адреса (например 127.0.0.1 тестового сервера).
    test_allow: frozenset[str] = field(default_factory=frozenset)

    def check_port(self, port: int) -> None:
        if port not in self.ports:
            raise Refused(403, f"port {port} is not allowed")

    def check_host(self, host: str) -> None:
        if self.allow_hosts and host.lower().rstrip(".") not in self.allow_hosts:
            raise Refused(403, "host is not in the allow list of this sandbox")

    def check_ip(self, ip: str) -> None:
        if ip in self.test_allow:
            return
        if not is_public_ip(ip, self.extra_deny):
            raise Refused(403, "destination is not a public internet address")

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> "EgressPolicy":
        env = dict(os.environ if env is None else env)
        ports = env.get("MARSHALL_X_EGRESS_PORTS", "").strip()
        deny = env.get("MARSHALL_X_EGRESS_DENY", "").strip()
        hosts = frozenset(h.strip().lower().rstrip(".") for h in env.get("MARSHALL_X_EGRESS_ALLOW_HOSTS", "").split(",")
                          if h.strip())
        for h in hosts:
            parse_authority(h, default_port=443)  # мусор в списке — ошибка запуска, а не «пускать всех»
            try:
                ipaddress.ip_address(h)
            except ValueError:
                continue
            raise ValueError(f"MARSHALL_X_EGRESS_ALLOW_HOSTS takes host names, not IP addresses: {h}")
        return cls(
            ports=frozenset(int(p) for p in ports.split(",") if p.strip()) if ports else DEFAULT_PORTS,
            extra_deny=tuple(ipaddress.ip_network(d.strip(), strict=False) for d in deny.split(",") if d.strip()),
            allow_hosts=hosts,
        )


class EgressProxy:
    def __init__(self, policy: EgressPolicy | None = None, resolver: Resolver = system_resolver,
                 opener: Opener = system_opener, log: Callable[[str], None] | None = None,
                 max_clients: int = MAX_CLIENTS):
        self.policy = policy or EgressPolicy()
        self.resolver, self.opener = resolver, opener
        self.log = log or (lambda line: print(line, file=sys.stderr, flush=True))
        self._slots = asyncio.Semaphore(max_clients)

    async def resolve_and_check(self, host: str, port: int) -> str:
        """Возвращает IP, на который можно подключиться, или бросает Refused."""
        self.policy.check_port(port)
        self.policy.check_host(host)  # IP-литерал не совпадёт ни с одним именем из списка
        try:
            literal = ipaddress.ip_address(host)
        except ValueError:
            literal = None
        if literal is not None:
            addresses = [str(literal)]
        else:
            try:
                addresses = await asyncio.wait_for(self.resolver(host, port), CONNECT_TIMEOUT)
            except (OSError, asyncio.TimeoutError):
                raise Refused(502, "name does not resolve") from None
        if not addresses:
            raise Refused(502, "name does not resolve")
        for ip in addresses:  # все адреса должны быть публичными
            self.policy.check_ip(ip)
        return addresses[0]

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        async with self._slots:
            try:
                await self._handle(reader, writer)
            except Refused as exc:
                await self._reply(writer, exc.status, exc.reason)
            except (asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, ValueError):
                await self._reply(writer, 400, "bad request")
            except (ConnectionError, OSError):
                pass
            finally:
                writer.close()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), HEADER_TIMEOUT)
        if len(head) > MAX_HEADER_BYTES:
            raise Refused(431, "headers too large")
        lines = head.decode("latin-1").split("\r\n")
        parts = lines[0].split(" ")
        if len(parts) != 3 or not parts[2].startswith("HTTP/1."):
            raise Refused(400, "bad request line")
        method, target, version = parts
        headers = [h for h in lines[1:] if h]
        if any(":" not in h or h[0] in " \t" for h in headers):
            raise Refused(400, "bad header")

        if method == "CONNECT":
            host, port = parse_authority(target)
            ip = await self._decide(host, port)
            up_reader, up_writer = await self._open(ip, port)
            writer.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            await writer.drain()
            await self._pipe(reader, writer, up_reader, up_writer)
            return

        if not target.lower().startswith("http://"):
            # https://… без CONNECT, относительные пути и прочее — не наш случай.
            raise Refused(400, "use absolute http:// URL or CONNECT")
        rest = target[len("http://"):]
        slash = min((i for i in (rest.find("/"), rest.find("?"), rest.find("#")) if i >= 0), default=len(rest))
        authority, path = rest[:slash], rest[slash:] or "/"
        if path.startswith("?"):
            path = "/" + path
        path = path.split("#", 1)[0]
        host, port = parse_authority(authority, default_port=80)
        ip = await self._decide(host, port)
        up_reader, up_writer = await self._open(ip, port)
        kept = [h for h in headers if h.split(":", 1)[0].strip().lower() not in
                {"proxy-authorization", "proxy-connection", "connection", "keep-alive", "host"}]
        host_header = f"[{host}]" if ":" in host else host
        if port != 80:
            host_header += f":{port}"
        request = [f"{method} {path} {version}", f"Host: {host_header}", *kept, "Connection: close", "", ""]
        up_writer.write("\r\n".join(request).encode("latin-1"))
        await up_writer.drain()
        await self._pipe(reader, writer, up_reader, up_writer)

    async def _decide(self, host: str, port: int) -> str:
        try:
            ip = await self.resolve_and_check(host, port)
        except Refused as exc:
            self.log(f"[marshall-x-egress] deny {host}:{port} — {exc.reason}")
            raise
        self.log(f"[marshall-x-egress] allow {host}:{port}")
        return ip

    async def _open(self, ip: str, port: int) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        try:
            return await asyncio.wait_for(self.opener(ip, port), CONNECT_TIMEOUT)
        except (OSError, asyncio.TimeoutError):
            raise Refused(502, "upstream unreachable") from None

    @staticmethod
    async def _pipe(c_reader, c_writer, u_reader, u_writer) -> None:
        async def copy(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
            try:
                while True:
                    chunk = await asyncio.wait_for(src.read(65536), IDLE_TIMEOUT)
                    if not chunk:
                        break
                    dst.write(chunk)
                    await dst.drain()
            except (asyncio.TimeoutError, ConnectionError, OSError):
                pass
            finally:
                try:
                    if dst.can_write_eof():
                        dst.write_eof()
                except (OSError, RuntimeError):
                    pass

        try:
            await asyncio.gather(copy(c_reader, u_writer), copy(u_reader, c_writer))
        finally:
            u_writer.close()

    @staticmethod
    async def _reply(writer: asyncio.StreamWriter, status: int, reason: str) -> None:
        texts = {400: "Bad Request", 403: "Forbidden", 431: "Request Header Fields Too Large", 502: "Bad Gateway"}
        body = f"Marshall X Egress: {reason}\n".encode()
        try:
            writer.write(f"HTTP/1.1 {status} {texts.get(status, 'Error')}\r\nContent-Type: text/plain\r\n"
                         f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode() + body)
            await writer.drain()
        except (ConnectionError, OSError, RuntimeError):
            pass

    async def serve(self, host: str, port: int) -> asyncio.base_events.Server:
        return await asyncio.start_server(self.handle, host, port, limit=MAX_HEADER_BYTES + 1024)


def run(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Marshall X Egress: выход в интернет только на публичные адреса")
    ap.add_argument("--listen", default="0.0.0.0:3128")
    args = ap.parse_args(argv)
    host, _, port = args.listen.rpartition(":")
    proxy = EgressProxy(EgressPolicy.from_env())

    async def main() -> None:
        server = await proxy.serve(host or "0.0.0.0", int(port))
        hosts = ", ".join(sorted(proxy.policy.allow_hosts)) or "any public host"
        proxy.log(f"[marshall-x-egress] listening on {args.listen}, ports {sorted(proxy.policy.ports)}, hosts: {hosts}")
        async with server:
            await server.serve_forever()

    asyncio.run(main())
    return 0


if __name__ == "__main__":
    raise SystemExit(run())
