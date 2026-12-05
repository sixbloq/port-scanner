"""Core TCP port scanning logic."""

from __future__ import annotations

import errno
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Callable, Iterable

from .services import guess_service, is_http_port

# Windows returns WSAECONNREFUSED instead of errno.ECONNREFUSED.
_CONN_REFUSED = {errno.ECONNREFUSED, 10061}


@dataclass(frozen=True)
class PortResult:
    """Outcome of probing a single TCP port."""

    host: str
    port: int
    state: str  # "open", "closed" or "filtered"
    service: str | None = None
    banner: str | None = None

    def as_dict(self) -> dict:
        return {
            "host": self.host,
            "port": self.port,
            "state": self.state,
            "service": self.service,
            "banner": self.banner,
        }


def scan_port(host: str, port: int, timeout: float = 1.0) -> PortResult:
    """Probe a single TCP port on ``host``."""
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        code = sock.connect_ex((host, port))
        if code != 0:
            state = "closed" if code in _CONN_REFUSED else "filtered"
            return PortResult(host, port, state)
        banner = _grab_banner(sock, host, port)
        return PortResult(host, port, "open", guess_service(port, banner), banner)
    except OSError:
        return PortResult(host, port, "filtered")
    finally:
        sock.close()


def _grab_banner(sock: socket.socket, host: str, port: int) -> str | None:
    """Try to read a short service banner from an already connected socket."""
    try:
        if is_http_port(port):
            host_header = f"[{host}]" if ":" in host else host
            request = (
                "HEAD / HTTP/1.0\r\n"
                f"Host: {host_header}\r\n"
                "User-Agent: portscanner/0.1\r\n\r\n"
            )
            sock.sendall(request.encode())
        data = sock.recv(1024)
    except (TimeoutError, socket.timeout, OSError):
        return None
    return _clean_banner(data)


def _clean_banner(data: bytes) -> str | None:
    if not data:
        return None
    lines = data.decode("utf-8", errors="replace").splitlines()
    if not lines:
        return None
    line = lines[0].strip()
    return line[:120] or None


def scan(
    hosts: Iterable[str],
    ports: Iterable[int],
    timeout: float = 1.0,
    workers: int = 100,
    on_result: Callable[[PortResult], None] | None = None,
) -> list[PortResult]:
    """Scan every host/port combination concurrently.

    ``on_result`` is invoked in the calling thread as each probe finishes,
    which makes it safe for streaming output.
    """
    host_list = list(hosts)
    port_list = list(ports)
    results: list[PortResult] = []
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futures = [
            pool.submit(scan_port, host, port, timeout)
            for host in host_list
            for port in port_list
        ]
        for future in as_completed(futures):
            result = future.result()
            results.append(result)
            if on_result is not None:
                on_result(result)
    results.sort(key=lambda item: (item.host, item.port))
    return results
