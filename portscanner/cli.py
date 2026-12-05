"""Command-line interface for the port scanner."""

from __future__ import annotations

import argparse
import ipaddress
import json
import socket
from pathlib import Path

from .scanner import PortResult, scan
from .services import COMMON_SERVICES


def _to_port(token: str) -> int:
    token = token.strip()
    try:
        port = int(token)
    except ValueError:
        try:
            port = socket.getservbyname(token, "tcp")
        except OSError as exc:
            raise ValueError(f"puerto desconocido: {token!r}") from exc
    if not 1 <= port <= 65535:
        raise ValueError(f"puerto fuera de rango: {port}")
    return port


def parse_ports(spec: str) -> list[int]:
    """Parse specs like ``22,80,1000-1010,http`` or ``top``."""
    spec = spec.strip().lower()
    if spec in {"top", "common"}:
        return sorted(COMMON_SERVICES)

    ports: set[int] = set()
    for chunk in spec.split(","):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            start, end = chunk.split("-", 1)
            low, high = _to_port(start), _to_port(end)
            if low > high:
                raise ValueError(f"rango inválido: {chunk!r}")
            ports.update(range(low, high + 1))
        else:
            ports.add(_to_port(chunk))
    if not ports:
        raise ValueError("no se especificó ningún puerto")
    return sorted(ports)


def expand_targets(target: str) -> list[str]:
    """Turn an IP, hostname or CIDR into a list of addresses."""
    target = target.strip()
    try:
        network = ipaddress.ip_network(target, strict=False)
    except ValueError:
        network = None
    if network is not None:
        return [str(ip) for ip in network.hosts()] or [str(network.network_address)]

    try:
        infos = socket.getaddrinfo(target, None)
    except socket.gaierror as exc:
        raise ValueError(f"no se pudo resolver el objetivo {target!r}") from exc
    hosts: list[str] = []
    for info in infos:
        address = info[4][0]
        if address not in hosts:
            hosts.append(address)
    return hosts


def _print_result(result: PortResult) -> None:
    location = f"{result.host}:{result.port}"
    service = result.service or "?"
    banner = f"  {result.banner}" if result.banner else ""
    print(f"[{result.state:<8}] {location:<24} {service:<12}{banner}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="portscanner",
        description="Escáner de puertos TCP concurrente con detección de servicios.",
        epilog=(
            "Ejemplos:\n"
            "  python -m portscanner 192.168.1.10\n"
            "  python -m portscanner 192.168.1.0/24 -p 22,80,443\n"
            "  python -m portscanner ejemplo.com -p 1-1024 -t 0.5 -w 200\n"
            "  python -m portscanner 127.0.0.1 -p top --json reporte.json\n\n"
            "Úsalo solo contra sistemas que te pertenezcan o para los que tengas "
            "autorización escrita."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("target", help="IP, hostname o rango CIDR (ej: 192.168.1.0/24)")
    parser.add_argument(
        "-p",
        "--ports",
        default="top",
        help="puertos: 22,80,1000-1010,http o 'top' (por defecto)",
    )
    parser.add_argument(
        "-t",
        "--timeout",
        type=float,
        default=1.0,
        help="timeout por puerto en segundos (por defecto 1.0)",
    )
    parser.add_argument(
        "-w",
        "--workers",
        type=int,
        default=100,
        help="conexiones en paralelo (por defecto 100)",
    )
    parser.add_argument(
        "--show-closed",
        action="store_true",
        help="mostrar también puertos cerrados o filtrados",
    )
    parser.add_argument(
        "--json",
        metavar="ARCHIVO",
        help="guardar los resultados en un archivo JSON",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.timeout <= 0:
        parser.error("--timeout debe ser mayor que 0")
    if args.workers < 1:
        parser.error("--workers debe ser al menos 1")

    try:
        ports = parse_ports(args.ports)
        hosts = expand_targets(args.target)
    except ValueError as exc:
        parser.error(str(exc))

    preview = ", ".join(hosts[:5]) + (" ..." if len(hosts) > 5 else "")
    print(f"Objetivo: {len(hosts)} host(s) ({preview})")
    print(f"Puertos: {len(ports)} | timeout: {args.timeout}s | hilos: {args.workers}")
    print()

    open_count = 0

    def on_result(result: PortResult) -> None:
        nonlocal open_count
        if result.state == "open":
            open_count += 1
        if result.state == "open" or args.show_closed:
            _print_result(result)

    try:
        results = scan(
            hosts,
            ports,
            timeout=args.timeout,
            workers=args.workers,
            on_result=on_result,
        )
    except KeyboardInterrupt:
        print("\nInterrumpido por el usuario.")
        return 130

    print()
    print(f"Listo: {open_count} puerto(s) abierto(s) de {len(results)} comprobado(s).")

    if args.json:
        payload = {
            "target": args.target,
            "hosts": hosts,
            "ports": ports,
            "results": [
                result.as_dict()
                for result in results
                if result.state == "open" or args.show_closed
            ],
        }
        Path(args.json).write_text(
            json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        print(f"Resultados guardados en {args.json}")

    return 0
