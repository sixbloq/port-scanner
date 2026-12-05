"""Well-known TCP services and light banner-based fingerprinting."""

from __future__ import annotations

COMMON_SERVICES: dict[int, str] = {
    20: "ftp-data",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    69: "tftp",
    80: "http",
    110: "pop3",
    111: "rpcbind",
    119: "nntp",
    123: "ntp",
    135: "msrpc",
    137: "netbios-ns",
    139: "netbios-ssn",
    143: "imap",
    161: "snmp",
    389: "ldap",
    443: "https",
    445: "microsoft-ds",
    465: "smtps",
    514: "syslog",
    587: "submission",
    631: "ipp",
    993: "imaps",
    995: "pop3s",
    1080: "socks",
    1433: "mssql",
    1521: "oracle",
    1723: "pptp",
    2049: "nfs",
    2375: "docker",
    2376: "docker-tls",
    3000: "http-alt",
    3306: "mysql",
    3389: "rdp",
    5000: "http-alt",
    5432: "postgresql",
    5601: "kibana",
    5900: "vnc",
    6379: "redis",
    8000: "http-alt",
    8080: "http-alt",
    8443: "https-alt",
    8888: "http-alt",
    9000: "http-alt",
    9200: "elasticsearch",
    9300: "elasticsearch",
    11211: "memcached",
    27017: "mongodb",
}

# Ports where it is worth sending a plain HTTP request to elicit a banner.
HTTP_PORTS = frozenset({80, 3000, 5000, 8000, 8008, 8080, 8888, 9000, 9200})

# Prefixes that identify a service from its banner, most specific first.
BANNER_HINTS: tuple[tuple[str, str], ...] = (
    ("SSH-", "ssh"),
    ("HTTP/", "http"),
    ("+OK", "pop3"),
    ("* OK", "imap"),
    ("MySQL", "mysql"),
    ("redis", "redis"),
    ("MongoDB", "mongodb"),
)


def is_http_port(port: int) -> bool:
    """Return True when sending an HTTP request to ``port`` makes sense."""
    return port in HTTP_PORTS


def guess_service(port: int, banner: str | None = None) -> str | None:
    """Guess a service name from the banner, falling back to the port number."""
    if banner:
        for prefix, name in BANNER_HINTS:
            if banner.startswith(prefix):
                return name
    return COMMON_SERVICES.get(port)
