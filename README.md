# Port Scanner

**English** | [Español](README.es.md)

[![Tests](https://github.com/sixbloq/port-scanner/actions/workflows/tests.yml/badge.svg)](https://github.com/sixbloq/port-scanner/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![No dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow.svg)](LICENSE)

A concurrent TCP port scanner with service detection, written in pure Python.
Built for labs, authorized audits and learning.

## Features

- Scan a single IP, a hostname or a whole CIDR range (e.g. `192.168.1.0/24`).
- Ports as a list (`22,80,443`), a range (`1-1024`), a service name (`http`) or
  the `top` set.
- Concurrent connections with a configurable thread pool.
- Service detection by port number and banner (SSH, HTTP, SMTP, MySQL, Redis...).
- Optional JSON output for integration with other tools.
- Standard library only: no `pip install` required.

## Installation

Requires Python 3.10 or newer.

```bash
git clone https://github.com/sixbloq/port-scanner.git
cd port-scanner
```

Nothing to install to use it:

```bash
python -m portscanner --help
```

If you want the `portscanner` command on your PATH:

```bash
pip install -e .
```

## Usage

```bash
# Quick scan of the most common ports
python -m portscanner 192.168.1.10

# Specific ports on a subnet
python -m portscanner 192.168.1.0/24 -p 22,80,443

# Port range with a custom timeout and thread count
python -m portscanner example.com -p 1-1024 -t 0.5 -w 200

# Save the report as JSON
python -m portscanner 127.0.0.1 -p top --json report.json

# Also show closed or filtered ports
python -m portscanner 127.0.0.1 -p 1-100 --show-closed
```

### Options

| Option | Description | Default |
| --- | --- | --- |
| `target` | IP, hostname or CIDR range | — |
| `-p, --ports` | List, range, service name or `top` | `top` |
| `-t, --timeout` | Per-port timeout in seconds | `1.0` |
| `-w, --workers` | Concurrent connections | `100` |
| `--show-closed` | Show closed or filtered ports too | — |
| `--json FILE` | Save results as JSON | — |

### Sample output

```
$ python -m portscanner 127.0.0.1 -p 22,80,631,5432,6379 -t 0.3

Objetivo: 1 host(s) (127.0.0.1)
Puertos: 5 | timeout: 0.3s | hilos: 100

[open    ] 127.0.0.1:631            ipp

Listo: 1 puerto(s) abierto(s) de 5 comprobado(s).
```

CLI messages are currently printed in Spanish.

## Project structure

```
port-scanner/
├── portscanner/
│   ├── cli.py        # arguments, port/target parsing, output
│   ├── scanner.py    # TCP connection, banner grabbing, thread pool
│   ├── services.py   # well-known ports and banner signatures
│   └── __main__.py   # enables `python -m portscanner`
├── tests/
│   └── test_portscanner.py
├── pyproject.toml
└── README.md
```

## Tests

```bash
python -m unittest discover -s tests -v
```

## Legal notice

This tool is meant for educational use and for auditing systems you own or
have written authorization for. Scanning third-party systems without
permission may be illegal in your country.

## License

MIT. See [LICENSE](LICENSE).
