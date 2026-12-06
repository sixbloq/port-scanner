# Port Scanner

**English** | [Español](README.es.md)

Escáner de puertos TCP concurrente escrito en Python, sin dependencias externas.
Pensado para laboratorios, auditorías autorizadas y aprendizaje.

## Características

- Escaneo de una IP, un hostname o un rango completo CIDR (ej. `192.168.1.0/24`).
- Puertos por lista (`22,80,443`), rango (`1-1024`), nombre de servicio (`http`) o conjunto `top`.
- Conexiones concurrentes con un pool de hilos configurable.
- Detección de servicio por número de puerto y por banner (SSH, HTTP, SMTP, MySQL, Redis...).
- Salida opcional en JSON para integrarla con otras herramientas.
- Solo biblioteca estándar: no requiere `pip install`.

## Instalación

Requiere Python 3.10 o superior.

```bash
git clone https://github.com/<tu-usuario>/port-scanner.git
cd port-scanner
```

No hace falta instalar nada para usarlo:

```bash
python -m portscanner --help
```

Si quieres el comando `portscanner` disponible en tu PATH:

```bash
pip install -e .
```

## Uso

```bash
# Escaneo rápido de los puertos más comunes
python -m portscanner 192.168.1.10

# Puertos concretos en una subred
python -m portscanner 192.168.1.0/24 -p 22,80,443

# Rango de puertos con timeout y hilos personalizados
python -m portscanner ejemplo.com -p 1-1024 -t 0.5 -w 200

# Guardar el informe en JSON
python -m portscanner 127.0.0.1 -p top --json reporte.json

# Ver también puertos cerrados o filtrados
python -m portscanner 127.0.0.1 -p 1-100 --show-closed
```

### Opciones

| Opción | Descripción | Por defecto |
| --- | --- | --- |
| `target` | IP, hostname o rango CIDR | — |
| `-p, --ports` | Lista, rango, nombre de servicio o `top` | `top` |
| `-t, --timeout` | Timeout por puerto en segundos | `1.0` |
| `-w, --workers` | Conexiones en paralelo | `100` |
| `--show-closed` | Mostrar puertos cerrados o filtrados | — |
| `--json ARCHIVO` | Guardar resultados en JSON | — |

### Ejemplo de salida

```
$ python -m portscanner 127.0.0.1 -p 22,80,5432,6379

Objetivo: 1 host(s) (127.0.0.1)
Puertos: 4 | timeout: 1.0s | hilos: 100

[open    ] 127.0.0.1:5432         postgresql
[open    ] 127.0.0.1:6379         redis      -ERR wrong number of arguments
[closed  ] 127.0.0.1:22           ?
[closed  ] 127.0.0.1:80           ?   # solo con --show-closed

Listo: 2 puerto(s) abierto(s) de 4 comprobado(s).
```

## Estructura del proyecto

```
port-scanner/
├── portscanner/
│   ├── cli.py        # argumentos, parseo de puertos y objetivos, salida
│   ├── scanner.py    # conexión TCP, banner grabbing, pool de hilos
│   ├── services.py   # puertos conocidos y firmas de banners
│   └── __main__.py   # permite `python -m portscanner`
├── tests/
│   └── test_portscanner.py
├── pyproject.toml
└── README.md
```

## Tests

```bash
python -m unittest discover -s tests -v
```

## Aviso legal

Esta herramienta es solo para uso educativo y para auditar sistemas que te
pertenezcan o para los que tengas **autorización escrita**. Escanear sistemas
de terceros sin permiso puede ser ilegal en tu país.

## Licencia

MIT. Ver [LICENSE](LICENSE).
