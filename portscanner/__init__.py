"""A small, dependency-free TCP port scanner."""

from .scanner import PortResult, scan, scan_port

__version__ = "0.1.0"
__all__ = ["PortResult", "scan", "scan_port", "__version__"]
