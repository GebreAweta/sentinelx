"""Safe, passive assessment adapters. All target I/O goes through the proxy."""

from scanner.adapters.base import BaseAdapter, ScanContext
from scanner.adapters.dns import DnsAdapter
from scanner.adapters.http import HttpAdapter
from scanner.adapters.network import NetworkAdapter
from scanner.adapters.posture import PostureAdapter
from scanner.adapters.tech import TechAdapter
from scanner.adapters.tls import TlsAdapter
from scanner.adapters.web import WebAdapter

__all__ = [
    "BaseAdapter",
    "DnsAdapter",
    "HttpAdapter",
    "NetworkAdapter",
    "PostureAdapter",
    "ScanContext",
    "TechAdapter",
    "TlsAdapter",
    "WebAdapter",
]
