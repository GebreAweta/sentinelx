"""Restricted egress: DNS re-resolution, IP pinning, and policy enforcement."""

from scanner.egress.client import EgressClient
from scanner.egress.errors import EgressError

__all__ = ["EgressClient", "EgressError"]
