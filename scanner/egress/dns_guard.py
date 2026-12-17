"""Deny-list and fresh-resolution helpers used immediately before dialing.

The host name is only ever used for Host/SNI; the connection is made to a
single freshly resolved, allow-listed IP address (pinning).
"""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Iterable

from scanner import config
from scanner.authorization.scope import BLOCKED_HOSTNAMES, BLOCKED_SUFFIXES
from scanner.egress.errors import EgressError

# Deliberately broad: loopback, private, link-local, CGNAT, multicast, reserved,
# documentation, benchmarking, IPv4-mapped IPv6, and cloud metadata ranges.
DENIED_NETWORKS_V4: tuple[ipaddress.IPv4Network, ...] = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.88.99.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "255.255.255.255/32",
    )
)

DENIED_NETWORKS_V6: tuple[ipaddress.IPv6Network, ...] = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        "::/128",
        "::1/128",
        "::/96",
        "::ffff:0:0/96",  # IPv4-mapped IPv6
        "64:ff9b::/96",  # NAT64 (can map private IPv4)
        "64:ff9b:1::/48",
        "100::/64",
        "2001::/23",
        "2001:db8::/32",
        "2002::/16",  # 6to4
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    )
)

# Metadata addresses outside the link-local/CGNAT ranges above.
DENIED_ADDRESSES = frozenset({"100.100.100.200", "192.0.0.192", "fd00:ec2::254"})


def parse_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    return ipaddress.ip_address(value.strip())


def is_denied_ip(value: str | ipaddress._BaseAddress) -> bool:
    raw = str(value)
    try:
        address = parse_ip(raw)
    except ValueError:
        return True
    # All IPv4-mapped IPv6 addresses are refused, including ones that map to a
    # public IPv4 address: they are a common SSRF bypass technique.
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return True
    if raw in DENIED_ADDRESSES or str(address) in DENIED_ADDRESSES:
        return True
    networks = DENIED_NETWORKS_V4 if address.version == 4 else DENIED_NETWORKS_V6
    return any(address in network for network in networks)


def is_denied_hostname(hostname: str) -> bool:
    candidate = hostname.strip().lower().rstrip(".")
    return candidate in BLOCKED_HOSTNAMES or candidate.endswith(BLOCKED_SUFFIXES)


def resolve_host(hostname: str) -> list[str]:
    """Fresh system resolution. No caching is performed here or by the caller."""
    if is_denied_hostname(hostname):
        raise EgressError("Target hostname is in a denied range", code="TARGET_DENIED")
    try:
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError) as exc:
        raise EgressError("Target could not be resolved", code="DNS_RESOLUTION_FAILED") from exc
    addresses: list[str] = []
    for info in infos:
        candidate = str(info[4][0])
        if candidate not in addresses:
            addresses.append(candidate)
    if not addresses:
        raise EgressError("Target resolved to no addresses", code="DNS_RESOLUTION_FAILED")
    return addresses[: config.HARD_DISCOVERED_ASSETS]


def pin_addresses(addresses: Iterable[str]) -> str:
    """Reject the entire answer if any address is denied, then pin the first."""
    collected = list(addresses)
    if not collected:
        raise EgressError("No address to pin", code="DNS_RESOLUTION_FAILED")
    for address in collected:
        if is_denied_ip(address):
            raise EgressError("Resolved address is in a denied range", code="TARGET_DENIED")
    return collected[0]


def validate_literal_ip(value: str) -> str:
    """Validate a caller-supplied IP for direct dialing (still re-checked)."""
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError as exc:
        raise EgressError("Malformed target IP", code="TARGET_DENIED") from exc
    if is_denied_ip(address):
        raise EgressError("Target IP is in a denied range", code="TARGET_DENIED")
    return str(address)
