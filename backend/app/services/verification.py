"""Ownership verification mechanics with SSRF-safe DNS and HTTP checks."""

from __future__ import annotations

import hashlib
import http.client
import ipaddress
import secrets
import socket
import ssl
from datetime import UTC, datetime
from typing import Any

import dns.exception
import dns.resolver

from app.errors import ValidationError
from app.models.enums import AssetType, VerificationMethod
from app.security.refresh import hash_token

_CHALLENGE_PREFIX = "sentinelx-verify"
_HTTP_PATH = "/.well-known/sentinelx-verification.txt"
_MAX_BYTES = 65_536
_TIMEOUT_SECONDS = 5


def normalize_target(asset_type: str, value: str) -> str:
    """Canonicalize IDNA domains and IP addresses before storage or scanning."""
    candidate = value.strip().rstrip(".")
    if asset_type == AssetType.IP.value:
        try:
            return str(ipaddress.ip_address(candidate))
        except ValueError as exc:
            raise ValidationError("Invalid IP address", details={"field": "value"}) from exc
    if not candidate or len(candidate) > 253 or "://" in candidate or "/" in candidate or "@" in candidate:
        raise ValidationError("Invalid domain", details={"field": "value"})
    try:
        ascii_value = candidate.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValidationError("Invalid domain", details={"field": "value"}) from exc
    if not all(part and len(part) <= 63 and part[0] != "-" and part[-1] != "-" for part in ascii_value.split(".")):
        raise ValidationError("Invalid domain", details={"field": "value"})
    return ascii_value


def display_target(asset_type: str, value: str) -> str:
    return value.strip().rstrip(".")


def is_public_ip(candidate: str) -> bool:
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    if address.is_private or address.is_loopback or address.is_link_local or address.is_multicast:
        return False
    if address.is_reserved or address.is_unspecified:
        return False
    if isinstance(address, ipaddress.IPv4Address) and (
        address in ipaddress.ip_network("100.64.0.0/10") or address in ipaddress.ip_network("169.254.169.254/32")
    ):
        return False
    return True


def generate_challenge(asset_type: str, value: str, method: str) -> tuple[str, str]:
    token = f"{_CHALLENGE_PREFIX}-{secrets.token_hex(24)}"
    if method == VerificationMethod.DNS_TXT.value:
        if asset_type != AssetType.DOMAIN.value:
            raise ValidationError("DNS TXT verification is only available for domains")
        challenge_target = f"{_CHALLENGE_PREFIX}.{value}"
    elif method == VerificationMethod.HTTP_WELL_KNOWN.value:
        if asset_type != AssetType.DOMAIN.value:
            raise ValidationError("HTTP verification is only available for domains")
        challenge_target = f"https://{value}{_HTTP_PATH}"
    elif method == VerificationMethod.MANUAL_IP.value:
        challenge_target = value
    else:
        raise ValidationError("Unknown verification method")
    return token, challenge_target


def check_dns_txt(challenge_host: str, expected_hash: str) -> dict[str, Any]:
    resolver = dns.resolver.Resolver()
    resolver.timeout = _TIMEOUT_SECONDS
    resolver.lifetime = _TIMEOUT_SECONDS
    evidence: dict[str, Any] = {
        "resolver": [str(server) for server in resolver.nameservers],
        "queried_name": challenge_host,
        "timestamp": None,
        "answers": [],
        "matched": False,
    }
    try:
        answer = resolver.resolve(challenge_host, "TXT")
    except (dns.exception.DNSException, OSError):
        return evidence
    for item in answer:
        value = "".join(chunk.decode("utf-8", errors="replace") for chunk in item.strings)
        digest = hash_token(value)
        evidence["answers"].append(digest)
        if digest == expected_hash:
            evidence["matched"] = True
    evidence["timestamp"] = datetime.now(tz=UTC).isoformat()
    return evidence


def check_http_well_known(host: str, expected_hash: str) -> dict[str, Any]:
    evidence: dict[str, Any] = {
        "resolver": "system",
        "queried_url": f"https://{host}{_HTTP_PATH}",
        "timestamp": None,
        "answers": [],
        "matched": False,
    }
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return evidence
    addresses = {info[4][0] for info in infos}
    if not all(is_public_ip(address) for address in addresses):
        evidence["error"] = "Resolved address is not in an allowed public range"
        return evidence
    address = next(iter(addresses))
    context = ssl.create_default_context()
    connection: http.client.HTTPSConnection | None = None
    try:
        connection = http.client.HTTPSConnection(
            address,
            443,
            timeout=_TIMEOUT_SECONDS,
            context=context,
            server_hostname=host,
        )
        connection.request("GET", _HTTP_PATH, headers={"Host": host, "User-Agent": "SentinelX-Verification/1.0"})
        response = connection.getresponse()
        body = response.read(_MAX_BYTES + 1)[:_MAX_BYTES]
        evidence["status"] = response.status
        if response.status == 200 and len(body) <= _MAX_BYTES:
            token = body.decode("utf-8", errors="replace").strip()
            digest = hash_token(token)
            evidence["answers"].append(digest)
            evidence["matched"] = digest == expected_hash
    except (OSError, ssl.SSLError, http.client.HTTPException):
        return evidence
    finally:
        if connection is not None:
            connection.close()
    evidence["timestamp"] = datetime.now(tz=UTC).isoformat()
    return evidence


def digest_evidence(evidence: dict[str, Any]) -> str:
    import json

    canonical = json.dumps(evidence, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
