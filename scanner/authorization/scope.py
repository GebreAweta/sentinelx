"""Canonical target normalization and exact-scope matching.

No wildcards, CIDRs, URL components, shell metacharacters, internal hostnames,
or reserved IP ranges can enter a scan scope.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

from scanner import config
from scanner.errors import ScopeError

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
_FORBIDDEN_CHARS = set(" /\\:@?#[]!*'\"|<>$%^&+()\t\r\n\x00")

# Names that must never appear in a scan target, even if a token claims them.
BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
        "instance-data.ec2.internal",
        "kubernetes.default",
        "kubernetes.default.svc",
    }
)
BLOCKED_SUFFIXES = (".internal", ".local", ".localhost", ".home.arpa", ".localdomain")


@dataclass(frozen=True)
class NormalizedTarget:
    type: str  # "domain" or "ip"
    value: str
    version: int | None = None

    def as_dict(self) -> dict[str, str]:
        return {"type": self.type, "value": self.value}


def is_uuid(value: object) -> bool:
    return isinstance(value, str) and bool(_UUID_RE.fullmatch(value))


def normalize_domain(value: object) -> str:
    if not isinstance(value, str):
        raise ScopeError("Target hostname must be a string")
    candidate = value.strip()
    if not candidate or len(candidate) > 253 or any(ch in _FORBIDDEN_CHARS for ch in candidate):
        raise ScopeError("Malformed target hostname")
    candidate = candidate.removesuffix(".")
    if not candidate:
        raise ScopeError("Malformed target hostname")
    try:
        candidate = candidate.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ScopeError("Malformed internationalized hostname") from exc
    if candidate in BLOCKED_HOSTNAMES or candidate.endswith(BLOCKED_SUFFIXES):
        raise ScopeError("Internal or metadata hostname is not scannable")
    if _is_ip_literal(candidate):
        raise ScopeError("IP literal supplied as hostname")
    labels = candidate.split(".")
    if len(labels) < 2 or any(not _LABEL_RE.fullmatch(label) for label in labels):
        raise ScopeError("Malformed target hostname")
    return candidate


def normalize_ip(value: object) -> NormalizedTarget:
    if not isinstance(value, str):
        raise ScopeError("Target IP must be a string")
    candidate = value.strip()
    ip_forbidden = set(" /\\?#[]!*'\"|<>$%^&+()\t\r\n\x00")
    if not candidate or "/" in candidate or any(ch in ip_forbidden for ch in candidate):
        raise ScopeError("Malformed target IP")
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError as exc:
        raise ScopeError("Malformed target IP") from exc
    return NormalizedTarget(type="ip", value=str(address), version=address.version)


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def normalize_target(target_type: object, value: object) -> NormalizedTarget:
    if target_type == "ip" or (isinstance(value, str) and _is_ip_literal(value.strip())):
        if target_type not in ("ip", "domain"):
            raise ScopeError("Unsupported target type")
        normalized_ip = normalize_ip(value)
        if target_type == "domain":
            raise ScopeError("IP literal must be declared as type 'ip'")
        return normalized_ip
    if target_type != "domain":
        raise ScopeError("Unsupported target type")
    return NormalizedTarget(type="domain", value=normalize_domain(value))


def normalize_scope(raw: object, target: NormalizedTarget) -> tuple[str, ...]:
    if not isinstance(raw, (list, tuple)) or not raw:
        raise ScopeError("authorized_scope must be a non-empty list")
    if len(raw) > config.HARD_DISCOVERED_ASSETS:
        raise ScopeError("authorized_scope is too large")
    normalized: list[str] = []
    for entry in raw:
        if not isinstance(entry, str):
            raise ScopeError("Malformed authorized_scope entry")
        item = normalize_target("ip" if _is_ip_literal(entry.strip()) else "domain", entry)
        if item.value not in normalized:
            normalized.append(item.value)
    if target.value not in normalized:
        raise ScopeError("Target is not present in authorized_scope")
    return tuple(sorted(normalized))


def is_approved_dns_name(name: object, target: NormalizedTarget, scope: tuple[str, ...]) -> bool:
    """Only the exact target, scope entries, and its DMARC derivations are queryable."""
    if not isinstance(name, str) or not name or len(name) > 253:
        return False
    candidate = name.strip().rstrip(".").lower()
    if candidate in scope or candidate == target.value:
        return True
    return bool(target.type == "domain" and candidate == f"_dmarc.{target.value}")
