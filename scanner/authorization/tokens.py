"""HMAC-signed, short-lived, job-bound scanner authorization tokens.

Both the gate's HS256 JWT format and a compact two-part HMAC format are
accepted. Every token is verified locally with the shared secret before any
network action; an invalid signature is never interpreted.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from scanner import config
from scanner.authorization.scope import (
    NormalizedTarget,
    _is_ip_literal,
    normalize_scope,
    normalize_target,
)
from scanner.errors import AuthorizationError, ScopeError


@dataclass(frozen=True)
class TokenClaims:
    payload: dict[str, Any]
    job_id: str
    scan_id: str | None
    organization_id: str
    asset_id: str
    grant_id: str | None
    target: NormalizedTarget
    scope: tuple[str, ...]
    expires_at: datetime
    policy: dict[str, Any] | None
    revoked: bool


def _b64url_decode(segment: str) -> bytes:
    if not segment or not isinstance(segment, str):
        raise AuthorizationError("Malformed authorization token")
    if any(ch not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for ch in segment):
        raise AuthorizationError("Malformed authorization token")
    padded = segment + "=" * (-len(segment) % 4)
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except (ValueError, UnicodeError) as exc:
        raise AuthorizationError("Malformed authorization token") from exc


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _loads(data: bytes) -> dict[str, Any]:
    def reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise AuthorizationError("Malformed authorization token")
            result[key] = value
        return result

    try:
        value = json.loads(data.decode("utf-8"), object_pairs_hook=reject_duplicates)
    except (ValueError, UnicodeError) as exc:
        raise AuthorizationError("Malformed authorization token") from exc
    if not isinstance(value, dict):
        raise AuthorizationError("Malformed authorization token")
    return value


def _first(payload: Mapping[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in payload and payload[key] not in (None, ""):
            return payload[key]
    return None


def _parse_expiry(payload: Mapping[str, Any]) -> datetime:
    exp = _first(payload, "exp", "expires_at")
    if exp is None:
        raise AuthorizationError("Authorization token has no expiry")
    if isinstance(exp, bool):
        raise AuthorizationError("Invalid authorization token expiry")
    if isinstance(exp, (int, float)):
        parsed = datetime.fromtimestamp(float(exp), tz=UTC)
    elif isinstance(exp, str):
        try:
            parsed = datetime.fromisoformat(exp)
        except ValueError as exc:
            raise AuthorizationError("Invalid authorization token expiry") from exc
        if parsed.tzinfo is None:
            raise AuthorizationError("Authorization token expiry must be UTC-aware")
        parsed = parsed.astimezone(UTC)
    else:
        raise AuthorizationError("Invalid authorization token expiry")

    secondary = _first(payload, "expires_at", "exp")
    if secondary is not None and secondary != exp:
        if isinstance(secondary, (int, float)):
            other = datetime.fromtimestamp(float(secondary), tz=UTC)
        elif isinstance(secondary, str):
            try:
                other = datetime.fromisoformat(secondary).astimezone(UTC)
            except ValueError as exc:
                raise AuthorizationError("Invalid authorization token expiry") from exc
        else:
            raise AuthorizationError("Invalid authorization token expiry")
        if abs((parsed - other).total_seconds()) > 1:
            raise AuthorizationError("Conflicting authorization token expiries")
    return parsed


def build_token(payload: Mapping[str, Any], secret: str | None = None) -> str:
    """Create a compact HS256-signed token (used by the gate and local tests)."""
    key = secret if secret is not None else config.auth_secret()
    if not key:
        raise AuthorizationError("Authorization signing secret is not configured")
    encoded = _b64url_encode(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode())
    signature = hmac.new(key.encode(), encoded.encode("ascii"), hashlib.sha256).digest()
    return f"{encoded}.{_b64url_encode(signature)}"


def _split_token(token: str) -> tuple[bytes, bytes, bytes]:
    parts = token.split(".")
    if len(parts) == 3:
        header = _loads(_b64url_decode(parts[0]))
        if header.get("alg") != "HS256" or header.get("typ", "JWT") != "JWT":
            raise AuthorizationError("Unsupported authorization token algorithm")
        return (
            f"{parts[0]}.{parts[1]}".encode("ascii"),
            _b64url_decode(parts[1]),
            _b64url_decode(parts[2]),
        )
    if len(parts) == 2:
        return parts[0].encode("ascii"), _b64url_decode(parts[0]), _b64url_decode(parts[1])
    raise AuthorizationError("Malformed authorization token")


def _claims_from_payload(payload: dict[str, Any], now: datetime) -> TokenClaims:
    # Some gates nest claims; flatten a single known wrapper for interoperability.
    nested = _first(payload, "authorization", "auth")
    if isinstance(nested, dict):
        merged = dict(nested)
        merged.update({k: v for k, v in payload.items() if k not in {"authorization", "auth"}})
        payload = merged

    if payload.get("aud") not in (None, "scanner"):
        raise AuthorizationError("Authorization token audience mismatch")
    if payload.get("iss") not in (None, "sentinelx-gate"):
        raise AuthorizationError("Authorization token issuer is not trusted")

    job_id = _first(payload, "job_id", "job")
    organization_id = _first(payload, "organization_id", "org", "org_id")
    asset_id = _first(payload, "asset_id", "asset")
    if not all(isinstance(value, str) and value for value in (job_id, organization_id, asset_id)):
        raise AuthorizationError("Authorization token is missing required identity claims")

    target_payload = _first(payload, "target")
    if isinstance(target_payload, Mapping):
        raw_type = target_payload.get("type")
        raw_value = target_payload.get("value")
        raw_scope = target_payload.get("authorized_scope", target_payload.get("scope"))
    elif isinstance(target_payload, str):
        # The gate issues a canonical target string; infer its type and make the
        # scope exactly that target. No wildcard or broader scope is accepted.
        raw_type = _first(payload, "target_type") or ("ip" if _is_ip_literal(target_payload) else "domain")
        raw_value = target_payload
        raw_scope = _first(payload, "authorized_scope", "scope") or [target_payload]
    else:
        raw_type = _first(payload, "target_type")
        raw_value = _first(payload, "target_value", "target_value_normalized")
        raw_scope = _first(payload, "authorized_scope", "scope")

    try:
        target = normalize_target(raw_type, raw_value)
        scope = normalize_scope(raw_scope, target)
    except ScopeError as exc:
        raise AuthorizationError("Invalid token target scope") from exc
    if target.value not in scope:
        raise AuthorizationError("Authorization token target is outside its scope")

    expires_at = _parse_expiry(payload)
    if now >= expires_at:
        raise AuthorizationError("Authorization token has expired")
    for time_claim in ("iat", "nbf"):
        value = payload.get(time_claim)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            moment = datetime.fromtimestamp(float(value), tz=UTC)
            if moment > now and (moment - now).total_seconds() > 30:
                raise AuthorizationError("Authorization token is not yet valid")

    if _first(payload, "revoked", "revoked_at"):
        raise AuthorizationError("Authorization token has been revoked")
    if payload.get("token_version") is not None and not isinstance(payload["token_version"], int):
        raise AuthorizationError("Invalid authorization token claims")
    policy_payload = payload.get("policy")
    if policy_payload is not None and not isinstance(policy_payload, Mapping):
        raise AuthorizationError("Invalid authorization token policy")

    return TokenClaims(
        payload=payload,
        job_id=str(job_id),
        scan_id=str(value) if (value := _first(payload, "scan_id", "scan")) else None,
        organization_id=str(organization_id),
        asset_id=str(asset_id),
        grant_id=str(value) if (value := _first(payload, "grant_id", "grant")) else None,
        target=target,
        scope=scope,
        expires_at=expires_at,
        policy=dict(policy_payload) if policy_payload is not None else None,
        revoked=False,
    )


def verify_token(
    token: object,
    *,
    secret: str | None = None,
    now: datetime | None = None,
) -> TokenClaims:
    """Verify signature, expiry, and required claims. Never trusts token content."""
    if not isinstance(token, str) or not token or len(token) > config.HARD_TOKEN_CHARS:
        raise AuthorizationError("Missing or malformed authorization token")
    if any(ch.isspace() for ch in token):
        raise AuthorizationError("Malformed authorization token")
    candidates = (secret,) if secret is not None else config.auth_secrets()
    usable = [key for key in candidates if key and not config.is_placeholder(key)]
    if not usable:
        raise AuthorizationError("Authorization signing secret is not configured")
    current = now or datetime.now(UTC)
    if current.tzinfo is None:
        raise AuthorizationError("Internal clock error")
    signing_input, payload_bytes, signature = _split_token(token)

    last_signature_error: AuthorizationError | None = None
    for key in usable:
        expected = hmac.new(key.encode("utf-8"), signing_input, hashlib.sha256).digest()
        if len(signature) == hashlib.sha256().digest_size and hmac.compare_digest(signature, expected):
            return _claims_from_payload(_loads(payload_bytes), current)
        last_signature_error = AuthorizationError("Invalid authorization token signature", code="INVALID_SIGNATURE")
    raise last_signature_error or AuthorizationError("Invalid authorization token signature")
