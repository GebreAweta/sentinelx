"""Short-lived JWT access tokens bound to user, organization and token version."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import jwt

from app.config import settings
from app.errors import AuthenticationError

_ALGORITHM = "HS256"


@dataclass(frozen=True, slots=True)
class AccessClaims:
    user_id: uuid.UUID
    organization_id: uuid.UUID
    token_version: int
    jti: str
    expires_at: datetime

    @property
    def subject(self) -> str:
        return str(self.user_id)


def issue_access_token(
    user_id: uuid.UUID,
    organization_id: uuid.UUID,
    token_version: int,
    *,
    jti: uuid.UUID | None = None,
) -> str:
    now = datetime.now(tz=UTC)
    expires_at = now + timedelta(minutes=settings.access_token_ttl_minutes)
    token_id = str(jti or uuid.uuid4())
    payload = {
        "sub": str(user_id),
        "org": str(organization_id),
        "ver": token_version,
        "jti": token_id,
        "typ": "access",
        "iss": "sentinelx",
        "iat": int(now.timestamp()),
        "nbf": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    return jwt.encode(payload, settings.jwt_secret_key, algorithm=_ALGORITHM)


def decode_access_token(token: str) -> AccessClaims:
    try:
        payload = jwt.decode(
            token,
            settings.jwt_secret_key,
            algorithms=[_ALGORITHM],
            options={"require": ["sub", "org", "ver", "jti", "exp", "iat"]},
        )
    except jwt.PyJWTError as exc:
        raise AuthenticationError("Invalid or expired access token", code="INVALID_TOKEN") from exc
    if payload.get("typ") != "access" or payload.get("iss") != "sentinelx":
        raise AuthenticationError("Invalid token type", code="INVALID_TOKEN")
    try:
        return AccessClaims(
            user_id=uuid.UUID(str(payload["sub"])),
            organization_id=uuid.UUID(str(payload["org"])),
            token_version=int(payload["ver"]),
            jti=str(payload["jti"]),
            expires_at=datetime.fromtimestamp(int(payload["exp"]), tz=UTC),
        )
    except (ValueError, TypeError, KeyError) as exc:
        raise AuthenticationError("Malformed access token", code="INVALID_TOKEN") from exc
