"""Authenticated request context shared between API dependencies and services."""

from __future__ import annotations

import uuid
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class AuthContext:
    user_id: uuid.UUID
    organization_id: uuid.UUID
    role: str
    email: str
    token_version: int
    jti: str
    is_platform_admin: bool = False
    client_ip: str | None = None
