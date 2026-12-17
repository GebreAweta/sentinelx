"""Platform administration read models."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import EmailStr

from app.schemas.common import APIModel


class AdminUserOut(APIModel):
    id: uuid.UUID
    email: EmailStr
    full_name: str
    is_active: bool
    is_platform_admin: bool
    mfa_enabled: bool
    token_version: int
    created_at: datetime


class AdminOrganizationOut(APIModel):
    id: uuid.UUID
    name: str
    slug: str
    deleted_at: datetime | None
    created_at: datetime
    member_count: int


class AdminScanOut(APIModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    asset_id: uuid.UUID
    status: str
    created_at: datetime


class AuditLogOut(APIModel):
    id: uuid.UUID
    sequence: int
    organization_id: uuid.UUID | None
    actor_id: uuid.UUID | None
    action: str
    target_type: str | None
    target_id: str | None
    details: dict[str, Any]
    created_at: datetime
    hash: str
    prev_hash: str


class SystemHealthOut(APIModel):
    database: bool
    redis: bool
    migrations_current: bool
    celery_broker: bool
    environment: str
