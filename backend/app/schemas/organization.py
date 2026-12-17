"""Organization, membership, invitation and scan policy contracts."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import EmailStr, Field

from app.models.enums import MODULE_NAMES, OrganizationRole
from app.schemas.common import APIModel


class OrganizationCreate(APIModel):
    name: str = Field(min_length=1, max_length=200)


class OrganizationOut(APIModel):
    id: uuid.UUID
    name: str
    slug: str
    created_at: datetime
    deleted_at: datetime | None = None


class OrganizationUpdate(APIModel):
    name: str = Field(min_length=1, max_length=200)


class MemberOut(APIModel):
    user_id: uuid.UUID
    email: EmailStr
    full_name: str
    role: str
    is_active: bool
    joined_at: datetime


class MemberUpdate(APIModel):
    role: OrganizationRole
    is_active: bool | None = None


class InvitationCreate(APIModel):
    email: EmailStr
    role: OrganizationRole = OrganizationRole.MEMBER


class InvitationOut(APIModel):
    id: uuid.UUID
    email: EmailStr
    role: str
    token: str | None = None
    expires_at: datetime
    accepted_at: datetime | None = None
    revoked_at: datetime | None = None
    created_at: datetime


class ScanPolicyOut(APIModel):
    organization_id: uuid.UUID
    allowed_modules: list[str]
    max_scans_per_day: int
    max_concurrent_scans: int
    max_duration_seconds: int
    limits: dict[str, Any]
    updated_at: datetime


class ScanPolicyUpdate(APIModel):
    allowed_modules: list[str] | None = Field(default=None, max_length=len(MODULE_NAMES))
    max_scans_per_day: int | None = Field(default=None, ge=1, le=1000)
    max_concurrent_scans: int | None = Field(default=None, ge=1, le=100)
    max_duration_seconds: int | None = Field(default=None, ge=60, le=86400)
    limits: dict[str, Any] | None = None
