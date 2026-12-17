"""Asset and verification contracts."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import Field, field_validator

from app.models.enums import AssetType, VerificationMethod, VerificationStatus
from app.schemas.common import APIModel


class AssetCreate(APIModel):
    type: AssetType
    value: str = Field(min_length=1, max_length=435)
    labels: dict[str, str] = Field(default_factory=dict)

    @field_validator("labels")
    @classmethod
    def validate_labels(cls, value: dict[str, str]) -> dict[str, str]:
        if len(value) > 50 or any(len(k) > 64 or len(v) > 256 for k, v in value.items()):
            raise ValueError("Labels are too large")
        return value


class AssetOut(APIModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    type: str
    value: str
    display_value: str
    labels: dict[str, Any]
    verification_status: str
    created_at: datetime
    deleted_at: datetime | None = None


class VerificationRequest(APIModel):
    method: VerificationMethod
    target: str | None = Field(default=None, max_length=435)


class VerificationOut(APIModel):
    id: uuid.UUID
    asset_id: uuid.UUID
    method: str
    status: str
    challenge_target: str
    expires_at: datetime
    verified_at: datetime | None = None
    revoked_at: datetime | None = None
    evidence: dict[str, Any]
    created_at: datetime


class VerificationIssuedOut(VerificationOut):
    """Issuance-only response; the raw challenge value is never persisted or relisted."""

    challenge_token: str | None = None


class VerificationList(APIModel):
    items: list[VerificationOut]


class AuthorizationGrantOut(APIModel):
    id: uuid.UUID
    asset_id: uuid.UUID
    scope: list[str]
    issued_by: uuid.UUID | None
    expires_at: datetime
    revoked_at: datetime | None


class VerificationStatusOut(APIModel):
    asset_id: uuid.UUID
    status: VerificationStatus
    latest_verification: VerificationOut | None = None
    authorization_grant: AuthorizationGrantOut | None = None
