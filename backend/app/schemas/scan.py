"""Scan request/response contracts."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import Field, field_validator

from app.models.enums import MODULE_NAMES
from app.schemas.common import APIModel


class ScanCreate(APIModel):
    asset_id: uuid.UUID
    modules: list[str] = Field(min_length=1, max_length=len(MODULE_NAMES))
    scheduled_for: datetime | None = None

    @field_validator("modules")
    @classmethod
    def validate_modules(cls, value: list[str]) -> list[str]:
        if len(set(value)) != len(value):
            raise ValueError("modules must not contain duplicates")
        unknown = set(value) - set(MODULE_NAMES)
        if unknown:
            raise ValueError(f"Unknown modules: {', '.join(sorted(unknown))}")
        return value


class ScanOut(APIModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    asset_id: uuid.UUID
    status: str
    requested_modules: list[str]
    scheduled_for: datetime | None = None
    started_at: datetime | None = None
    finished_at: datetime | None = None
    cancelled_at: datetime | None = None
    created_at: datetime


class ScanJobOut(APIModel):
    id: uuid.UUID
    scan_id: uuid.UUID
    module: str
    status: str
    attempts: int
    created_at: datetime


class ScanResultOut(APIModel):
    id: uuid.UUID
    job_id: uuid.UUID
    scan_id: uuid.UUID
    module: str
    result: dict[str, Any]
    created_at: datetime


class ScanResultsOut(APIModel):
    scan_id: uuid.UUID
    status: str
    results: list[ScanResultOut]
