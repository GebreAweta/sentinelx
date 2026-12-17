"""Recurring monitoring rule contracts."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import Field, field_validator

from app.models.enums import MODULE_NAMES
from app.schemas.common import APIModel


class MonitoringRuleCreate(APIModel):
    name: str = Field(min_length=1, max_length=160)
    asset_id: uuid.UUID
    cron: str = Field(min_length=5, max_length=64)
    modules: list[str] = Field(min_length=1, max_length=len(MODULE_NAMES))
    enabled: bool = True

    @field_validator("modules")
    @classmethod
    def validate_modules(cls, value: list[str]) -> list[str]:
        if len(set(value)) != len(value):
            raise ValueError("modules must not contain duplicates")
        if set(value) - set(MODULE_NAMES):
            raise ValueError("Unknown module requested")
        return value


class MonitoringRuleUpdate(APIModel):
    name: str | None = Field(default=None, min_length=1, max_length=160)
    cron: str | None = Field(default=None, min_length=5, max_length=64)
    modules: list[str] | None = None
    enabled: bool | None = None

    @field_validator("modules")
    @classmethod
    def validate_modules(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return value
        if len(set(value)) != len(value) or set(value) - set(MODULE_NAMES):
            raise ValueError("Invalid modules")
        return value


class MonitoringRuleOut(APIModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    name: str
    asset_id: uuid.UUID
    cron: str
    modules: list[str]
    enabled: bool
    last_run_at: datetime | None = None
    next_run_at: datetime | None = None
    created_at: datetime
