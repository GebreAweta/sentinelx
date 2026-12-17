"""Report generation and download contracts."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import Field

from app.models.enums import ReportStatus, ReportType
from app.schemas.common import APIModel


class ReportCreate(APIModel):
    report_type: ReportType = ReportType.PDF
    scan_id: uuid.UUID | None = None
    title: str | None = Field(default=None, max_length=200)


class ReportOut(APIModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    report_type: str
    status: ReportStatus
    scan_id: uuid.UUID | None = None
    file_name: str
    expires_at: datetime | None = None
    created_at: datetime
    error: str | None = None
