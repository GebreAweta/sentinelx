"""Generated report artifacts."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import ForeignKey, Index, String, Text
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import (
    Base,
    OrganizationOwnedMixin,
    SoftDeleteMixin,
    TimestampMixin,
    UUIDPrimaryKeyMixin,
)
from app.models.enums import ReportStatus, ReportType


class Report(UUIDPrimaryKeyMixin, TimestampMixin, SoftDeleteMixin, OrganizationOwnedMixin, Base):
    __tablename__ = "reports"
    __table_args__ = (Index("ix_reports_org_created", "organization_id", "created_at"),)

    report_type: Mapped[str] = mapped_column(String(16), nullable=False, default=ReportType.PDF.value)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default=ReportStatus.PENDING.value, index=True)
    scan_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("scans.id", ondelete="SET NULL"), nullable=True
    )
    requested_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    file_name: Mapped[str] = mapped_column(String(255), nullable=False)
    artifact_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    checksum: Mapped[str | None] = mapped_column(String(64), nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
