"""Report data access."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.enums import ReportStatus
from app.models.reports import Report
from app.repositories.base import TenantRepository


class ReportRepository(TenantRepository):
    model = Report

    def __init__(self, session: Session, organization_id: uuid.UUID) -> None:
        super().__init__(session, organization_id)

    def create(
        self,
        *,
        report_type: str,
        requested_by: uuid.UUID,
        scan_id: uuid.UUID | None,
        expires_at: datetime | None = None,
    ) -> Report:
        report = Report(
            organization_id=self.organization_id,
            report_type=report_type,
            status=ReportStatus.PENDING.value,
            requested_by=requested_by,
            scan_id=scan_id,
            file_name=f"report-{uuid.uuid4().hex[:12]}.{report_type}",
            expires_at=expires_at,
        )
        self.session.add(report)
        self.session.flush()
        return report

    def list(self, *, offset: int, limit: int) -> tuple[list[Report], int]:
        base = self.select()
        total = int(self.session.scalar(select(func.count()).select_from(base.subquery())) or 0)
        rows = list(self.session.scalars(base.order_by(Report.created_at.desc()).offset(offset).limit(limit)).all())
        return rows, total

    def mark_generating(self, report_id: uuid.UUID) -> None:
        report = self.get(report_id)
        report.status = ReportStatus.GENERATING.value
        self.session.flush()

    def mark_ready(self, report_id: uuid.UUID, artifact_path: str, checksum: str) -> None:
        report = self.get(report_id)
        report.status = ReportStatus.READY.value
        report.artifact_path = artifact_path
        report.checksum = checksum
        self.session.flush()

    def mark_failed(self, report_id: uuid.UUID, error: str) -> None:
        report = self.get(report_id)
        report.status = ReportStatus.FAILED.value
        report.error = error[:500]
        self.session.flush()

    def expired(self) -> list[Report]:
        now = datetime.now(tz=UTC)
        return list(
            self.session.scalars(
                select(Report).where(
                    Report.expires_at.is_not(None),
                    Report.expires_at < now,
                    Report.deleted_at.is_(None),
                )
            ).all()
        )
