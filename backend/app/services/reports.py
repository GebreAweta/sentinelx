"""Report creation, generation orchestration and download authorization."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.errors import NotFoundError, ValidationError
from app.integrations.storage import get_artifact_store
from app.models.enums import AuditAction, VulnerabilityStatus
from app.models.findings import Vulnerability
from app.models.scans import Scan
from app.repositories.reports import ReportRepository
from app.schemas.report import ReportCreate, ReportOut
from app.security.audit import append_audit_log
from app.security.context import AuthContext


class ReportService:
    def __init__(self, session: Session, ctx: AuthContext) -> None:
        self.session = session
        self.ctx = ctx
        self.reports = ReportRepository(session, ctx.organization_id)

    def create(self, request: ReportCreate) -> ReportOut:
        if request.scan_id is not None:
            scan = self.session.execute(
                select(Scan).where(
                    Scan.id == request.scan_id,
                    Scan.organization_id == self.ctx.organization_id,
                    Scan.deleted_at.is_(None),
                )
            ).scalar_one_or_none()
            if scan is None:
                raise NotFoundError("Scan not found")
        report = self.reports.create(
            report_type=request.report_type.value,
            requested_by=self.ctx.user_id,
            scan_id=request.scan_id,
            expires_at=datetime.now(tz=UTC) + timedelta(days=30),
        )
        append_audit_log(
            self.session,
            action=AuditAction.REPORT_CREATED.value,
            organization_id=self.ctx.organization_id,
            actor_id=self.ctx.user_id,
            target_type="report",
            target_id=str(report.id),
            details={"type": report.report_type, "scan_id": str(request.scan_id) if request.scan_id else None},
        )
        self.session.flush()
        from app.workers.tasks import generate_report

        generate_report.delay(str(report.id), str(self.ctx.organization_id))
        return ReportOut.model_validate(report)

    def list(self, *, page: int, page_size: int) -> tuple[list[ReportOut], int]:
        rows, total = self.reports.list(offset=(page - 1) * page_size, limit=page_size)
        return [ReportOut.model_validate(row) for row in rows], total

    def get(self, report_id: uuid.UUID) -> ReportOut:
        return ReportOut.model_validate(self.reports.get(report_id))

    def download(self, report_id: uuid.UUID) -> tuple[str, bytes, str]:
        report = self.reports.get(report_id)
        if report.status != "ready" or not report.artifact_path:
            raise ValidationError("Report is not available for download", code="REPORT_NOT_READY")
        store = get_artifact_store()
        content = store.read(self.ctx.organization_id, report.artifact_path)
        append_audit_log(
            self.session,
            action=AuditAction.REPORT_DOWNLOADED.value,
            organization_id=self.ctx.organization_id,
            actor_id=self.ctx.user_id,
            target_type="report",
            target_id=str(report_id),
        )
        return report.file_name, content, _content_type(report.report_type)


def _content_type(report_type: str) -> str:
    return {
        "pdf": "application/pdf",
        "csv": "text/csv; charset=utf-8",
        "json": "application/json",
    }.get(report_type, "application/octet-stream")


def build_report_payload(session: Session, organization_id: uuid.UUID, scan_id: uuid.UUID | None) -> dict[str, Any]:
    """Build report data from real tenant-scoped SQL aggregates."""
    scan_filter = [Vulnerability.organization_id == organization_id, Vulnerability.deleted_at.is_(None)]
    if scan_id:
        from app.models.findings import VulnerabilityOccurrence

        scan_filter.append(
            Vulnerability.id.in_(
                select(VulnerabilityOccurrence.vulnerability_id).where(
                    VulnerabilityOccurrence.organization_id == organization_id,
                    VulnerabilityOccurrence.scan_id == scan_id,
                )
            )
        )
    findings = list(
        session.execute(
            select(Vulnerability).where(*scan_filter).order_by(Vulnerability.severity.asc())
        ).scalars().all()
    )
    scans_total = int(
        session.scalar(
            select(func.count()).select_from(
                select(Scan).where(Scan.organization_id == organization_id, Scan.deleted_at.is_(None)).subquery()
            )
        )
        or 0
    )
    return {
        "summary": {
            "scans_total": scans_total,
            "findings_total": len(findings),
            "open_findings": sum(1 for item in findings if item.status != VulnerabilityStatus.RESOLVED.value),
        },
        "findings": [
            {
                "rule_id": item.rule_id,
                "title": item.title,
                "severity": item.severity,
                "status": item.status,
                "asset": str(item.asset_id),
                "first_seen": item.first_seen.isoformat(),
                "description": item.description,
                "recommendation": item.recommendation,
                "evidence": item.evidence,
            }
            for item in findings
        ],
    }
