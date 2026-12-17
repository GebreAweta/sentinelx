"""Dashboard overview/trends computed from tenant-scoped SQL aggregates."""

from __future__ import annotations

import uuid
from datetime import UTC, date, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.assets import Asset
from app.models.enums import ReportStatus, ScanStatus, VerificationStatus, VulnerabilityStatus
from app.models.findings import Vulnerability
from app.models.reports import Report
from app.models.scans import Scan
from app.schemas.dashboard import OverviewOut, SeverityCount, TrendPoint, TrendsOut


class DashboardService:
    def __init__(self, session: Session, organization_id: uuid.UUID) -> None:
        self.session = session
        self.organization_id = organization_id

    def _count(self, statement: object) -> int:
        return int(self.session.scalar(statement) or 0)  # type: ignore[arg-type]

    def overview(self) -> OverviewOut:
        org = self.organization_id
        assets_total = self._count(
            select(func.count()).select_from(
                select(Asset).where(Asset.organization_id == org, Asset.deleted_at.is_(None)).subquery()
            )
        )
        assets_verified = self._count(
            select(func.count()).select_from(
                select(Asset).where(
                    Asset.organization_id == org,
                    Asset.deleted_at.is_(None),
                    Asset.verification_status == VerificationStatus.VERIFIED.value,
                ).subquery()
            )
        )
        scans_total = self._count(
            select(func.count()).select_from(
                select(Scan).where(Scan.organization_id == org, Scan.deleted_at.is_(None)).subquery()
            )
        )
        scans_running = self._count(
            select(func.count()).select_from(
                select(Scan).where(
                    Scan.organization_id == org,
                    Scan.status.in_([ScanStatus.PENDING.value, ScanStatus.DISPATCHED.value, ScanStatus.RUNNING.value]),
                ).subquery()
            )
        )
        since = datetime.now(tz=UTC) - timedelta(days=30)
        scans_completed_30d = self._count(
            select(func.count()).select_from(
                select(Scan).where(
                    Scan.organization_id == org,
                    Scan.status == ScanStatus.COMPLETED.value,
                    Scan.created_at >= since,
                ).subquery()
            )
        )
        open_findings = self._count(
            select(func.count()).select_from(
                select(Vulnerability).where(
                    Vulnerability.organization_id == org,
                    Vulnerability.deleted_at.is_(None),
                    Vulnerability.status != VulnerabilityStatus.RESOLVED.value,
                ).subquery()
            )
        )
        critical = self._count(
            select(func.count()).select_from(
                select(Vulnerability).where(
                    Vulnerability.organization_id == org,
                    Vulnerability.deleted_at.is_(None),
                    Vulnerability.severity == "CRITICAL",
                ).subquery()
            )
        )
        reports_total = self._count(
            select(func.count()).select_from(
                select(Report).where(
                    Report.organization_id == org,
                    Report.deleted_at.is_(None),
                    Report.status == ReportStatus.READY.value,
                ).subquery()
            )
        )
        severity_rows = self.session.execute(
            select(func.upper(Vulnerability.severity), func.count())
            .where(
                Vulnerability.organization_id == org,
                Vulnerability.deleted_at.is_(None),
                Vulnerability.status != VulnerabilityStatus.RESOLVED.value,
            )
            .group_by(Vulnerability.severity)
        ).all()
        return OverviewOut(
            assets_total=assets_total,
            assets_verified=assets_verified,
            scans_total=scans_total,
            scans_running=scans_running,
            scans_completed_30d=scans_completed_30d,
            vulnerabilities_open=open_findings,
            vulnerabilities_critical=critical,
            reports_total=reports_total,
            severity_counts=[SeverityCount(severity=str(name), count=int(count)) for name, count in severity_rows],
            generated_at=datetime.now(tz=UTC),
        )

    def trends(self, days: int = 30) -> TrendsOut:
        org = self.organization_id
        since = datetime.now(tz=UTC) - timedelta(days=days)
        scan_rows = self.session.execute(
            select(func.date_trunc("day", Scan.created_at), func.count())
            .where(Scan.organization_id == org, Scan.created_at >= since)
            .group_by(func.date_trunc("day", Scan.created_at))
            .order_by(func.date_trunc("day", Scan.created_at))
        ).all()
        new_rows = self.session.execute(
            select(func.date_trunc("day", Vulnerability.first_seen), func.count())
            .where(Vulnerability.organization_id == org, Vulnerability.first_seen >= since)
            .group_by(func.date_trunc("day", Vulnerability.first_seen))
            .order_by(func.date_trunc("day", Vulnerability.first_seen))
        ).all()
        resolved_rows = self.session.execute(
            select(func.date_trunc("day", Vulnerability.updated_at), func.count())
            .where(
                Vulnerability.organization_id == org,
                Vulnerability.updated_at >= since,
                Vulnerability.status == VulnerabilityStatus.RESOLVED.value,
            )
            .group_by(func.date_trunc("day", Vulnerability.updated_at))
            .order_by(func.date_trunc("day", Vulnerability.updated_at))
        ).all()
        buckets: dict[str, dict[str, int]] = {}
        for rows, key in ((scan_rows, "scans"), (new_rows, "new_vulnerabilities"), (resolved_rows, "resolved_vulnerabilities")):
            for day_value, count in rows:
                day = day_value.date().isoformat() if hasattr(day_value, "date") else str(day_value)[:10]
                buckets.setdefault(day, {"scans": 0, "new_vulnerabilities": 0, "resolved_vulnerabilities": 0})[key] = int(count)
        items = [
            TrendPoint(day=day, **values)
            for day, values in sorted(buckets.items(), key=lambda item: date.fromisoformat(item[0]))
        ]
        return TrendsOut(days=days, items=items)
