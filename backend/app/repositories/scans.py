"""Scan run, job and result data access."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.enums import JobStatus, ScanStatus
from app.models.scans import Scan, ScanJob, ScanResult
from app.repositories.base import TenantRepository

_SORT_COLUMNS = {
    "created_at": Scan.created_at,
    "-created_at": Scan.created_at.desc(),
    "status": Scan.status,
    "-status": Scan.status.desc(),
}


class ScanRepository(TenantRepository):
    model = Scan

    def __init__(self, session: Session, organization_id: uuid.UUID) -> None:
        super().__init__(session, organization_id)

    def create(
        self,
        *,
        asset_id: uuid.UUID,
        requested_by: uuid.UUID,
        modules: list[str],
        policy_snapshot: dict[str, object],
        scheduled_for: datetime | None = None,
    ) -> Scan:
        scan = Scan(
            organization_id=self.organization_id,
            asset_id=asset_id,
            requested_by=requested_by,
            requested_modules=modules,
            policy_snapshot=policy_snapshot,
            scheduled_for=scheduled_for,
            status=ScanStatus.PENDING.value if scheduled_for else ScanStatus.DISPATCHED.value,
        )
        self.session.add(scan)
        self.session.flush()
        return scan

    def create_job(self, scan_id: uuid.UUID, module: str) -> ScanJob:
        job = ScanJob(
            organization_id=self.organization_id, scan_id=scan_id, module=module, status=JobStatus.PENDING.value
        )
        self.session.add(job)
        self.session.flush()
        return job

    def list(
        self,
        *,
        offset: int,
        limit: int,
        status: str | None = None,
        asset_id: uuid.UUID | None = None,
        sort: str | None = None,
    ) -> tuple[list[Scan], int]:
        base = self.select()
        if status:
            base = base.where(Scan.status == status)
        if asset_id:
            base = base.where(Scan.asset_id == asset_id)
        total = int(self.session.scalar(select(func.count()).select_from(base.subquery())) or 0)
        ordering = _SORT_COLUMNS.get(sort or "-created_at", Scan.created_at.desc())
        rows = list(self.session.scalars(base.order_by(ordering).offset(offset).limit(limit)).all())
        return rows, total

    def active_count(self) -> int:
        return int(
            self.session.scalar(
                select(func.count()).select_from(
                    self.select().where(
                        Scan.status.in_([ScanStatus.PENDING.value, ScanStatus.DISPATCHED.value, ScanStatus.RUNNING.value])
                    ).subquery()
                )
            )
            or 0
        )

    def count_since(self, since: datetime) -> int:
        return int(
            self.session.scalar(
                select(func.count()).select_from(
                    self.select().where(Scan.created_at >= since).subquery()
                )
            )
            or 0
        )

    def jobs(self, scan_id: uuid.UUID) -> list[ScanJob]:
        return list(
            self.session.scalars(
                select(ScanJob)
                .where(ScanJob.organization_id == self.organization_id, ScanJob.scan_id == scan_id)
                .order_by(ScanJob.created_at.asc())
            ).all()
        )

    def results(self, scan_id: uuid.UUID) -> list[ScanResult]:
        return list(
            self.session.scalars(
                select(ScanResult)
                .where(ScanResult.organization_id == self.organization_id, ScanResult.scan_id == scan_id)
                .order_by(ScanResult.created_at.asc())
            ).all()
        )

    def outstanding_jobs(self, *, limit: int = 50) -> list[ScanJob]:
        cutoff = datetime.now(tz=UTC) - timedelta(hours=24)
        return list(
            self.session.scalars(
                select(ScanJob)
                .where(
                    ScanJob.organization_id == self.organization_id,
                    ScanJob.status.in_([JobStatus.PENDING.value, JobStatus.DISPATCHED.value, JobStatus.RUNNING.value]),
                    ScanJob.created_at >= cutoff,
                )
                .order_by(ScanJob.created_at.asc())
                .limit(limit)
            ).all()
        )
