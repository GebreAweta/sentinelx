"""Monitoring rule data access."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.operations import MonitoringRule
from app.repositories.base import TenantRepository


class MonitoringRuleRepository(TenantRepository):
    model = MonitoringRule

    def __init__(self, session: Session, organization_id: uuid.UUID) -> None:
        super().__init__(session, organization_id)

    def create(
        self,
        *,
        name: str,
        asset_id: uuid.UUID,
        cron: str,
        modules: list[str],
        enabled: bool,
        created_by: uuid.UUID,
        next_run_at: datetime | None,
    ) -> MonitoringRule:
        rule = MonitoringRule(
            organization_id=self.organization_id,
            name=name,
            asset_id=asset_id,
            cron=cron,
            modules=modules,
            enabled=enabled,
            created_by=created_by,
            next_run_at=next_run_at,
        )
        self.session.add(rule)
        self.session.flush()
        return rule

    def list(self, *, offset: int, limit: int) -> tuple[list[MonitoringRule], int]:
        base = self.select()
        total = int(self.session.scalar(select(func.count()).select_from(base.subquery())) or 0)
        rows = list(self.session.scalars(base.order_by(MonitoringRule.created_at.desc()).offset(offset).limit(limit)).all())
        return rows, total

    def due(self, *, now: datetime | None = None) -> list[MonitoringRule]:
        now = now or datetime.now(tz=UTC)
        return list(
            self.session.scalars(
                select(MonitoringRule).where(
                    MonitoringRule.organization_id == self.organization_id,
                    MonitoringRule.enabled.is_(True),
                    MonitoringRule.next_run_at.is_not(None),
                    MonitoringRule.next_run_at <= now,
                )
            ).all()
        )
