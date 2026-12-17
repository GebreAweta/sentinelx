"""Plan, subscription and usage data access."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.billing import Plan, Subscription, UsageRecord
from app.repositories.base import TenantRepository


class PlanRepository:
    def __init__(self, session: Session) -> None:
        self.session = session

    def list_active(self) -> list[Plan]:
        return list(self.session.scalars(select(Plan).where(Plan.is_active.is_(True)).order_by(Plan.price_monthly_usd)).all())

    def get_by_code(self, code: str) -> Plan | None:
        return self.session.execute(select(Plan).where(Plan.code == code)).scalar_one_or_none()


class SubscriptionRepository(TenantRepository):
    model = Subscription

    def __init__(self, session: Session, organization_id: uuid.UUID) -> None:
        super().__init__(session, organization_id)

    def current(self) -> Subscription | None:
        return self.session.execute(
            select(Subscription)
            .where(Subscription.organization_id == self.organization_id, Subscription.status == "active")
            .order_by(Subscription.created_at.desc())
        ).scalars().first()

    def require(self) -> Subscription:
        subscription = self.current()
        if subscription is None:
            from app.errors import ConflictError

            raise ConflictError("No active subscription", code="NO_SUBSCRIPTION")
        return subscription

    def create(
        self, *, organization_id: uuid.UUID, plan: Plan, period_start: datetime | None = None
    ) -> Subscription:
        subscription = Subscription(
            organization_id=organization_id,
            plan_id=plan.id,
            plan_code=plan.code,
            status="active",
            period_start=period_start or datetime.now(tz=UTC),
        )
        self.session.add(subscription)
        self.session.flush()
        return subscription

    def record_usage(
        self, *, organization_id: uuid.UUID, metric: str, quantity: int, source_id: uuid.UUID | None = None
    ) -> UsageRecord:
        now = datetime.now(tz=UTC)
        period_start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        record = UsageRecord(
            organization_id=organization_id,
            metric=metric,
            quantity=quantity,
            period_start=period_start,
            period_end=now,
            source_id=source_id,
        )
        self.session.add(record)
        self.session.flush()
        return record

    def usage(self, period_start: datetime) -> dict[str, int]:
        rows = self.session.execute(
            select(UsageRecord.metric, func.sum(UsageRecord.quantity)).where(
                UsageRecord.organization_id == self.organization_id,
                UsageRecord.period_start >= period_start,
            ).group_by(UsageRecord.metric)
        ).all()
        return {str(metric): int(total or 0) for metric, total in rows}
