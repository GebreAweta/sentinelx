"""Plan assignment, usage reporting and explicit checkout unavailability."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session

from app.errors import ConflictError, NotConfiguredError
from app.integrations.payments import get_payment_provider
from app.models.enums import UsageMetric
from app.repositories.billing import PlanRepository, SubscriptionRepository
from app.schemas.billing import CheckoutRequest, PlanOut, SubscriptionOut, UsageItem, UsageOut
from app.security.context import AuthContext


class BillingService:
    def __init__(self, session: Session, ctx: AuthContext) -> None:
        self.session = session
        self.ctx = ctx
        self.plans = PlanRepository(session)
        self.subscriptions = SubscriptionRepository(session, ctx.organization_id)

    def list_plans(self) -> list[PlanOut]:
        return [PlanOut.model_validate(plan) for plan in self.plans.list_active()]

    def subscription(self) -> SubscriptionOut:
        current = self.subscriptions.current()
        if current is None:
            raise ConflictError("No active subscription", code="NO_SUBSCRIPTION")
        plan = self.plans.get_by_code(current.plan_code)
        return SubscriptionOut(
            id=current.id,
            organization_id=current.organization_id,
            plan_id=current.plan_id,
            plan_code=current.plan_code,
            status=current.status,
            period_start=current.period_start,
            period_end=current.period_end,
            limits=dict(plan.limits if plan else {}),
        )

    def usage(self) -> UsageOut:
        current = self.subscriptions.current()
        now = datetime.now(tz=UTC)
        period_start = current.period_start if current else now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        recorded = self.subscriptions.usage(period_start)
        limits: dict[str, Any] = {}
        if current:
            plan = self.plans.get_by_code(current.plan_code)
            limits = dict(plan.limits if plan else {})
        items = [
            UsageItem(metric=metric, quantity=recorded.get(metric, 0), limit=limits.get(limit_key))
            for metric, limit_key in (
                (UsageMetric.SCANS.value, "max_scans_per_month"),
                (UsageMetric.ASSETS.value, "max_assets"),
                (UsageMetric.AI_ANALYSES.value, "max_ai_analyses_per_month"),
            )
        ]
        return UsageOut(
            organization_id=self.ctx.organization_id,
            plan_code=current.plan_code if current else "free",
            period_start=period_start,
            period_end=current.period_end if current else None,
            items=items,
        )

    def checkout(self, request: CheckoutRequest) -> dict[str, Any]:
        from urllib.parse import urlparse

        origin = urlparse(request.success_url)
        from app.config import settings

        allowed = urlparse(settings.frontend_origin)
        if origin.scheme != allowed.scheme or origin.netloc != allowed.netloc:
            from app.errors import ValidationError

            raise ValidationError("success_url must match FRONTEND_ORIGIN", details={"field": "success_url"})
        if self.plans.get_by_code(request.plan_code) is None:
            raise ConflictError("Unknown plan", code="UNKNOWN_PLAN")
        return get_payment_provider().create_checkout(
            organization_id=str(self.ctx.organization_id),
            plan_code=request.plan_code,
            success_url=request.success_url,
        )

    def assign_plan(self, organization_id: str, plan_code: str) -> SubscriptionOut:  # pragma: no cover - admin CLI
        raise NotConfiguredError("Plan assignment is performed by platform administrators")
