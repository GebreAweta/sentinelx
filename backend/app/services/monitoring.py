"""Monitoring rule management with validated cron schedules."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from croniter import croniter
from sqlalchemy.orm import Session

from app.errors import ValidationError
from app.models.enums import AuditAction
from app.repositories.assets import AssetRepository
from app.repositories.monitoring import MonitoringRuleRepository
from app.schemas.monitoring import MonitoringRuleCreate, MonitoringRuleOut, MonitoringRuleUpdate
from app.security.audit import append_audit_log
from app.security.context import AuthContext


def next_run(cron: str, *, after: datetime | None = None) -> datetime:
    if not croniter.is_valid(cron):
        raise ValidationError("Invalid cron expression", details={"field": "cron"})
    return croniter(cron, after or datetime.now(tz=UTC)).get_next(datetime)


class MonitoringService:
    def __init__(self, session: Session, ctx: AuthContext) -> None:
        self.session = session
        self.ctx = ctx
        self.rules = MonitoringRuleRepository(session, ctx.organization_id)
        self.assets = AssetRepository(session, ctx.organization_id)

    def create(self, request: MonitoringRuleCreate) -> MonitoringRuleOut:
        self.assets.get(request.asset_id)
        rule = self.rules.create(
            name=request.name,
            asset_id=request.asset_id,
            cron=request.cron,
            modules=request.modules,
            enabled=request.enabled,
            created_by=self.ctx.user_id,
            next_run_at=next_run(request.cron) if request.enabled else None,
        )
        append_audit_log(
            self.session,
            action=AuditAction.MONITORING_RULE_CREATED.value,
            organization_id=self.ctx.organization_id,
            actor_id=self.ctx.user_id,
            target_type="monitoring_rule",
            target_id=str(rule.id),
        )
        return MonitoringRuleOut.model_validate(rule)

    def list(self, *, page: int, page_size: int) -> tuple[list[MonitoringRuleOut], int]:
        rows, total = self.rules.list(offset=(page - 1) * page_size, limit=page_size)
        return [MonitoringRuleOut.model_validate(row) for row in rows], total

    def get(self, rule_id: uuid.UUID) -> MonitoringRuleOut:
        rule = self.rules.get(rule_id)
        return MonitoringRuleOut.model_validate(rule)

    def update(self, rule_id: uuid.UUID, request: MonitoringRuleUpdate) -> MonitoringRuleOut:
        rule = self.rules.get(rule_id)
        updates = request.model_dump(exclude_unset=True)
        for field in ("name", "cron", "modules", "enabled"):
            if field in updates and updates[field] is not None:
                setattr(rule, field, updates[field])
        if "cron" in updates and updates["cron"]:
            rule.next_run_at = next_run(rule.cron)
        if "enabled" in updates and updates["enabled"] is False:
            rule.next_run_at = None
        if "enabled" in updates and updates["enabled"] is True and rule.next_run_at is None:
            rule.next_run_at = next_run(rule.cron)
        append_audit_log(
            self.session,
            action=AuditAction.MONITORING_RULE_UPDATED.value,
            organization_id=self.ctx.organization_id,
            actor_id=self.ctx.user_id,
            target_type="monitoring_rule",
            target_id=str(rule_id),
        )
        return MonitoringRuleOut.model_validate(rule)

    def delete(self, rule_id: uuid.UUID) -> None:
        self.rules.get(rule_id)
        self.session.delete(self.rules.get(rule_id))
        append_audit_log(
            self.session,
            action=AuditAction.MONITORING_RULE_DELETED.value,
            organization_id=self.ctx.organization_id,
            actor_id=self.ctx.user_id,
            target_type="monitoring_rule",
            target_id=str(rule_id),
        )
