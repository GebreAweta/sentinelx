"""Monitoring rule CRUD endpoints."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, status

from app.api.v1.deps import AuthDep, PaginationDep, SessionDep
from app.schemas.common import build_page
from app.schemas.monitoring import MonitoringRuleCreate, MonitoringRuleUpdate
from app.services.monitoring import MonitoringService

router = APIRouter(prefix="/monitoring/rules", tags=["monitoring"])


@router.get("")
def list_rules(session: SessionDep, ctx: AuthDep, pagination: PaginationDep) -> dict[str, object]:
    items, total = MonitoringService(session, ctx).list(page=pagination.page, page_size=pagination.page_size)
    return build_page(items, page=pagination.page, page_size=pagination.page_size, total=total).model_dump(mode="json")


@router.post("", status_code=status.HTTP_201_CREATED)
def create_rule(payload: MonitoringRuleCreate, session: SessionDep, ctx: AuthDep) -> dict[str, object]:
    return {"data": MonitoringService(session, ctx).create(payload).model_dump(mode="json")}


@router.get("/{rule_id}")
def get_rule(rule_id: uuid.UUID, session: SessionDep, ctx: AuthDep) -> dict[str, object]:
    return {"data": MonitoringService(session, ctx).get(rule_id).model_dump(mode="json")}


@router.patch("/{rule_id}")
def update_rule(rule_id: uuid.UUID, payload: MonitoringRuleUpdate, session: SessionDep, ctx: AuthDep) -> dict[str, object]:
    return {"data": MonitoringService(session, ctx).update(rule_id, payload).model_dump(mode="json")}


@router.delete("/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_rule(rule_id: uuid.UUID, session: SessionDep, ctx: AuthDep) -> None:
    MonitoringService(session, ctx).delete(rule_id)
