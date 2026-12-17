"""Dashboard aggregate endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Query

from app.api.v1.deps import AuthDep, SessionDep
from app.services.dashboard import DashboardService

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get("/overview")
def overview(session: SessionDep, ctx: AuthDep) -> dict[str, object]:
    return {"data": DashboardService(session, ctx.organization_id).overview().model_dump(mode="json")}


@router.get("/trends")
def trends(
    session: SessionDep,
    ctx: AuthDep,
    days: int = Query(default=30, ge=1, le=365),
) -> dict[str, object]:
    return {"data": DashboardService(session, ctx.organization_id).trends(days).model_dump(mode="json")}
