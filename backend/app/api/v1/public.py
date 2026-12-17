"""Unauthenticated, non-tenant-specific catalog endpoints."""

from __future__ import annotations

from fastapi import APIRouter

from app.api.v1.deps import SessionDep
from app.repositories.billing import PlanRepository
from app.schemas.billing import PlanOut

router = APIRouter(prefix="/public", tags=["public"])


@router.get("/plans")
def public_plans(session: SessionDep) -> dict[str, object]:
    """Publish the active plan catalog without exposing tenant billing data."""
    plans = [PlanOut.model_validate(plan) for plan in PlanRepository(session).list_active()]
    return {"data": [plan.model_dump(mode="json") for plan in plans]}
