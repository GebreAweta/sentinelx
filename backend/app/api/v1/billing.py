"""Billing, plan and usage endpoints."""

from __future__ import annotations

from fastapi import APIRouter

from app.api.v1.deps import AuthDep, SessionDep
from app.schemas.billing import CheckoutRequest
from app.services.billing import BillingService

router = APIRouter(prefix="/billing", tags=["billing"])


@router.get("/plans")
def list_plans(session: SessionDep, ctx: AuthDep) -> dict[str, object]:
    return {"data": [item.model_dump(mode="json") for item in BillingService(session, ctx).list_plans()]}


@router.get("/subscription")
def subscription(session: SessionDep, ctx: AuthDep) -> dict[str, object]:
    return {"data": BillingService(session, ctx).subscription().model_dump(mode="json")}


@router.get("/usage")
def usage(session: SessionDep, ctx: AuthDep) -> dict[str, object]:
    return {"data": BillingService(session, ctx).usage().model_dump(mode="json")}


@router.post("/checkout")
def checkout(payload: CheckoutRequest, session: SessionDep, ctx: AuthDep) -> dict[str, object]:
    return {"data": BillingService(session, ctx).checkout(payload)}
