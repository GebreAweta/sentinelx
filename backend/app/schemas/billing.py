"""Billing, plans and metered usage contracts."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from app.schemas.common import APIModel


class PlanOut(APIModel):
    id: uuid.UUID
    code: str
    name: str
    description: str
    limits: dict[str, Any]
    price_monthly_usd: float
    is_active: bool


class SubscriptionOut(APIModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    plan_id: uuid.UUID
    plan_code: str
    status: str
    period_start: datetime
    period_end: datetime | None
    limits: dict[str, Any]


class UsageItem(APIModel):
    metric: str
    quantity: int
    limit: int | None


class UsageOut(APIModel):
    organization_id: uuid.UUID
    plan_code: str
    period_start: datetime
    period_end: datetime | None
    items: list[UsageItem]


class CheckoutRequest(APIModel):
    plan_code: str
    success_url: str
