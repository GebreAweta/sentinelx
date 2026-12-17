"""Deployment integration status endpoint."""

from __future__ import annotations

from fastapi import APIRouter

from app.api.v1.deps import AuthDep
from app.services.integrations import list_integrations

router = APIRouter(prefix="/integrations", tags=["integrations"])


@router.get("")
def get_integrations(_ctx: AuthDep) -> dict[str, object]:
    return {"items": [item.model_dump(mode="json") for item in list_integrations()]}
