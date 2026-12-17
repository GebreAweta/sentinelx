"""Asset and authorization endpoints."""

from __future__ import annotations

import uuid
from typing import Literal

from fastapi import APIRouter, Query, status

from app.api.v1.deps import AuthDep, PaginationDep, SessionDep
from app.schemas.asset import AssetCreate, VerificationRequest
from app.schemas.common import build_page
from app.services.assets import AssetService

router = APIRouter(prefix="/assets", tags=["assets"])


@router.get("")
def list_assets(
    session: SessionDep,
    ctx: AuthDep,
    pagination: PaginationDep,
    asset_type: Literal["domain", "ip"] | None = Query(default=None, alias="type"),
) -> dict[str, object]:
    items, total = AssetService(session, ctx).list(
        page=pagination.page, page_size=pagination.page_size, asset_type=asset_type
    )
    return build_page(items, page=pagination.page, page_size=pagination.page_size, total=total).model_dump(mode="json")


@router.post("", status_code=status.HTTP_201_CREATED)
def create_asset(payload: AssetCreate, session: SessionDep, ctx: AuthDep) -> dict[str, object]:
    return {"data": AssetService(session, ctx).create(payload).model_dump(mode="json")}


@router.get("/{asset_id}")
def get_asset(asset_id: uuid.UUID, session: SessionDep, ctx: AuthDep) -> dict[str, object]:
    return {"data": AssetService(session, ctx).get(asset_id).model_dump(mode="json")}


@router.delete("/{asset_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_asset(asset_id: uuid.UUID, session: SessionDep, ctx: AuthDep) -> None:
    AssetService(session, ctx).delete(asset_id)


@router.post("/{asset_id}/verify")
def verify_asset(asset_id: uuid.UUID, payload: VerificationRequest, session: SessionDep, ctx: AuthDep) -> dict[str, object]:
    return {"data": AssetService(session, ctx).verify(asset_id, payload).model_dump(mode="json")}


@router.get("/{asset_id}/verification")
def asset_verification(asset_id: uuid.UUID, session: SessionDep, ctx: AuthDep) -> dict[str, object]:
    return {"data": AssetService(session, ctx).verification_status(asset_id).model_dump(mode="json")}


@router.get("/{asset_id}/verifications")
def asset_verifications(asset_id: uuid.UUID, session: SessionDep, ctx: AuthDep) -> dict[str, object]:
    return {"data": [item.model_dump(mode="json") for item in AssetService(session, ctx).verifications(asset_id)]}


@router.post("/{asset_id}/revoke-authorization")
def revoke_authorization(asset_id: uuid.UUID, session: SessionDep, ctx: AuthDep) -> dict[str, object]:
    AssetService(session, ctx).revoke_authorization(asset_id)
    return {"data": {"message": "Authorization revoked"}}

