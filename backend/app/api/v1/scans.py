"""Scan creation, cancellation and results endpoints."""

from __future__ import annotations

import uuid
from typing import Literal

from fastapi import APIRouter, Query, status

from app.api.v1.deps import AuthDep, GateClientDep, PaginationDep, SessionDep
from app.schemas.common import build_page
from app.schemas.scan import ScanCreate
from app.services.scans import ScanService

router = APIRouter(prefix="/scans", tags=["scans"])


@router.post("", status_code=status.HTTP_202_ACCEPTED)
def create_scan(payload: ScanCreate, session: SessionDep, ctx: AuthDep, gate_client: GateClientDep) -> dict[str, object]:
    return {"data": ScanService(session, ctx, gate_client).create(payload).model_dump(mode="json")}


@router.get("")
def list_scans(
    session: SessionDep,
    ctx: AuthDep,
    pagination: PaginationDep,
    status_filter: Literal[
        "pending", "dispatched", "running", "completed", "failed", "cancelled"
    ] | None = Query(default=None, alias="status"),
    asset_id: uuid.UUID | None = Query(default=None),
    sort: Literal["created_at", "-created_at", "status", "-status"] | None = Query(default="-created_at"),
) -> dict[str, object]:
    items, total = ScanService(session, ctx).list(
        page=pagination.page,
        page_size=pagination.page_size,
        status=status_filter,
        asset_id=asset_id,
        sort=sort,
    )
    return build_page(items, page=pagination.page, page_size=pagination.page_size, total=total).model_dump(mode="json")


@router.get("/{scan_id}")
def get_scan(scan_id: uuid.UUID, session: SessionDep, ctx: AuthDep) -> dict[str, object]:
    return {"data": ScanService(session, ctx).get(scan_id).model_dump(mode="json")}


@router.post("/{scan_id}/cancel")
def cancel_scan(scan_id: uuid.UUID, session: SessionDep, ctx: AuthDep) -> dict[str, object]:
    return {"data": ScanService(session, ctx).cancel(scan_id).model_dump(mode="json")}


@router.get("/{scan_id}/results")
def scan_results(scan_id: uuid.UUID, session: SessionDep, ctx: AuthDep) -> dict[str, object]:
    return {"data": ScanService(session, ctx).results(scan_id).model_dump(mode="json")}
