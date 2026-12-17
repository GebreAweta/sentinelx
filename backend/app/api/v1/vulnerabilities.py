"""Vulnerability listing and lifecycle endpoints."""

from __future__ import annotations

import uuid
from typing import Literal

from fastapi import APIRouter, Query

from app.api.v1.deps import AuthDep, PaginationDep, SessionDep
from app.schemas.common import build_page
from app.schemas.vulnerability import VulnerabilityUpdate
from app.services.findings import VulnerabilityService

router = APIRouter(prefix="/vulnerabilities", tags=["vulnerabilities"])


@router.get("")
def list_vulnerabilities(
    session: SessionDep,
    ctx: AuthDep,
    pagination: PaginationDep,
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"] | None = Query(default=None),
    status: Literal[
        "NEW", "CONFIRMED", "ACKNOWLEDGED", "IN_PROGRESS", "RESOLVED", "REOPENED", "FALSE_POSITIVE"
    ] | None = Query(default=None),
    asset_id: uuid.UUID | None = Query(default=None),
    scan_id: uuid.UUID | None = Query(default=None),
) -> dict[str, object]:
    items, total = VulnerabilityService(session, ctx).list(
        page=pagination.page,
        page_size=pagination.page_size,
        severity=severity,
        status=status,
        asset_id=asset_id,
        scan_id=scan_id,
    )
    return build_page(items, page=pagination.page, page_size=pagination.page_size, total=total).model_dump(mode="json")


@router.get("/{finding_id}")
def get_vulnerability(finding_id: uuid.UUID, session: SessionDep, ctx: AuthDep) -> dict[str, object]:
    return {"data": VulnerabilityService(session, ctx).get(finding_id).model_dump(mode="json")}


@router.patch("/{finding_id}")
def update_vulnerability(
    finding_id: uuid.UUID, payload: VulnerabilityUpdate, session: SessionDep, ctx: AuthDep
) -> dict[str, object]:
    return {"data": VulnerabilityService(session, ctx).update(finding_id, payload).model_dump(mode="json")}
