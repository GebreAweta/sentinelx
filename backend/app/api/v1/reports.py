"""Report creation, listing and download endpoints."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Response, status

from app.api.v1.deps import AuthDep, PaginationDep, SessionDep
from app.schemas.common import build_page
from app.schemas.report import ReportCreate
from app.services.reports import ReportService

router = APIRouter(prefix="/reports", tags=["reports"])


@router.get("")
def list_reports(session: SessionDep, ctx: AuthDep, pagination: PaginationDep) -> dict[str, object]:
    items, total = ReportService(session, ctx).list(page=pagination.page, page_size=pagination.page_size)
    return build_page(items, page=pagination.page, page_size=pagination.page_size, total=total).model_dump(mode="json")


@router.post("", status_code=status.HTTP_202_ACCEPTED)
def create_report(payload: ReportCreate, session: SessionDep, ctx: AuthDep) -> dict[str, object]:
    return {"data": ReportService(session, ctx).create(payload).model_dump(mode="json")}


@router.get("/{report_id}")
def get_report(report_id: uuid.UUID, session: SessionDep, ctx: AuthDep) -> dict[str, object]:
    return {"data": ReportService(session, ctx).get(report_id).model_dump(mode="json")}


@router.get("/{report_id}/download")
def download_report(report_id: uuid.UUID, session: SessionDep, ctx: AuthDep) -> Response:
    file_name, content, content_type = ReportService(session, ctx).download(report_id)
    return Response(
        content=content,
        media_type=content_type,
        headers={"Content-Disposition": f'attachment; filename="{file_name}"'},
    )
