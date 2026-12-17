"""Platform administration endpoints (audited, platform-admin only)."""

from __future__ import annotations

import uuid

from fastapi import APIRouter

from app.api.v1.deps import AdminDep, PaginationDep, SessionDep
from app.schemas.common import build_page
from app.services.admin import AdminService

router = APIRouter(prefix="/admin", tags=["admin"])


@router.get("")
def admin_root(session: SessionDep, ctx: AdminDep) -> dict[str, object]:
    return {
        "data": {
            "scope": "platform",
            "role": "PLATFORM_ADMIN",
            "capabilities": [
                "users",
                "organizations",
                "scans",
                "audit-logs",
                "system-health",
                "manual-verification-approval",
            ],
        }
    }


@router.get("/users")
def admin_users(session: SessionDep, ctx: AdminDep, pagination: PaginationDep) -> dict[str, object]:
    items, total = AdminService(session, ctx).list_users(page=pagination.page, page_size=pagination.page_size)
    return build_page(items, page=pagination.page, page_size=pagination.page_size, total=total).model_dump(mode="json")


@router.get("/organizations")
def admin_organizations(session: SessionDep, ctx: AdminDep, pagination: PaginationDep) -> dict[str, object]:
    items, total = AdminService(session, ctx).list_organizations(
        page=pagination.page, page_size=pagination.page_size
    )
    return build_page(items, page=pagination.page, page_size=pagination.page_size, total=total).model_dump(mode="json")


@router.get("/scans")
def admin_scans(session: SessionDep, ctx: AdminDep, pagination: PaginationDep) -> dict[str, object]:
    items, total = AdminService(session, ctx).list_scans(page=pagination.page, page_size=pagination.page_size)
    return build_page(items, page=pagination.page, page_size=pagination.page_size, total=total).model_dump(mode="json")


@router.get("/audit-logs")
def admin_audit_logs(session: SessionDep, ctx: AdminDep, pagination: PaginationDep) -> dict[str, object]:
    items, total = AdminService(session, ctx).audit_logs(page=pagination.page, page_size=pagination.page_size)
    return build_page(items, page=pagination.page, page_size=pagination.page_size, total=total).model_dump(mode="json")


@router.get("/audit-logs/verify")
def verify_audit_chain(session: SessionDep, ctx: AdminDep) -> dict[str, object]:
    return {"data": {"valid": AdminService(session, ctx).verify_audit_chain()}}


@router.get("/system-health")
def system_health(session: SessionDep, ctx: AdminDep) -> dict[str, object]:
    return {"data": AdminService(session, ctx).system_health().model_dump(mode="json")}


@router.post("/verifications/{verification_id}/approve")
def approve_manual_verification(
    verification_id: uuid.UUID,
    session: SessionDep,
    ctx: AdminDep,
    note: str | None = None,
) -> dict[str, object]:
    return {
        "data": AdminService(session, ctx).approve_manual_verification(verification_id, note=note)
    }


@router.post("/users/promote")
def promote_admin(email: str, session: SessionDep, ctx: AdminDep) -> dict[str, object]:
    user = AdminService(session, ctx).promote_admin(email)
    return {"data": {"user_id": str(user.id), "email": user.email, "is_platform_admin": True}}
