"""Organization, team, invitation and scan-policy endpoints."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, status

from app.api.v1.deps import AuthDep, PaginationDep, SessionDep
from app.schemas.common import build_page
from app.schemas.organization import (
    InvitationCreate,
    MemberUpdate,
    OrganizationCreate,
    OrganizationUpdate,
    ScanPolicyUpdate,
)
from app.services.organizations import OrganizationService

router = APIRouter(prefix="/organizations", tags=["organizations"])


@router.get("")
def list_organizations(session: SessionDep, ctx: AuthDep) -> dict[str, object]:
    return {"data": [item.model_dump(mode="json") for item in OrganizationService(session, ctx).list()]}


@router.post("", status_code=status.HTTP_201_CREATED)
def create_organization(payload: OrganizationCreate, session: SessionDep, ctx: AuthDep) -> dict[str, object]:
    return {"data": OrganizationService(session, ctx).create(payload).model_dump(mode="json")}


@router.get("/{organization_id}")
def get_organization(organization_id: uuid.UUID, session: SessionDep, ctx: AuthDep) -> dict[str, object]:
    return {"data": OrganizationService(session, ctx).get(organization_id).model_dump(mode="json")}


@router.patch("/{organization_id}")
def update_organization(
    organization_id: uuid.UUID, payload: OrganizationUpdate, session: SessionDep, ctx: AuthDep
) -> dict[str, object]:
    return {"data": OrganizationService(session, ctx).update(organization_id, payload).model_dump(mode="json")}


@router.get("/{organization_id}/invitations")
def list_invitations(
    organization_id: uuid.UUID, session: SessionDep, ctx: AuthDep, pagination: PaginationDep
) -> dict[str, object]:
    items, total = OrganizationService(session, ctx).list_invitations(
        organization_id, page=pagination.page, page_size=pagination.page_size
    )
    return build_page(items, page=pagination.page, page_size=pagination.page_size, total=total).model_dump(mode="json")


@router.post("/{organization_id}/invitations", status_code=status.HTTP_201_CREATED)
def create_invitation(
    organization_id: uuid.UUID, payload: InvitationCreate, session: SessionDep, ctx: AuthDep
) -> dict[str, object]:
    return {"data": OrganizationService(session, ctx).invite(organization_id, payload).model_dump(mode="json")}


@router.get("/{organization_id}/members/{user_id}")
def get_member(
    organization_id: uuid.UUID, user_id: uuid.UUID, session: SessionDep, ctx: AuthDep
) -> dict[str, object]:
    return {"data": OrganizationService(session, ctx).get_member(organization_id, user_id).model_dump(mode="json")}


@router.patch("/{organization_id}/members/{user_id}")
def update_member(
    organization_id: uuid.UUID, user_id: uuid.UUID, payload: MemberUpdate, session: SessionDep, ctx: AuthDep
) -> dict[str, object]:
    result = OrganizationService(session, ctx).update_member(organization_id, user_id, payload)
    return {"data": result.model_dump(mode="json")}


@router.delete("/{organization_id}/members/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
def remove_member(organization_id: uuid.UUID, user_id: uuid.UUID, session: SessionDep, ctx: AuthDep) -> None:
    OrganizationService(session, ctx).remove_member(organization_id, user_id)


@router.get("/{organization_id}/scan-policy")
def get_scan_policy(organization_id: uuid.UUID, session: SessionDep, ctx: AuthDep) -> dict[str, object]:
    return {"data": OrganizationService(session, ctx).get_scan_policy(organization_id).model_dump(mode="json")}


@router.patch("/{organization_id}/scan-policy")
def update_scan_policy(
    organization_id: uuid.UUID, payload: ScanPolicyUpdate, session: SessionDep, ctx: AuthDep
) -> dict[str, object]:
    result = OrganizationService(session, ctx).update_scan_policy(organization_id, payload)
    return {"data": result.model_dump(mode="json")}
