"""Request dependencies: authentication, membership-derived tenant context and pagination."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Annotated

from fastapi import Depends, Request
from sqlalchemy.orm import Session

from app.config import settings
from app.database import (
    SessionLocal,
    reset_tenant_context,
    set_session_tenant_context,
    set_tenant_context,
)
from app.errors import AuthenticationError, AuthorizationError
from app.integrations.gate import GateClient
from app.repositories.organizations import OrganizationRepository
from app.repositories.users import UserRepository
from app.schemas.common import PaginationParams
from app.security.context import AuthContext
from app.security.jwt import decode_access_token
from app.security.rate_limit import enforce_rate_limit

ACCESS_COOKIE = "sid"
REFRESH_COOKIE = "refresh"


def get_session() -> Iterator[Session]:
    with SessionLocal() as session:
        try:
            yield session
            session.commit()
        except Exception:
            session.rollback()
            raise


def get_refresh_token(request: Request) -> str | None:
    return request.cookies.get(REFRESH_COOKIE)


def current_auth(request: Request, session: Annotated[Session, Depends(get_session)]) -> Iterator[AuthContext]:
    token = request.cookies.get(ACCESS_COOKIE)
    if not token:
        raise AuthenticationError("Authentication is required")
    claims = decode_access_token(token)
    # Install tenant context before the first query: organization_members and
    # organizations are RLS-protected and must be read under the signed org id.
    tokens = set_tenant_context(claims.organization_id)
    try:
        # ContextVars do not cross FastAPI's sync-dependency worker threads, so
        # also pin the transaction-local GUCs on the request's Session.
        set_session_tenant_context(session, claims.organization_id)
        user = UserRepository(session).get_by_id(claims.user_id)
        if user is None or not user.is_active or user.token_version != claims.token_version:
            raise AuthenticationError("Session has been revoked", code="SESSION_REVOKED")
        set_session_tenant_context(
            session, claims.organization_id, is_admin=user.is_platform_admin
        )
        membership = UserRepository(session).membership(user.id, claims.organization_id)
        if membership is None:
            raise AuthorizationError("No active membership for this organization", code="NO_MEMBERSHIP")
        org = OrganizationRepository(session, claims.organization_id).get(claims.organization_id)
        if org is None or org.deleted_at is not None:
            raise AuthorizationError("Organization is not available", code="ORGANIZATION_INACTIVE")
        yield AuthContext(
            user_id=user.id,
            organization_id=claims.organization_id,
            role=membership.role,
            email=user.email,
            token_version=user.token_version,
            jti=claims.jti,
            is_platform_admin=user.is_platform_admin,
            client_ip=request.client.host if request.client else None,
        )
    finally:
        reset_tenant_context(tokens)


def platform_admin_auth(
    session: SessionDep,
    ctx: Annotated[AuthContext, Depends(current_auth)],
) -> Iterator[AuthContext]:
    if not ctx.is_platform_admin:
        raise AuthorizationError("Platform administrator role required", code="PLATFORM_ADMIN_REQUIRED")
    # Admin reads intentionally bypass row-level scoping at the application query layer;
    # all actions are audited and the gate role remains read-only.
    set_session_tenant_context(session, None, is_admin=True)
    tokens = set_tenant_context(ctx.organization_id, is_admin=True)
    try:
        yield ctx
    finally:
        reset_tenant_context(tokens)


def pagination(params: Annotated[PaginationParams, Depends()]) -> PaginationParams:
    return params


def get_gate_client() -> GateClient:
    return GateClient()


def api_rate_limit(request: Request) -> None:
    client_ip = request.client.host if request.client else "unknown"
    enforce_rate_limit(f"api:{client_ip}", settings.api_rate_limit, 60)


SessionDep = Annotated[Session, Depends(get_session)]
AuthDep = Annotated[AuthContext, Depends(current_auth)]
AdminDep = Annotated[AuthContext, Depends(platform_admin_auth)]
PaginationDep = Annotated[PaginationParams, Depends(pagination)]
GateClientDep = Annotated[GateClient, Depends(get_gate_client)]
