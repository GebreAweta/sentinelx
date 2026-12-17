"""Public authentication and MFA endpoints."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response

from app.api.v1.deps import AuthDep, SessionDep, get_refresh_token
from app.errors import NotFoundError
from app.repositories.organizations import OrganizationRepository
from app.repositories.users import UserRepository
from app.schemas.auth import (
    CurrentUserOrganization,
    CurrentUserOut,
    ForgotPasswordRequest,
    LoginRequest,
    MFAActivateRequest,
    MFADisableRequest,
    RegisterRequest,
    ResetPasswordRequest,
    VerifyEmailRequest,
)
from app.security.cookies import clear_auth_cookies, set_auth_cookies
from app.security.csrf import set_csrf_cookie
from app.security.jwt import decode_access_token
from app.security.rate_limit import enforce_rate_limit
from app.services.auth import AuthService

router = APIRouter(prefix="/auth", tags=["auth"])


@router.get("/me")
def me(session: SessionDep, ctx: AuthDep) -> dict[str, object]:
    """Return the authenticated user's safe profile for frontend hydration."""
    user = UserRepository(session).get_by_id(ctx.user_id)
    if user is None or not user.is_active:
        raise NotFoundError("User is not available")
    organization = OrganizationRepository(session, ctx.organization_id).get(ctx.organization_id)
    organizations = (
        [CurrentUserOrganization(id=organization.id, name=organization.name, role=ctx.role)]
        if organization is not None
        else []
    )
    current_user = CurrentUserOut(
        id=user.id,
        email=user.email,
        full_name=user.full_name,
        role=ctx.role,
        is_platform_admin=user.is_platform_admin,
        mfa_enabled=user.mfa_enabled,
        created_at=user.created_at,
        organizations=organizations,
    )
    return {"data": current_user.model_dump(mode="json")}


@router.post("/register", status_code=201)
def register(payload: RegisterRequest, response: Response, session: SessionDep) -> dict[str, object]:
    auth_response, access, refresh = AuthService(session).register(payload)
    set_auth_cookies(response, access, refresh)
    set_csrf_cookie(response, auth_response.csrf_token)
    return {"data": auth_response.model_dump(mode="json")}


@router.post("/login")
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    session: SessionDep,
) -> dict[str, object]:
    auth_response, access, refresh = AuthService(session).login(
        payload, client_ip=request.client.host if request.client else None
    )
    set_auth_cookies(response, access, refresh)
    set_csrf_cookie(response, auth_response.csrf_token)
    return {"data": auth_response.model_dump(mode="json")}


@router.post("/logout")
def logout(
    request: Request,
    response: Response,
    session: SessionDep,
    refresh_token: Annotated[str | None, Depends(get_refresh_token)],
) -> dict[str, object]:
    service = AuthService(session)
    access = request.cookies.get("sid")
    if access:
        try:
            claims = decode_access_token(access)
            service.logout(claims.user_id, refresh_token, organization_id=claims.organization_id)
        except Exception:
            pass
    clear_auth_cookies(response)
    return {"data": {"message": "Signed out"}}


@router.post("/refresh")
def refresh(
    response: Response,
    session: SessionDep,
    refresh_token: Annotated[str | None, Depends(get_refresh_token)],
) -> dict[str, object]:
    auth_response, access, new_refresh = AuthService(session).refresh(refresh_token)
    set_auth_cookies(response, access, new_refresh)
    set_csrf_cookie(response, auth_response.csrf_token)
    return {"data": auth_response.model_dump(mode="json")}


@router.post("/forgot-password", status_code=202)
def forgot_password(payload: ForgotPasswordRequest, request: Request, session: SessionDep) -> dict[str, object]:
    enforce_rate_limit(f"forgot:{request.client.host if request.client else 'unknown'}", 5, 300)
    AuthService(session).forgot_password(str(payload.email))
    return {"data": {"message": "If the account exists, a reset token has been sent"}}


@router.post("/reset-password")
def reset_password(payload: ResetPasswordRequest, session: SessionDep) -> dict[str, object]:
    AuthService(session).reset_password(payload.token, payload.password)
    return {"data": {"message": "Password updated"}}


@router.post("/verify-email")
def verify_email(payload: VerifyEmailRequest, session: SessionDep) -> dict[str, object]:
    AuthService(session).verify_email(payload.token)
    return {"data": {"message": "Email verified"}}


@router.post("/mfa/setup")
def mfa_setup(session: SessionDep, ctx: AuthDep) -> dict[str, object]:
    return {"data": AuthService(session).mfa_setup(ctx.user_id, ctx.organization_id).model_dump()}


@router.post("/mfa/activate")
def mfa_activate(
    payload: MFAActivateRequest,
    session: SessionDep,
    ctx: AuthDep,
) -> dict[str, object]:
    result = AuthService(session).mfa_activate(ctx.user_id, ctx.organization_id, payload.code)
    return {"data": result.model_dump()}


@router.post("/mfa/disable")
def mfa_disable(
    payload: MFADisableRequest,
    session: SessionDep,
    ctx: AuthDep,
) -> dict[str, object]:
    AuthService(session).mfa_disable(ctx.user_id, ctx.organization_id, payload.password, payload.code)
    return {"data": {"message": "MFA disabled"}}


@router.post("/invitations/{token}/accept")
def accept_invitation(
    token: str,
    response: Response,
    session: SessionDep,
    ctx: AuthDep,
) -> dict[str, object]:
    result = AuthService(session).accept_invitation(token, ctx.user_id)
    set_csrf_cookie(response, result.csrf_token)
    return {"data": result.model_dump()}
