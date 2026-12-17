"""Authentication and MFA API contracts."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import EmailStr, Field, field_validator

from app.schemas.common import APIModel


def _validate_password(value: str) -> str:
    if len(value) < 12:
        raise ValueError("Password must contain at least 12 characters")
    if not any(ch.islower() for ch in value):
        raise ValueError("Password must contain a lowercase letter")
    if not any(ch.isupper() for ch in value):
        raise ValueError("Password must contain an uppercase letter")
    if not any(ch.isdigit() for ch in value):
        raise ValueError("Password must contain a digit")
    return value


class RegisterRequest(APIModel):
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)
    full_name: str = Field(min_length=1, max_length=200)
    organization_name: str = Field(min_length=1, max_length=200)

    @field_validator("password")
    @classmethod
    def validate_password(cls, value: str) -> str:
        return _validate_password(value)


class LoginRequest(APIModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)
    mfa_code: str | None = Field(
        default=None,
        pattern=r"^(?:\d{6}|\d{8}|[0-9A-Fa-f]{8}-[0-9A-Fa-f]{8})$",
    )


class AuthUser(APIModel):
    id: uuid.UUID
    email: EmailStr
    full_name: str
    email_verified_at: datetime | None = None
    mfa_enabled: bool


class AuthOrganization(APIModel):
    id: uuid.UUID
    name: str
    slug: str
    role: str


class AuthResponse(APIModel):
    user: AuthUser
    organization: AuthOrganization
    csrf_token: str


class CurrentUserOrganization(APIModel):
    id: uuid.UUID
    name: str
    role: str


class CurrentUserOut(APIModel):
    """Safe projection of the current user for ``GET /auth/me``."""

    id: uuid.UUID
    email: EmailStr
    full_name: str
    role: str
    is_platform_admin: bool
    mfa_enabled: bool
    created_at: datetime
    organizations: list[CurrentUserOrganization] = Field(default_factory=list)


class ForgotPasswordRequest(APIModel):
    email: EmailStr


class ResetPasswordRequest(APIModel):
    token: str = Field(min_length=20, max_length=200)
    password: str = Field(min_length=12, max_length=128)

    @field_validator("password")
    @classmethod
    def validate_password(cls, value: str) -> str:
        return _validate_password(value)


class VerifyEmailRequest(APIModel):
    token: str = Field(min_length=20, max_length=200)


class MFASetupResponse(APIModel):
    secret: str
    otpauth_uri: str


class MFAActivateRequest(APIModel):
    code: str = Field(pattern=r"^\d{6}$")


class MFADisableRequest(APIModel):
    password: str = Field(min_length=1, max_length=128)
    code: str = Field(pattern=r"^(?:\d{6}|\d{8}|[0-9A-Fa-f]{8}-[0-9A-Fa-f]{8})$")


class MFAActivateResponse(APIModel):
    recovery_codes: list[str]


class InvitationAcceptResponse(APIModel):
    organization_id: uuid.UUID
    organization_name: str
    role: str
    csrf_token: str
