"""Role checks used by services (never derived from client input)."""

from __future__ import annotations

from app.errors import AuthorizationError
from app.models.enums import OrganizationRole

_ADMIN_ROLES = {OrganizationRole.OWNER.value, OrganizationRole.ADMIN.value}


def require_admin_role(role: str) -> None:
    if role not in _ADMIN_ROLES:
        raise AuthorizationError("Administrator role required")


def require_owner_role(role: str) -> None:
    if role != OrganizationRole.OWNER.value:
        raise AuthorizationError("Owner role required")


def require_platform_admin(is_platform_admin: bool) -> None:
    if not is_platform_admin:
        raise AuthorizationError("Platform administrator role required", code="PLATFORM_ADMIN_REQUIRED")
