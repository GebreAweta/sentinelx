"""Version 1 API router assembly."""

from __future__ import annotations

from fastapi import APIRouter, Depends

from app.api.v1 import (
    admin,
    ai,
    assets,
    auth,
    billing,
    dashboard,
    integrations,
    monitoring,
    organizations,
    public,
    reports,
    scans,
    vulnerabilities,
)
from app.api.v1.deps import api_rate_limit
from app.security.csrf import require_csrf

router = APIRouter(
    prefix="/api/v1",
    dependencies=[Depends(api_rate_limit), Depends(require_csrf)],
)

router.include_router(auth.router)
router.include_router(organizations.router)
router.include_router(assets.router)
router.include_router(scans.router)
router.include_router(vulnerabilities.router)
router.include_router(reports.router)
router.include_router(dashboard.router)
router.include_router(monitoring.router)
router.include_router(integrations.router)
router.include_router(billing.router)
router.include_router(public.router)
router.include_router(admin.router)
router.include_router(ai.router)

__all__ = ["router"]
