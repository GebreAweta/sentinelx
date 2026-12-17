"""Liveness and readiness endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Response

from app.config import settings
from app.services.health import readiness_report

router = APIRouter(tags=["health"])


@router.get("/health")
def health() -> dict[str, object]:
    return {"status": "ok", "environment": settings.environment}


@router.get("/ready")
def ready(response: Response) -> dict[str, object]:
    report = readiness_report()
    ready_now = all(
        (report["database"], report["redis"], report["migrations_current"], report["celery_broker"])
    )
    response.status_code = 200 if ready_now else 503
    return {"status": "ready" if ready_now else "not_ready", "checks": report}
