"""Client for the restricted authorization gate (backend → gate only)."""

from __future__ import annotations

import uuid
from typing import Any

import httpx

from app.config import settings
from app.errors import AppError, AuthorizationError

GATE_HEADER = "X-Scanner-Service-Token"


class GateClient:
    def __init__(self, base_url: str | None = None, token: str | None = None) -> None:
        self.base_url = (base_url or settings.scanner_gate_url).rstrip("/")
        self.token = token or settings.scanner_service_token

    def authorize(
        self,
        *,
        job_id: uuid.UUID,
        scan_id: uuid.UUID,
        organization_id: uuid.UUID,
        asset_id: uuid.UUID,
        target_type: str,
        target_value: str,
        authorized_scope: list[str],
        modules: list[str],
    ) -> dict[str, Any]:
        payload = {
            "job_id": str(job_id),
            "scan_id": str(scan_id),
            "organization_id": str(organization_id),
            "asset_id": str(asset_id),
            "target": {
                "type": target_type,
                "value": target_value,
                "authorized_scope": authorized_scope,
            },
            "modules": modules,
        }
        try:
            with httpx.Client(timeout=httpx.Timeout(5.0)) as client:
                response = client.post(
                    f"{self.base_url}/internal/authorize",
                    json=payload,
                    headers={GATE_HEADER: self.token},
                )
        except httpx.HTTPError as exc:
            raise AppError(
                "Authorization gate is unavailable; scan not dispatched",
                code="GATE_UNAVAILABLE",
                status_code=503,
            ) from exc
        if response.status_code in {401, 403}:
            raise AuthorizationError("Scan authorization was refused", code="AUTHORIZATION_REFUSED")
        if response.status_code >= 400:
            raise AppError("Authorization gate rejected the request", code="GATE_REJECTED", status_code=502)
        try:
            body = response.json()
        except ValueError as exc:
            raise AppError("Invalid gate response", code="GATE_INVALID_RESPONSE", status_code=502) from exc
        if not body.get("token") or not body.get("expires_at"):
            raise AppError("Incomplete gate response", code="GATE_INVALID_RESPONSE", status_code=502)
        return body
