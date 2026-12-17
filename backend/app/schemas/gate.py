"""Authorization gate contracts shared with the scanner trust zone."""

from __future__ import annotations

import uuid
from datetime import datetime

from app.schemas.common import APIModel


class GateTarget(APIModel):
    type: str
    value: str
    authorized_scope: list[str] = []


class GateAuthorizeRequest(APIModel):
    job_id: uuid.UUID
    scan_id: uuid.UUID
    organization_id: uuid.UUID
    asset_id: uuid.UUID
    target: GateTarget
    modules: list[str] = []


class GateAuthorizeResponse(APIModel):
    token: str
    job_id: uuid.UUID
    organization_id: uuid.UUID
    asset_id: uuid.UUID
    target: str
    expires_at: datetime
