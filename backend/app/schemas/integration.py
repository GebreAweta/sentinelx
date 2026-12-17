"""Provider-neutral integration status contracts."""

from __future__ import annotations

from typing import Literal

from app.schemas.common import APIModel

IntegrationStatus = Literal["configured", "not_configured", "disabled", "unavailable"]


class IntegrationOut(APIModel):
    id: str
    name: str
    provider: str
    status: IntegrationStatus
    enabled: bool
    configured: bool
    description: str
