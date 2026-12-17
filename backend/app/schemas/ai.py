"""Advisory AI output contracts (no AI logic lives in the backend)."""

from __future__ import annotations

import uuid
from typing import Any

from pydantic import Field, model_validator

from app.schemas.common import APIModel


class AIAnalyzeRequest(APIModel):
    finding_id: uuid.UUID | None = None
    scan_id: uuid.UUID | None = None
    mode: str = Field(default="analysis", pattern=r"^(analysis|summary)$")

    @model_validator(mode="after")
    def require_one_target(self) -> AIAnalyzeRequest:
        if (self.finding_id is None) == (self.scan_id is None):
            raise ValueError("Provide exactly one of finding_id or scan_id")
        return self


class AIRemediationRequest(APIModel):
    finding_id: uuid.UUID


class AIAdviceOut(APIModel):
    analysis_id: str
    finding: str
    risk: str
    recommendation: str
    implementation: list[str]
    confidence: str
    confirmed: bool
    usage: dict[str, Any]
    provider: str
