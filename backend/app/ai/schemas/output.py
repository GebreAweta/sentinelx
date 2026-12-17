"""Strict output contract shared with the backend (docs/INTERNAL_CONTRACTS.md)."""

from __future__ import annotations

from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

ProviderName = Literal["openai-compatible", "anthropic", "none"]
Confidence = Literal["high", "medium", "low"]


class Usage(BaseModel):
    """Token and cost accounting measured by the service, not by the model."""

    input_tokens: int = Field(default=0, ge=0)
    output_tokens: int = Field(default=0, ge=0)
    cost_usd: float = Field(default=0.0, ge=0, allow_inf_nan=False)

    model_config = ConfigDict(extra="forbid", frozen=True)


class AnalysisResult(BaseModel):
    """The exact advisory output returned by ``analyze`` and ``remediate``."""

    analysis_id: UUID
    finding: str = Field(min_length=1)
    risk: str = Field(min_length=1)
    recommendation: str = Field(min_length=1)
    implementation: list[str] = Field(default_factory=list)
    confidence: Confidence
    confirmed: bool
    usage: Usage
    provider: ProviderName

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
