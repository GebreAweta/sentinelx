"""Explicitly unconfigured provider: always fails closed, never fabricates."""

from __future__ import annotations

from typing import ClassVar

from ..config import AIConfig
from ..errors import AIConfigurationError
from .base import CompletionRequest, Provider, ProviderResponse


class NullProvider(Provider):
    name: ClassVar[str] = "none"

    def __init__(self, config: AIConfig) -> None:
        self.config = config
        self.model = ""

    def complete(self, request: CompletionRequest) -> ProviderResponse:
        raise AIConfigurationError("AI provider is not configured.")

    def close(self) -> None:
        return None
