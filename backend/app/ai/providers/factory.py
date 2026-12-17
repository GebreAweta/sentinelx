"""Provider selection from validated configuration."""

from __future__ import annotations

from collections.abc import Callable
from typing import Literal

import httpx

from ..config import (
    PROVIDER_ANTHROPIC,
    PROVIDER_NONE,
    PROVIDER_OPENAI,
    AIConfig,
)
from ..errors import AIConfigurationError
from .anthropic import AnthropicProvider
from .base import BaseHTTPProvider, Provider, RetryPolicy
from .null import NullProvider
from .openai_compatible import OpenAICompatibleProvider


def build_provider(
    config: AIConfig | None = None,
    *,
    client: httpx.Client | None = None,
    retry_policy: RetryPolicy | None = None,
    sleep_fn: Callable[[float], None] | None = None,
    allow_insecure_http: bool = False,
) -> Provider:
    """Instantiate the configured provider or raise ``AIConfigurationError``."""
    cfg = config or AIConfig.from_env()
    provider_name: str = cfg.provider

    if provider_name == PROVIDER_NONE:
        return NullProvider(cfg)

    supported: tuple[str, ...] = (PROVIDER_OPENAI, PROVIDER_ANTHROPIC)
    if provider_name not in supported:
        raise AIConfigurationError(f"Unsupported AI provider: {provider_name!r}.")

    if not cfg.api_key_value():
        raise AIConfigurationError("AI API key is not configured.")
    if not cfg.model:
        raise AIConfigurationError("AI model is not configured.")
    if provider_name == PROVIDER_OPENAI and not cfg.base_url:
        raise AIConfigurationError("AI base URL is not configured.")

    options: dict[str, object] = {
        "client": client,
        "retry_policy": retry_policy,
        "sleep_fn": sleep_fn,
        "allow_insecure_http": allow_insecure_http,
    }
    provider_class: type[BaseHTTPProvider]
    if provider_name == PROVIDER_OPENAI:
        provider_class = OpenAICompatibleProvider
    else:
        provider_class = AnthropicProvider
    return provider_class(cfg, **options)  # type: ignore[arg-type]


PROVIDER_NAMES: tuple[Literal["none", "openai-compatible", "anthropic"], ...] = (
    "none",
    "openai-compatible",
    "anthropic",
)
