"""Anthropic Messages API provider (tool calling always disabled)."""

from __future__ import annotations

from typing import Any, ClassVar

import httpx

from ..config import AIConfig
from ..errors import AIConfigurationError
from .base import BaseHTTPProvider, CompletionRequest, ProviderResponse, _nonnegative_int

ANTHROPIC_DEFAULT_BASE_URL = "https://api.anthropic.com"
ANTHROPIC_VERSION = "2023-06-01"


class AnthropicProvider(BaseHTTPProvider):
    name: ClassVar[str] = "anthropic"

    def _build_endpoint(self) -> str:
        base = (self.config.base_url or ANTHROPIC_DEFAULT_BASE_URL).strip().rstrip("/")
        if base.endswith("/messages"):
            return base
        if base.endswith("/v1"):
            return base + "/messages"
        return base + "/v1/messages"

    def _headers(self) -> dict[str, str]:
        api_key = self.config.api_key_value()
        if not api_key:
            raise AIConfigurationError("AI API key is not configured.")
        return {
            "x-api-key": api_key,
            "anthropic-version": ANTHROPIC_VERSION,
            "Content-Type": "application/json",
        }

    def _build_body(self, request: CompletionRequest) -> dict[str, Any]:
        # Deliberately no "tools" or "tool_choice" key of any kind.
        return {
            "model": self.model,
            "system": request.system,
            "messages": [{"role": "user", "content": request.user}],
            "max_tokens": request.max_tokens,
            "temperature": 0,
            "stream": False,
        }

    def _parse_response(
        self, response: httpx.Response, request: CompletionRequest
    ) -> ProviderResponse:
        payload = response.json()
        if not isinstance(payload, dict):
            raise ValueError("unexpected response shape")
        blocks = payload.get("content")
        if not isinstance(blocks, list):
            raise ValueError("missing content blocks")
        parts = [
            str(block.get("text", ""))
            for block in blocks
            if isinstance(block, dict) and block.get("type") == "text"
        ]
        text = "\n".join(parts).strip()
        if not text:
            raise ValueError("missing text")
        usage = payload.get("usage") or {}
        if not isinstance(usage, dict):
            usage = {}
        model = payload.get("model")
        return ProviderResponse(
            text=text,
            input_tokens=_nonnegative_int(usage.get("input_tokens")),
            output_tokens=_nonnegative_int(usage.get("output_tokens")),
            model=str(model) if model else self.model,
            provider=self.name,
        )
