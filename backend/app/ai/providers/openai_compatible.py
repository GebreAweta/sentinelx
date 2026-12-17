"""OpenAI-compatible chat-completions provider (tool calling always disabled)."""

from __future__ import annotations

from typing import Any, ClassVar

import httpx

from ..config import AIConfig
from ..errors import AIConfigurationError
from .base import BaseHTTPProvider, CompletionRequest, ProviderResponse, _nonnegative_int


class OpenAICompatibleProvider(BaseHTTPProvider):
    name: ClassVar[str] = "openai-compatible"

    def _build_endpoint(self) -> str:
        base = (self.config.base_url or "").strip().rstrip("/")
        if not base:
            raise AIConfigurationError("AI base URL is not configured.")
        if base.endswith("/chat/completions"):
            return base
        if base.endswith("/v1"):
            return base + "/chat/completions"
        return base + "/v1/chat/completions"

    def _headers(self) -> dict[str, str]:
        api_key = self.config.api_key_value()
        if not api_key:
            raise AIConfigurationError("AI API key is not configured.")
        return {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        }

    def _build_body(self, request: CompletionRequest) -> dict[str, Any]:
        # Deliberately no "tools", "functions", "tool_choice", or streaming.
        return {
            "model": self.model,
            "messages": [
                {"role": "system", "content": request.system},
                {"role": "user", "content": request.user},
            ],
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
        choices = payload.get("choices")
        if not isinstance(choices, list) or not choices:
            raise ValueError("missing choices")
        first = choices[0]
        if not isinstance(first, dict):
            raise ValueError("invalid choice")
        message = first.get("message")
        if not isinstance(message, dict):
            raise ValueError("invalid message")
        content = message.get("content")
        if isinstance(content, list):
            content = "".join(
                str(part.get("text", ""))
                for part in content
                if isinstance(part, dict)
            )
        if not isinstance(content, str) or not content.strip():
            raise ValueError("missing content")
        usage = payload.get("usage") or {}
        if not isinstance(usage, dict):
            usage = {}
        model = payload.get("model")
        return ProviderResponse(
            text=content,
            input_tokens=_nonnegative_int(usage.get("prompt_tokens")),
            output_tokens=_nonnegative_int(usage.get("completion_tokens")),
            model=str(model) if model else self.model,
            provider=self.name,
        )
