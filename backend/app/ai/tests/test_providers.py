"""Provider selection, request shape, and fail-closed configuration."""

from __future__ import annotations

import json

import httpx
import pytest

from app.ai import AIConfig, AIConfigurationError
from app.ai.providers import (
    AnthropicProvider,
    CompletionRequest,
    NullProvider,
    OpenAICompatibleProvider,
    build_provider,
)

from .conftest import (
    advisory_json,
    anthropic_reply,
    make_anthropic_provider,
    make_openai_provider,
    openai_reply,
)


def test_provider_selection_and_fail_closed_configuration() -> None:
    assert isinstance(build_provider(AIConfig(provider="none")), NullProvider)

    with pytest.raises(AIConfigurationError):
        build_provider(AIConfig(provider="unknown-provider"))

    with pytest.raises(AIConfigurationError):
        build_provider(AIConfig(provider="openai"))

    with pytest.raises(AIConfigurationError):
        build_provider(
            AIConfig(
                provider="openai-compatible",
                base_url="https://api.test.local/v1",
                model="gpt-4o-mini",
            )
        )

    with pytest.raises(AIConfigurationError):
        build_provider(
            AIConfig(
                provider="openai-compatible",
                api_key="test-key",
                model="gpt-4o-mini",
            )
        )

    with pytest.raises(AIConfigurationError):
        build_provider(
            AIConfig(
                provider="openai-compatible",
                base_url="https://api.test.local/v1",
                api_key="test-key",
                model="gpt-4o-mini",
                allowed_host="evil.example.com",
            )
        )

    alias = build_provider(
        AIConfig(
            provider="openai",
            base_url="https://api.test.local/v1",
            api_key="test-key",
            model="gpt-4o-mini",
            allowed_host="api.test.local",
        )
    )
    assert isinstance(alias, OpenAICompatibleProvider)
    assert alias._endpoint == "https://api.test.local/v1/chat/completions"


def test_anthropic_selection_uses_default_host() -> None:
    provider = build_provider(
        AIConfig(provider="anthropic", api_key="test-key", model="claude-3-5-haiku")
    )
    assert isinstance(provider, AnthropicProvider)
    assert provider._endpoint == "https://api.anthropic.com/v1/messages"


def test_null_provider_never_fabricates_output(config: AIConfig) -> None:
    provider = NullProvider(config)
    with pytest.raises(AIConfigurationError):
        provider.complete(CompletionRequest("system", "user", 100, 1.0))


def test_openai_request_has_no_tools_and_does_not_follow_instructions(
    config: AIConfig,
) -> None:
    captured: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(json.loads(request.content))
        return openai_reply(advisory_json())

    provider = make_openai_provider(config, handler)
    response = provider.complete(
        CompletionRequest(
            system="advisory only",
            user="<UNTRUSTED_DATA>data</UNTRUSTED_DATA>",
            max_tokens=100,
            timeout_seconds=1.0,
        )
    )
    assert response.provider == "openai-compatible"
    assert response.input_tokens == 100
    assert response.output_tokens == 50
    body = captured[0]
    assert "tools" not in body
    assert "functions" not in body
    assert "tool_choice" not in body
    assert "tool_calls" not in body
    assert body["stream"] is False
    assert body["messages"][0]["role"] == "system"
    assert "<UNTRUSTED_DATA>" in body["messages"][1]["content"]


def test_anthropic_request_has_no_tools_and_uses_api_key_header(
    config: AIConfig,
) -> None:
    captured: list[tuple[httpx.Request, dict]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append((request, json.loads(request.content)))
        return anthropic_reply(advisory_json())

    provider = make_anthropic_provider(config, handler)
    provider.complete(
        CompletionRequest(
            system="advisory only",
            user="<UNTRUSTED_DATA>data</UNTRUSTED_DATA>",
            max_tokens=100,
            timeout_seconds=1.0,
        )
    )
    request, body = captured[0]
    assert request.headers["x-api-key"] == "test-key-not-a-secret"
    assert request.headers["anthropic-version"] == "2023-06-01"
    assert "tools" not in body
    assert "tool_choice" not in body
    assert "tool_calls" not in body
    assert body["system"] == "advisory only"
    assert body["stream"] is False


def test_http_base_url_requires_loopback_or_explicit_opt_in() -> None:
    with pytest.raises(AIConfigurationError):
        build_provider(
            AIConfig(
                provider="openai-compatible",
                base_url="http://api.test.local/v1",
                api_key="test-key",
                model="gpt-4o-mini",
            )
        )
    provider = build_provider(
        AIConfig(
            provider="openai-compatible",
            base_url="http://127.0.0.1:8000/v1",
            api_key="test-key",
            model="gpt-4o-mini",
        )
    )
    assert provider._endpoint == "http://127.0.0.1:8000/v1/chat/completions"
