"""Shared test fixtures. All HTTP traffic uses httpx.MockTransport."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Callable

import httpx
import pytest

BACKEND_ROOT = Path(__file__).resolve().parents[3]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.ai import AIConfig, clear_cache  # noqa: E402
from app.ai.providers import (  # noqa: E402
    AnthropicProvider,
    OpenAICompatibleProvider,
    RetryPolicy,
)

AI_ENV_NAMES = (
    "AI_PROVIDER",
    "AI_BASE_URL",
    "AI_API_KEY",
    "AI_MODEL",
    "AI_TIMEOUT_SECONDS",
    "AI_MAX_TOKENS",
    "AI_ALLOWED_HOST",
)


@pytest.fixture(autouse=True)
def isolated_ai_environment(monkeypatch: pytest.MonkeyPatch):
    for name in AI_ENV_NAMES:
        monkeypatch.delenv(name, raising=False)
    clear_cache()
    yield
    clear_cache()


@pytest.fixture
def config() -> AIConfig:
    return AIConfig(
        provider="openai-compatible",
        base_url="https://api.test.local/v1",
        api_key="test-key-not-a-secret",
        model="gpt-4o-mini",
        timeout_seconds=2.0,
        max_tokens=500,
        allowed_host="api.test.local",
    )


@pytest.fixture
def payload() -> dict[str, Any]:
    return {
        "rule_id": "DNS_NO_DMARC",
        "title": "DMARC record missing",
        "description": "No DMARC policy was found during the scan.",
        "severity": "MEDIUM",
        "confidence": "confirmed",
        "evidence": {"answer": "v=spf1 include:example.com ~all"},
    }


def advisory_json(**overrides: Any) -> str:
    body: dict[str, Any] = {
        "finding": "The domain has no published DMARC policy.",
        "risk": "Email spoofing risk is increased without DMARC enforcement.",
        "recommendation": "Consider publishing a DMARC record with a gradual policy.",
        "implementation": ["Nginx example", "Apache example"],
        "confidence": "high",
        "confirmed": True,
    }
    body.update(overrides)
    return json.dumps(body)


def openai_reply(
    text: str, *, input_tokens: int = 100, output_tokens: int = 50, status: int = 200
) -> httpx.Response:
    return httpx.Response(
        status,
        json={
            "model": "gpt-4o-mini",
            "choices": [{"message": {"role": "assistant", "content": text}}],
            "usage": {
                "prompt_tokens": input_tokens,
                "completion_tokens": output_tokens,
            },
        },
    )


def anthropic_reply(
    text: str, *, input_tokens: int = 80, output_tokens: int = 40, status: int = 200
) -> httpx.Response:
    return httpx.Response(
        status,
        json={
            "model": "claude-3-5-haiku-20241022",
            "content": [{"type": "text", "text": text}],
            "usage": {"input_tokens": input_tokens, "output_tokens": output_tokens},
        },
    )


def make_openai_provider(
    config: AIConfig,
    handler: Callable[[httpx.Request], httpx.Response],
    *,
    retry_policy: RetryPolicy | None = None,
) -> OpenAICompatibleProvider:
    client = httpx.Client(transport=httpx.MockTransport(handler), trust_env=False)
    return OpenAICompatibleProvider(
        config,
        client=client,
        retry_policy=retry_policy,
        sleep_fn=lambda _: None,
    )


def make_anthropic_provider(
    config: AIConfig,
    handler: Callable[[httpx.Request], httpx.Response],
) -> AnthropicProvider:
    client = httpx.Client(transport=httpx.MockTransport(handler), trust_env=False)
    return AnthropicProvider(
        config,
        client=client,
        retry_policy=RetryPolicy(max_attempts=1),
        sleep_fn=lambda _: None,
    )
