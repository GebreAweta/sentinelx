"""End-to-end advisory service behavior with mock HTTP transport only."""

from __future__ import annotations

import json
from uuid import UUID

import httpx
import pytest

from app.ai import (
    AIConfig,
    AIConfigurationError,
    AIProviderError,
    AIProviderTimeoutError,
    AIValidationError,
)
from app.ai.pricing import compute_cost_usd
from app.ai.providers import RetryPolicy
from app.ai.services import analyze, clear_cache, remediate

from .conftest import advisory_json, make_openai_provider, openai_reply


CONTRACT_KEYS = {
    "analysis_id",
    "finding",
    "risk",
    "recommendation",
    "implementation",
    "confidence",
    "confirmed",
    "usage",
    "provider",
}


def test_analyze_returns_exact_contract(config: AIConfig, payload: dict) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        assert "tools" not in body and "functions" not in body
        assert "<UNTRUSTED_DATA>" in body["messages"][1]["content"]
        return openai_reply(advisory_json(), input_tokens=1000, output_tokens=500)

    result = analyze(
        payload, provider=make_openai_provider(config, handler), config=config
    )
    assert set(result) == CONTRACT_KEYS
    assert isinstance(UUID(result["analysis_id"]), UUID)
    assert result["provider"] == "openai-compatible"
    assert result["confirmed"] is True
    assert "confirmed finding" in result["finding"].lower()
    assert result["usage"] == {
        "input_tokens": 1000,
        "output_tokens": 500,
        "cost_usd": pytest.approx(0.00045),
    }
    assert result["confidence"] == "high"


def test_remediate_returns_exact_contract(config: AIConfig, payload: dict) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        assert body["messages"][1]["content"].startswith("TRUSTED TASK (remediate)")
        return openai_reply(advisory_json(confirmed=False))

    result = remediate(
        {**payload, "confidence": "potential"},
        provider=make_openai_provider(config, handler),
        config=config,
    )
    assert set(result) == CONTRACT_KEYS
    assert result["confirmed"] is False
    assert "inferred" in result["risk"].lower()


@pytest.mark.parametrize("mode", ["explain", "summarize", "prioritize", "compare"])
def test_analyze_supports_all_modes(config: AIConfig, payload: dict, mode: str) -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        seen.append(body["messages"][1]["content"])
        return openai_reply(advisory_json())

    analyze(payload, mode=mode, provider=make_openai_provider(config, handler), config=config)
    assert f"TRUSTED TASK ({mode})" in seen[0]


def test_unknown_mode_is_rejected(config: AIConfig, payload: dict) -> None:
    with pytest.raises(AIValidationError):
        analyze(
            payload,
            mode="exploit",
            provider=make_openai_provider(config, lambda request: openai_reply("{}")),
            config=config,
        )


def test_cache_avoids_repeated_provider_calls(config: AIConfig, payload: dict) -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return openai_reply(advisory_json())

    provider = make_openai_provider(config, handler)
    first = analyze(payload, provider=provider, config=config)
    second = analyze(
        payload,
        provider=make_openai_provider(config, lambda request: pytest.fail("cache miss")),
        config=config,
    )
    assert first == second
    assert calls == 1

    analyze({**payload, "title": "Different finding"}, provider=provider, config=config)
    assert calls == 2
    clear_cache()


def test_retry_with_backoff_recovers_from_transient_status(
    config: AIConfig, payload: dict
) -> None:
    attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts < 3:
            return openai_reply("", status=503)
        return openai_reply(advisory_json())

    provider = make_openai_provider(
        config,
        handler,
        retry_policy=RetryPolicy(max_attempts=3, initial_backoff_seconds=0.0),
    )
    result = analyze(payload, provider=provider, config=config)
    assert result["finding"]
    assert attempts == 3


def test_timeout_raises_after_bounded_retries(config: AIConfig, payload: dict) -> None:
    attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        raise httpx.ReadTimeout("simulated slow provider")

    provider = make_openai_provider(
        config,
        handler,
        retry_policy=RetryPolicy(max_attempts=2, initial_backoff_seconds=0.0),
    )
    with pytest.raises(AIProviderTimeoutError):
        analyze(payload, provider=provider, config=config)
    assert attempts == 2


def test_non_retryable_provider_error_is_not_retried(
    config: AIConfig, payload: dict
) -> None:
    attempts = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        return openai_reply("", status=401)

    provider = make_openai_provider(
        config,
        handler,
        retry_policy=RetryPolicy(max_attempts=3, initial_backoff_seconds=0.0),
    )
    with pytest.raises(AIProviderError):
        analyze(payload, provider=provider, config=config)
    assert attempts == 1


def test_missing_provider_configuration_raises_and_does_not_fabricate(
    payload: dict,
) -> None:
    with pytest.raises(AIConfigurationError):
        analyze(payload)
    with pytest.raises(AIConfigurationError):
        remediate(payload)


def test_cost_accounting_uses_measured_tokens(config: AIConfig, payload: dict) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return openai_reply(advisory_json(), input_tokens=1000, output_tokens=500)

    result = analyze(
        payload, provider=make_openai_provider(config, handler), config=config
    )
    assert result["usage"]["cost_usd"] == pytest.approx(
        compute_cost_usd("gpt-4o-mini", 1000, 500)
    )
    assert result["usage"]["cost_usd"] > 0
    assert compute_cost_usd("unknown-model", 1000, 500) == 0.0
