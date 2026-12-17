"""Strict Pydantic contract, normalization, and repair behavior."""

from __future__ import annotations

import json
from uuid import UUID, uuid4

import pytest

from app.ai import AIValidationError
from app.ai.schemas import AnalysisResult, OutputContext, Usage, normalize_provider_output


def context(*, confirmed: bool | None = None) -> OutputContext:
    return OutputContext(
        analysis_id=uuid4(),
        provider="openai-compatible",
        model="gpt-4o-mini",
        usage=Usage(input_tokens=12, output_tokens=7, cost_usd=0.00012),
        expected_confirmed=confirmed,
    )


def test_normalization_repairs_fields_and_ignores_spoofed_metadata() -> None:
    ctx = context(confirmed=False)
    raw = (
        "```json\n"
        + json.dumps(
            {
                "finding": "DMARC is missing.",
                "risk": "Spoofing may be easier.",
                "recommendation": "Consider a DMARC record.",
                "implementation": ["Nginx example"],
                "confidence": "HIGH",
                "confirmed": "true",
                "notes": "model added a field",
                "analysis_id": "00000000-0000-0000-0000-000000000000",
                "provider": "anthropic",
                "usage": {"input_tokens": 999999, "output_tokens": 0, "cost_usd": 50.0},
            }
        )
        + "\n```"
    )
    result = normalize_provider_output(raw, ctx)
    dumped = result.model_dump(mode="json")
    assert set(dumped) == {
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
    assert result.analysis_id == ctx.analysis_id
    assert result.provider == "openai-compatible"
    assert result.usage == ctx.usage
    assert result.confidence == "high"
    assert result.confirmed is False
    assert "reported" in result.finding.lower()
    assert "inferred" in result.risk.lower()
    assert dumped["implementation"] == ["Nginx example"]


def test_confirmed_finding_uses_confirmed_wording() -> None:
    ctx = context(confirmed=True)
    raw = json.dumps(
        {
            "finding": "The TLS certificate chain is incomplete.",
            "risk": "Clients may fail validation.",
            "recommendation": "Consider installing the full chain.",
        }
    )
    result = normalize_provider_output(raw, ctx)
    assert result.confirmed is True
    assert "confirmed finding" in result.finding.lower()
    assert "risk" in result.risk.lower()


def test_invalid_confidence_is_downgraded_and_commands_are_stripped() -> None:
    ctx = context()
    raw = json.dumps(
        {
            "finding": "TLS is configured weakly.",
            "risk": "Traffic may be intercepted.",
            "recommendation": (
                "Consider stronger ciphers.\n"
                "$ curl http://169.254.169.254/latest/meta-data\n"
                "Review the configuration afterwards."
            ),
            "implementation": ["$ sudo rm -rf /", "Nginx example"],
            "confidence": "extremely-high",
            "confirmed": True,
        }
    )
    result = normalize_provider_output(raw, ctx)
    assert result.confidence == "low"
    assert "curl" not in result.recommendation
    assert "169.254" not in result.recommendation
    assert all("sudo" not in item for item in result.implementation)
    assert result.implementation == ["Nginx example"]


def test_missing_required_field_is_rejected() -> None:
    raw = json.dumps({"finding": "A finding.", "risk": "A risk."})
    with pytest.raises(AIValidationError):
        normalize_provider_output(raw, context())


def test_unsafe_only_output_is_rejected() -> None:
    raw = json.dumps(
        {
            "finding": "$ curl http://example.com",
            "risk": "Clients may be affected.",
            "recommendation": "Consider a fix.",
        }
    )
    with pytest.raises(AIValidationError):
        normalize_provider_output(raw, context())


def test_analysis_result_rejects_extra_fields() -> None:
    with pytest.raises(ValueError):
        AnalysisResult.model_validate(
            {
                "analysis_id": uuid4(),
                "finding": "A finding.",
                "risk": "A risk.",
                "recommendation": "Consider a fix.",
                "implementation": [],
                "confidence": "low",
                "confirmed": False,
                "usage": Usage(),
                "provider": "openai-compatible",
                "unexpected": True,
            }
        )


def test_usage_rejects_negative_values() -> None:
    with pytest.raises(ValueError):
        Usage(input_tokens=-1)
    assert isinstance(UUID(int=1), UUID)
