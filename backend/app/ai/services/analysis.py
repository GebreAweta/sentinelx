"""Public service functions: ``analyze`` and ``remediate``.

No database, scan-control, policy, secret, or other backend imports are used.
The only side effects are an outbound provider request, token accounting, and a
bounded in-memory cache.
"""

from __future__ import annotations

from typing import Any
from uuid import uuid4

from ..config import AIConfig
from ..evaluators import evaluate_analysis, require_valid_report
from ..errors import AIValidationError
from ..prompts import PromptPair, build_analyze_prompts, build_remediate_prompts
from ..providers import CompletionRequest, Provider, build_provider
from ..pricing import compute_cost_usd
from ..schemas import AnalysisResult, OutputContext, Usage, normalize_provider_output
from .cache import _CACHE, cache_key


def _expected_confirmed(payload: dict[str, Any]) -> bool | None:
    """Derive the confirmed flag from scanner confidence, never from the model."""
    stack: list[Any] = [payload]
    while stack:
        value = stack.pop()
        if isinstance(value, dict):
            for key, item in value.items():
                if key == "confidence" and isinstance(item, str):
                    normalized = item.strip().lower()
                    if normalized == "confirmed":
                        return True
                    if normalized == "potential":
                        return False
                stack.append(item)
        elif isinstance(value, (list, tuple)):
            stack.extend(value)
    return None


def _run(
    payload: dict[str, Any],
    pair: PromptPair,
    provider: Provider | None,
    config: AIConfig,
) -> dict[str, Any]:
    """Execute one advisory request with caching and strict output validation."""
    if not isinstance(payload, dict):
        raise AIValidationError("AI payload must be a JSON object.")

    provider_name = str(getattr(provider, "name", config.provider))
    model = (getattr(provider, "model", None) or config.model or "unknown").strip()
    key = cache_key(
        prompt_version=pair.version,
        model=model,
        payload=payload,
        operation=pair.operation,
        provider_name=provider_name,
        mode=pair.mode,
    )
    cached = _CACHE.get(key)
    if cached is not None:
        return cached

    owns_provider = provider is None
    if provider is None:
        provider = build_provider(config)

    try:
        response = provider.complete(
            CompletionRequest(
                system=pair.system,
                user=pair.user,
                max_tokens=config.max_tokens,
                timeout_seconds=config.timeout_seconds,
            )
        )
        input_tokens = max(0, int(response.input_tokens))
        output_tokens = max(0, int(response.output_tokens))
        usage = Usage(
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            cost_usd=compute_cost_usd(
                response.model or model, input_tokens, output_tokens
            ),
        )
        context = OutputContext(
            analysis_id=uuid4(),
            provider=provider_name,  # type: ignore[arg-type]
            model=response.model or model,
            usage=usage,
            expected_confirmed=_expected_confirmed(payload),
        )
        result: AnalysisResult = normalize_provider_output(response.text, context)
        report = evaluate_analysis(result, payload)
        require_valid_report(report)
        if report.score < 0.75:
            result.confidence = "low"
        output = result.model_dump(mode="json")
        _CACHE.set(key, output)
        return output
    finally:
        if owns_provider:
            provider.close()


def analyze(
    payload: dict[str, Any],
    *,
    mode: str = "explain",
    provider: Provider | None = None,
    config: AIConfig | None = None,
) -> dict[str, Any]:
    """Return advisory analysis for a scanner finding.

    Supported modes: ``explain``, ``summarize``, ``prioritize``, ``compare``.
    """
    cfg = config or AIConfig.from_env()
    pair = build_analyze_prompts(payload, mode)
    return _run(payload, pair, provider, cfg)


def remediate(
    payload: dict[str, Any],
    *,
    provider: Provider | None = None,
    config: AIConfig | None = None,
) -> dict[str, Any]:
    """Return advisory remediation guidance for a scanner finding."""
    cfg = config or AIConfig.from_env()
    pair = build_remediate_prompts(payload)
    return _run(payload, pair, provider, cfg)
