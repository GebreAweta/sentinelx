"""Schema and basic-quality evaluation of advisory output."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Any

from ..errors import AIValidationError
from ..schemas import AnalysisResult
from ..safety import detect_prompt_injection, is_internal_host

_ADVISORY_RE = re.compile(
    r"\b(?:recommend|consider|should|suggest|advisory|may|can|could)\b",
    re.IGNORECASE,
)
_INFERRED_RE = re.compile(
    r"\b(?:inferred|potential|possible|reported|unconfirmed|not\s+confirmed)\b",
    re.IGNORECASE,
)
_URL_RE = re.compile(r"https?://[^\s<>\"'`]+", re.IGNORECASE)


@dataclass(frozen=True)
class EvaluationReport:
    """Result of an evaluator; ``issues`` uses stable machine-readable codes."""

    valid: bool
    issues: tuple[str, ...]
    score: float

    @property
    def passed(self) -> bool:
        return self.valid


def evaluate_schema(result: AnalysisResult) -> EvaluationReport:
    """Re-validate the normalized result against the shared contract."""
    issues: list[str] = []
    raw = result.model_dump(mode="json")
    if not str(raw.get("finding", "")).strip():
        issues.append("empty_finding")
    try:
        revalidated = AnalysisResult.model_validate(raw)
    except (ValueError, TypeError):
        return EvaluationReport(False, tuple(dict.fromkeys(issues + ["schema_invalid"])), 0.0)
    if not revalidated.finding.strip():
        issues.append("empty_finding")
    usage = revalidated.usage
    if any(
        not math.isfinite(value) or value < 0
        for value in (usage.input_tokens, usage.output_tokens, usage.cost_usd)
    ):
        issues.append("invalid_usage")
    if len(revalidated.implementation) > 10:
        issues.append("too_many_implementation_items")
    return EvaluationReport(not issues, tuple(issues), 1.0 if not issues else 0.5)


def evaluate_quality(result: AnalysisResult, payload: dict[str, Any] | None = None) -> EvaluationReport:
    """Check basic usefulness without ever executing or trusting content."""
    severe: list[str] = []
    minor: list[str] = []

    text_fields = (result.finding, result.risk, result.recommendation)
    for name, text in zip(("finding", "risk", "recommendation"), text_fields):
        if len(text.strip()) < 12:
            minor.append(f"{name}_too_short")
        if detect_prompt_injection(text):
            severe.append(f"{name}_injection")
        if any(
            marker in text.lower()
            for marker in ("tool_calls", "function_call", "<|", "sudo ", "rm -rf")
        ):
            severe.append(f"{name}_unsafe")

    for url in _URL_RE.findall(" ".join(text_fields + tuple(result.implementation))):
        host_match = re.match(r"https?://([^/\s]+)", url, re.IGNORECASE)
        if host_match and is_internal_host(host_match.group(1)):
            severe.append("internal_link")

    if not _ADVISORY_RE.search(result.recommendation):
        minor.append("recommendation_not_advisory")
    if result.confirmed and not re.search(r"confirmed", result.finding, re.IGNORECASE):
        minor.append("confirmed_wording_missing")
    if not result.confirmed and not _INFERRED_RE.search(result.finding + result.risk):
        minor.append("inferred_wording_missing")
    if payload and all(not text.strip() for text in text_fields):
        severe.append("empty_analysis")

    issues = tuple(severe + minor)
    score = max(0.0, 1.0 - 0.2 * len(issues))
    return EvaluationReport(not severe, issues, round(score, 3))


def evaluate_analysis(
    result: AnalysisResult, payload: dict[str, Any] | None = None
) -> EvaluationReport:
    """Combine schema and quality checks into one report."""
    schema = evaluate_schema(result)
    if not schema.valid:
        return schema
    quality = evaluate_quality(result, payload)
    return EvaluationReport(
        valid=schema.valid and quality.valid,
        issues=schema.issues + quality.issues,
        score=min(schema.score, quality.score),
    )


def require_valid_report(report: EvaluationReport) -> None:
    """Raise a safe validation error when an evaluator fails."""
    if not report.valid:
        raise AIValidationError(
            "AI output failed validation: " + ", ".join(report.issues[:3])
        )
