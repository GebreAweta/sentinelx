"""Validate and repair untrusted provider output into the strict contract."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any
from uuid import UUID

from ..errors import AIValidationError
from ..safety import parse_json_object, sanitize_output_text
from .output import AnalysisResult, Confidence, ProviderName, Usage

_TEXT_FIELDS = ("finding", "risk", "recommendation")
_ALLOWED_FIELDS = frozenset(
    {"finding", "risk", "recommendation", "implementation", "confidence", "confirmed"}
)
_ADVISORY_RE = re.compile(
    r"\b(?:recommend|recommended|consider|should|suggest|advisory|may|can|could)\b",
    re.IGNORECASE,
)
_CONFIRMED_RE = re.compile(r"\bconfirmed\b", re.IGNORECASE)
_INFERRED_RE = re.compile(
    r"\b(?:inferred|potential|possible|reported|unconfirmed|not\s+confirmed)\b",
    re.IGNORECASE,
)
_REDACTION_ONLY_RE = re.compile(r"^\[redacted[^\]]*\]$", re.IGNORECASE)


@dataclass(frozen=True)
class OutputContext:
    """Trusted values that provider output is never allowed to override."""

    analysis_id: UUID
    provider: ProviderName
    model: str
    usage: Usage
    expected_confirmed: bool | None = None


def _as_text(value: Any, field: str, *, max_length: int) -> str:
    text = sanitize_output_text(value, max_length=max_length)
    if not text or _REDACTION_ONLY_RE.fullmatch(text):
        raise AIValidationError(f"AI output field '{field}' is missing or unsafe.")
    return text


def _as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in {"true", "yes", "confirmed", "1"}
    return bool(value)


def _as_confidence(value: Any) -> Confidence:
    """Normalize confidence conservatively; invalid values become 'low'."""
    text = str(value or "").strip().lower()
    if text in {"high", "medium", "low"}:
        return text  # type: ignore[return-value]
    return "low"


def _as_implementation(value: Any) -> list[str]:
    if isinstance(value, str):
        candidates = [line for line in value.splitlines() if line.strip()]
    elif isinstance(value, (list, tuple)):
        candidates = [item for item in value if item is not None]
    else:
        return []
    result: list[str] = []
    for candidate in candidates[:10]:
        text = sanitize_output_text(candidate, max_length=2000)
        if text and not _REDACTION_ONLY_RE.fullmatch(text):
            result.append(text)
    return result


def _apply_confirmed_wording(
    finding: str, risk: str, *, confirmed: bool
) -> tuple[str, str]:
    """Ensure readers can distinguish observations from inferences."""
    if confirmed:
        if not _CONFIRMED_RE.search(finding):
            finding = f"Confirmed finding: {finding}"
        if not re.search(r"\brisk\b", risk, re.IGNORECASE):
            risk = f"Risk assessment: {risk}"
    else:
        if not _INFERRED_RE.search(finding):
            finding = f"Reported finding (not independently confirmed): {finding}"
        if not _INFERRED_RE.search(risk):
            risk = f"Inferred risk (not confirmed): {risk}"
    return finding, risk


def normalize_provider_output(raw: str, context: OutputContext) -> AnalysisResult:
    """Repair/normalize a provider response and enforce the strict schema.

    Model-supplied ``analysis_id``, ``provider`` and ``usage`` values are
    discarded: those are always derived from trusted service-side state.
    """
    data = parse_json_object(raw)
    for key in list(data):
        if key not in _ALLOWED_FIELDS:
            data.pop(key)

    for field in _TEXT_FIELDS:
        if field not in data:
            raise AIValidationError(f"AI output is missing required field '{field}'.")
        data[field] = _as_text(data[field], field, max_length=8000)

    if "recommendation" in data and not _ADVISORY_RE.search(data["recommendation"]):
        data["recommendation"] = f"Consider: {data['recommendation']}"

    data["implementation"] = _as_implementation(data.get("implementation"))
    data["confidence"] = _as_confidence(data.get("confidence"))
    confirmed = _as_bool(data.get("confirmed"))
    if context.expected_confirmed is not None:
        confirmed = context.expected_confirmed
    data["confirmed"] = confirmed

    finding, risk = _apply_confirmed_wording(
        data["finding"], data["risk"], confirmed=confirmed
    )
    data["finding"] = finding
    data["risk"] = risk

    # Trusted fields always win, even if the model tried to spoof them.
    data["analysis_id"] = context.analysis_id
    data["provider"] = context.provider
    data["usage"] = context.usage

    return AnalysisResult.model_validate(data)
