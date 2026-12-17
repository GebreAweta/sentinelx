"""Finding and result schema enforcement (docs/INTERNAL_CONTRACTS.md)."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from scanner.errors import ContractError

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL")
CONFIDENCES = ("confirmed", "potential")
MODULE_STATUSES = ("ok", "skipped", "error")
RESULT_STATUSES = ("completed", "failed", "cancelled")
_RULE_RE = re.compile(r"^[A-Z][A-Z0-9_]{2,63}$")
_CWE_RE = re.compile(r"^CWE-\d{1,6}$")

SEVERITY_WEIGHTS = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 3,
    "INFORMATIONAL": 0,
}


def contract_error(message: str) -> ContractError:
    return ContractError(message)


@dataclass(frozen=True)
class FindingBuilder:
    """Creates only schema-valid findings for a single module."""

    module: str

    def __call__(
        self,
        rule_id: str,
        title: str,
        description: str,
        severity: str,
        confidence: str,
        evidence: Mapping[str, Any],
        recommendation: str,
        *,
        cvss: float | None = None,
        cwe: str | None = None,
    ) -> dict[str, Any]:
        return make_finding(
            rule_id=rule_id,
            title=title,
            description=description,
            severity=severity,
            confidence=confidence,
            evidence=evidence,
            recommendation=recommendation,
            cvss=cvss,
            cwe=cwe,
        )


def make_finding(
    *,
    rule_id: str,
    title: str,
    description: str,
    severity: str,
    confidence: str,
    evidence: Mapping[str, Any],
    recommendation: str,
    cvss: float | None = None,
    cwe: str | None = None,
) -> dict[str, Any]:
    if not isinstance(rule_id, str) or not _RULE_RE.fullmatch(rule_id):
        raise contract_error("Invalid finding rule_id")
    if severity not in SEVERITIES:
        raise contract_error("Invalid finding severity")
    if confidence not in CONFIDENCES:
        raise contract_error("Invalid finding confidence")
    for field_name in ("title", "description", "recommendation"):
        value = locals()[field_name]
        if not isinstance(value, str) or not value.strip():
            raise contract_error(f"Invalid finding {field_name}")
    if not isinstance(evidence, Mapping):
        raise contract_error("Invalid finding evidence")
    try:
        json.dumps(dict(evidence))
    except (TypeError, ValueError) as exc:
        raise contract_error("Finding evidence is not JSON-serializable") from exc
    if cvss is not None:
        if isinstance(cvss, bool) or not isinstance(cvss, (int, float)) or not 0 <= float(cvss) <= 10:
            raise contract_error("Invalid finding cvss")
        cvss = float(cvss)
    if cwe is not None and (not isinstance(cwe, str) or not _CWE_RE.fullmatch(cwe)):
        raise contract_error("Invalid finding cwe")
    return {
        "rule_id": rule_id,
        "title": title.strip()[:200],
        "description": description.strip()[:2000],
        "severity": severity,
        "confidence": confidence,
        "cvss": cvss,
        "cwe": cwe,
        "evidence": dict(evidence),
        "recommendation": recommendation.strip()[:2000],
    }


def normalize_findings(raw: Any) -> list[dict[str, Any]]:
    if raw is None:
        return []
    if not isinstance(raw, (list, tuple)):
        raise contract_error("findings must be a list")
    result: list[dict[str, Any]] = []
    for item in raw:
        if not isinstance(item, Mapping):
            raise contract_error("Invalid finding")
        result.append(
            make_finding(
                rule_id=item.get("rule_id", ""),
                title=item.get("title", ""),
                description=item.get("description", ""),
                severity=item.get("severity", ""),
                confidence=item.get("confidence", ""),
                evidence=item.get("evidence", {}),
                recommendation=item.get("recommendation", ""),
                cvss=item.get("cvss"),
                cwe=item.get("cwe"),
            )
        )
    return result


def _is_iso(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        datetime.fromisoformat(value)
        return True
    except ValueError:
        return False


def validate_result(result: Any) -> None:
    """Fail loudly when a result does not match the authoritative contract."""
    if not isinstance(result, Mapping):
        raise contract_error("Result must be a JSON object")
    for key in (
        "job_id",
        "scan_id",
        "status",
        "started_at",
        "finished_at",
        "module_results",
        "errors",
        "metrics",
    ):
        if key not in result:
            raise contract_error(f"Result is missing {key}")
    if result["status"] not in RESULT_STATUSES:
        raise contract_error("Invalid result status")
    if not _is_iso(result["started_at"]) or not _is_iso(result["finished_at"]):
        raise contract_error("Invalid result timestamps")
    if not isinstance(result["module_results"], list) or not isinstance(result["errors"], list):
        raise contract_error("Invalid result collections")
    metrics = result["metrics"]
    if not isinstance(metrics, Mapping):
        raise contract_error("Invalid result metrics")
    for key in ("requests", "bytes"):
        value = metrics.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise contract_error("Invalid result metrics")
    for module_result in result["module_results"]:
        if not isinstance(module_result, Mapping):
            raise contract_error("Invalid module result")
        if module_result.get("status") not in MODULE_STATUSES:
            raise contract_error("Invalid module status")
        if not isinstance(module_result.get("module"), str) or not isinstance(module_result.get("data"), dict):
            raise contract_error("Invalid module result fields")
        normalize_findings(module_result.get("findings", []))
