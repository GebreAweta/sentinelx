"""Thin adapter around the AI agent's service; all AI logic lives in app.ai."""

from __future__ import annotations

import importlib
import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.errors import AIUnavailableError, AppError, NotFoundError
from app.models.ai import AIAnalysisRecord
from app.models.enums import AuditAction
from app.schemas.ai import AIAdviceOut, AIAnalyzeRequest, AIRemediationRequest
from app.security.audit import append_audit_log
from app.security.context import AuthContext


def _ai_module() -> Any:
    try:
        return importlib.import_module("app.ai.services")
    except ImportError as exc:
        raise AIUnavailableError("AI provider is not configured") from exc


def _configuration_error_class(module: Any) -> type[Exception]:
    error = getattr(module, "AIConfigurationError", None)
    if isinstance(error, type) and issubclass(error, Exception):
        return error
    return type("AIConfigurationError", (Exception,), {})


class AIService:
    def __init__(self, session: Session, ctx: AuthContext) -> None:
        self.session = session
        self.ctx = ctx

    def _call(self, function_name: str, payload: dict[str, Any]) -> dict[str, Any]:
        module = _ai_module()
        function = getattr(module, function_name, None)
        if not callable(function):
            raise AIUnavailableError("AI provider is not configured")
        try:
            result = function(payload)
        except Exception as exc:
            config_error = _configuration_error_class(module)
            if isinstance(exc, config_error) or type(exc).__name__ == "AIConfigurationError":
                raise AIUnavailableError("AI provider is not configured") from exc
            raise AppError("AI provider request failed", code="AI_PROVIDER_ERROR", status_code=502) from exc
        if not isinstance(result, dict):
            raise AppError("AI provider returned an invalid response", code="AI_INVALID_RESPONSE", status_code=502)
        return result

    def _record(self, result: dict[str, Any], *, mode: str, finding_id: uuid.UUID | None, scan_id: uuid.UUID | None) -> AIAdviceOut:
        usage = result.get("usage") if isinstance(result.get("usage"), dict) else {}
        record = AIAnalysisRecord(
            organization_id=self.ctx.organization_id,
            finding_id=finding_id,
            scan_id=scan_id,
            mode=mode,
            provider=str(result.get("provider") or "none"),
            model=str(result.get("model") or ""),
            input_tokens=int(usage.get("input_tokens", 0) or 0),
            output_tokens=int(usage.get("output_tokens", 0) or 0),
            cost_usd=usage.get("cost_usd", 0) or 0,
            response=result,
            requested_by=self.ctx.user_id,
        )
        self.session.add(record)
        self.session.flush()
        append_audit_log(
            self.session,
            action=AuditAction.AI_ANALYSIS_REQUESTED.value,
            organization_id=self.ctx.organization_id,
            actor_id=self.ctx.user_id,
            target_type="ai_analysis",
            target_id=str(record.id),
            details={"mode": mode, "provider": record.provider},
        )
        return AIAdviceOut(
            analysis_id=str(result.get("analysis_id") or record.id),
            finding=str(result.get("finding") or ""),
            risk=str(result.get("risk") or ""),
            recommendation=str(result.get("recommendation") or ""),
            implementation=[str(item) for item in (result.get("implementation") or [])],
            confidence=str(result.get("confidence") or "low"),
            confirmed=bool(result.get("confirmed", False)),
            usage=usage,
            provider=record.provider,
        )

    def _finding_payload(self, finding_id: uuid.UUID) -> dict[str, Any]:
        from app.models.findings import Vulnerability

        finding = self.session.execute(
            select(Vulnerability).where(
                Vulnerability.id == finding_id,
                Vulnerability.organization_id == self.ctx.organization_id,
                Vulnerability.deleted_at.is_(None),
            )
        ).scalar_one_or_none()
        if finding is None:
            raise NotFoundError("Finding not found")
        return {
            "finding_id": str(finding.id),
            "rule_id": finding.rule_id,
            "title": finding.title,
            "description": finding.description,
            "severity": finding.severity,
            "cvss": float(finding.cvss) if finding.cvss is not None else None,
            "cwe": finding.cwe,
            "evidence": finding.evidence,
            "recommendation": finding.recommendation,
            "organization_id": str(self.ctx.organization_id),
        }

    def analyze(self, request: AIAnalyzeRequest) -> AIAdviceOut:
        if request.finding_id is not None:
            payload = self._finding_payload(request.finding_id)
            payload["mode"] = request.mode
            result = self._call("analyze", payload)
            return self._record(result, mode=request.mode, finding_id=request.finding_id, scan_id=None)
        from app.models.scans import Scan

        scan = self.session.execute(
            select(Scan).where(
                Scan.id == request.scan_id,
                Scan.organization_id == self.ctx.organization_id,
                Scan.deleted_at.is_(None),
            )
        ).scalar_one_or_none()
        if scan is None:
            raise NotFoundError("Scan not found")
        payload = {
            "scan_id": str(scan.id),
            "status": scan.status,
            "modules": scan.requested_modules,
            "organization_id": str(self.ctx.organization_id),
            "mode": request.mode,
        }
        result = self._call("analyze", payload)
        return self._record(result, mode=request.mode, finding_id=None, scan_id=scan.id)

    def remediate(self, request: AIRemediationRequest) -> AIAdviceOut:
        payload = self._finding_payload(request.finding_id)
        result = self._call("remediate", payload)
        return self._record(result, mode="remediation", finding_id=request.finding_id, scan_id=None)
