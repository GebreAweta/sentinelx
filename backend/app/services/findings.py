"""Vulnerability lifecycle and scan-result ingestion/deduplication."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session

from app.errors import ValidationError
from app.models.enums import AuditAction, FindingConfidence, Severity, VulnerabilityStatus
from app.repositories.findings import VulnerabilityRepository
from app.repositories.scans import ScanRepository
from app.schemas.vulnerability import VulnerabilityOut, VulnerabilityUpdate
from app.security.audit import append_audit_log
from app.security.context import AuthContext

_ALLOWED_STATUSES = {item.value for item in VulnerabilityStatus}


class VulnerabilityService:
    def __init__(self, session: Session, ctx: AuthContext) -> None:
        self.session = session
        self.ctx = ctx
        self.vulnerabilities = VulnerabilityRepository(session, ctx.organization_id)

    def list(
        self,
        *,
        page: int,
        page_size: int,
        severity: str | None = None,
        status: str | None = None,
        asset_id: uuid.UUID | None = None,
        scan_id: uuid.UUID | None = None,
    ) -> tuple[list[VulnerabilityOut], int]:
        if severity and severity.upper() not in {item.value for item in Severity}:
            raise ValidationError("Invalid severity filter")
        if status and status.upper() not in _ALLOWED_STATUSES:
            raise ValidationError("Invalid status filter")
        rows, total = self.vulnerabilities.list(
            offset=(page - 1) * page_size,
            limit=page_size,
            severity=severity,
            status=status,
            asset_id=asset_id,
            scan_id=scan_id,
        )
        return [VulnerabilityOut.model_validate(row) for row in rows], total

    def get(self, finding_id: uuid.UUID) -> VulnerabilityOut:
        return VulnerabilityOut.model_validate(self.vulnerabilities.get(finding_id))

    def update(self, finding_id: uuid.UUID, request: VulnerabilityUpdate) -> VulnerabilityOut:
        vulnerability = self.vulnerabilities.get(finding_id)
        vulnerability.status = request.status.value
        self.vulnerabilities.add_remediation(
            vulnerability_id=finding_id,
            status=request.status.value,
            actor_id=self.ctx.user_id,
            note=request.note,
        )
        self.session.flush()
        append_audit_log(
            self.session,
            action=AuditAction.VULNERABILITY_UPDATED.value,
            organization_id=self.ctx.organization_id,
            actor_id=self.ctx.user_id,
            target_type="vulnerability",
            target_id=str(finding_id),
            details={"status": request.status.value},
        )
        return VulnerabilityOut.model_validate(vulnerability)


class VulnerabilityIngestionService:
    """Used by Celery workers; all writes stay tenant-scoped under RLS."""

    def __init__(self, session: Session, organization_id: uuid.UUID) -> None:
        self.session = session
        self.organization_id = organization_id
        self.vulnerabilities = VulnerabilityRepository(session, organization_id)
        self.scans = ScanRepository(session, organization_id)

    def ingest_finding(self, *, scan_id: uuid.UUID, asset_id: uuid.UUID, finding: dict[str, Any]) -> bool:
        rule_id = str(finding.get("rule_id") or "").strip()
        if not rule_id or len(rule_id) > 96:
            return False
        severity = str(finding.get("severity") or "INFORMATIONAL").upper()
        if severity not in {item.value for item in Severity}:
            severity = Severity.INFORMATIONAL.value
        confidence = str(finding.get("confidence") or FindingConfidence.CONFIRMED.value)
        if confidence not in {item.value for item in FindingConfidence}:
            confidence = FindingConfidence.POTENTIAL.value
        cvss_raw = finding.get("cvss")
        try:
            cvss = float(cvss_raw) if cvss_raw is not None else None
        except (TypeError, ValueError):
            cvss = None
        evidence = finding.get("evidence") or {}
        if not isinstance(evidence, dict):
            evidence = {"raw": str(evidence)[:1000]}
        vulnerability, created = self.vulnerabilities.get_or_create(
            asset_id=asset_id,
            rule_id=rule_id,
            title=str(finding.get("title") or rule_id)[:300],
            description=str(finding.get("description") or "")[:4000],
            severity=severity,
            confidence=confidence,
            cvss=cvss,
            cwe=(str(finding["cwe"])[:32] if finding.get("cwe") else None),
            evidence=evidence,
            recommendation=str(finding.get("recommendation") or "")[:4000],
            seen_at=datetime.now(tz=UTC),
        )
        self.vulnerabilities.add_occurrence(vulnerability.id, scan_id, datetime.now(tz=UTC))
        return created
