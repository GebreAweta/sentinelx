"""Vulnerability deduplication, occurrences and lifecycle data access."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.enums import VulnerabilityStatus
from app.models.findings import RemediationAction, Vulnerability, VulnerabilityOccurrence
from app.repositories.base import TenantRepository


class VulnerabilityRepository(TenantRepository):
    model = Vulnerability

    def __init__(self, session: Session, organization_id: uuid.UUID) -> None:
        super().__init__(session, organization_id)

    @staticmethod
    def dedup_hash(organization_id: uuid.UUID, asset_id: uuid.UUID, rule_id: str, evidence: dict[str, Any]) -> str:
        canonical = json.dumps(evidence, sort_keys=True, separators=(",", ":"), default=str)
        raw = f"{organization_id}|{asset_id}|{rule_id}|{canonical}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def get_or_create(
        self,
        *,
        asset_id: uuid.UUID,
        rule_id: str,
        title: str,
        description: str,
        severity: str,
        confidence: str,
        cvss: float | None,
        cwe: str | None,
        evidence: dict[str, Any],
        recommendation: str,
        seen_at: datetime | None = None,
    ) -> tuple[Vulnerability, bool]:
        seen_at = seen_at or datetime.now(tz=UTC)
        digest = self.dedup_hash(self.organization_id, asset_id, rule_id, evidence)
        existing = self.session.execute(
            select(Vulnerability).where(
                Vulnerability.organization_id == self.organization_id,
                Vulnerability.dedup_hash == digest,
            )
        ).scalar_one_or_none()
        if existing is not None:
            existing.last_seen = seen_at
            self.session.flush()
            return existing, False
        vulnerability = Vulnerability(
            organization_id=self.organization_id,
            asset_id=asset_id,
            rule_id=rule_id,
            title=title,
            description=description,
            severity=severity,
            confidence=confidence,
            cvss=cvss,
            cwe=cwe,
            evidence=evidence,
            recommendation=recommendation,
            dedup_hash=digest,
            status=VulnerabilityStatus.NEW.value,
            first_seen=seen_at,
            last_seen=seen_at,
        )
        self.session.add(vulnerability)
        self.session.flush()
        return vulnerability, True

    def add_occurrence(self, vulnerability_id: uuid.UUID, scan_id: uuid.UUID, seen_at: datetime) -> None:
        existing = self.session.execute(
            select(VulnerabilityOccurrence).where(
                VulnerabilityOccurrence.organization_id == self.organization_id,
                VulnerabilityOccurrence.vulnerability_id == vulnerability_id,
                VulnerabilityOccurrence.scan_id == scan_id,
            )
        ).scalar_one_or_none()
        if existing is None:
            self.session.add(
                VulnerabilityOccurrence(
                    organization_id=self.organization_id,
                    vulnerability_id=vulnerability_id,
                    scan_id=scan_id,
                    first_seen=seen_at,
                    last_seen=seen_at,
                )
            )
        else:
            existing.last_seen = seen_at
        self.session.flush()

    def list(
        self,
        *,
        offset: int,
        limit: int,
        severity: str | None = None,
        status: str | None = None,
        asset_id: uuid.UUID | None = None,
        scan_id: uuid.UUID | None = None,
    ) -> tuple[list[Vulnerability], int]:
        base = self.select()
        if severity:
            base = base.where(func.upper(Vulnerability.severity) == severity.upper())
        if status:
            base = base.where(func.upper(Vulnerability.status) == status.upper())
        if asset_id:
            base = base.where(Vulnerability.asset_id == asset_id)
        if scan_id:
            base = base.where(
                Vulnerability.id.in_(
                    select(VulnerabilityOccurrence.vulnerability_id).where(
                        VulnerabilityOccurrence.organization_id == self.organization_id,
                        VulnerabilityOccurrence.scan_id == scan_id,
                    )
                )
            )
        total = int(self.session.scalar(select(func.count()).select_from(base.subquery())) or 0)
        rows = list(
            self.session.scalars(base.order_by(Vulnerability.created_at.desc()).offset(offset).limit(limit)).all()
        )
        return rows, total

    def add_remediation(
        self,
        *,
        vulnerability_id: uuid.UUID,
        status: str,
        actor_id: uuid.UUID,
        note: str | None,
    ) -> RemediationAction:
        action = RemediationAction(
            organization_id=self.organization_id,
            vulnerability_id=vulnerability_id,
            status=status,
            actor_id=actor_id,
            note=note or "",
        )
        self.session.add(action)
        self.session.flush()
        return action
