"""Vulnerability definitions, scan occurrences and remediation workflow."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import ForeignKey, Index, Numeric, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import (
    Base,
    OrganizationOwnedMixin,
    SoftDeleteMixin,
    TimestampMixin,
    UUIDPrimaryKeyMixin,
)
from app.models.enums import VulnerabilityStatus


class Vulnerability(UUIDPrimaryKeyMixin, TimestampMixin, SoftDeleteMixin, OrganizationOwnedMixin, Base):
    __tablename__ = "vulnerabilities"
    __table_args__ = (
        UniqueConstraint("organization_id", "dedup_hash", name="uq_vulnerabilities_dedup"),
        Index("ix_vulnerabilities_asset_severity", "asset_id", "severity"),
        Index("ix_vulnerabilities_status", "organization_id", "status"),
        Index("ix_vulnerabilities_rule", "rule_id"),
    )

    asset_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
    )
    rule_id: Mapped[str] = mapped_column(String(96), nullable=False)
    title: Mapped[str] = mapped_column(String(300), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    severity: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    confidence: Mapped[str] = mapped_column(String(24), nullable=False, default="confirmed")
    cvss: Mapped[float | None] = mapped_column(Numeric(3, 1), nullable=True)
    cwe: Mapped[str | None] = mapped_column(String(32), nullable=True)
    evidence: Mapped[dict[str, object]] = mapped_column(JSONB, nullable=False, default=dict, server_default="{}")
    recommendation: Mapped[str] = mapped_column(Text, nullable=False, default="")
    dedup_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, default=VulnerabilityStatus.NEW.value, index=True
    )
    first_seen: Mapped[datetime] = mapped_column(nullable=False)
    last_seen: Mapped[datetime] = mapped_column(nullable=False)


class VulnerabilityOccurrence(UUIDPrimaryKeyMixin, TimestampMixin, OrganizationOwnedMixin, Base):
    __tablename__ = "vulnerability_occurrences"
    __table_args__ = (
        UniqueConstraint("vulnerability_id", "scan_id", name="uq_vulnerability_occurrences_pair"),
        Index("ix_vulnerability_occurrences_scan", "scan_id"),
    )

    vulnerability_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=False
    )
    scan_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("scans.id", ondelete="CASCADE"), nullable=False
    )
    first_seen: Mapped[datetime] = mapped_column(nullable=False)
    last_seen: Mapped[datetime] = mapped_column(nullable=False)


class RemediationAction(UUIDPrimaryKeyMixin, TimestampMixin, OrganizationOwnedMixin, Base):
    __tablename__ = "remediation_actions"

    vulnerability_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("vulnerabilities.id", ondelete="CASCADE"), nullable=False, index=True
    )
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    assigned_to: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    note: Mapped[str] = mapped_column(Text, nullable=False, default="")
    actor_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
