"""Assets, verification challenges, authorization grants and scan policies."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import ForeignKey, Index, Integer, String, Text, text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import (
    Base,
    OrganizationOwnedMixin,
    SoftDeleteMixin,
    TimestampMixin,
    UUIDPrimaryKeyMixin,
)
from app.models.enums import VerificationStatus


class Asset(UUIDPrimaryKeyMixin, TimestampMixin, SoftDeleteMixin, OrganizationOwnedMixin, Base):
    __tablename__ = "assets"
    __table_args__ = (
        Index(
            "uq_assets_active_target",
            "organization_id",
            "type",
            "value",
            unique=True,
            postgresql_where=text("deleted_at IS NULL"),
        ),
        Index("ix_assets_org_type", "organization_id", "type"),
        Index("ix_assets_verification_status", "organization_id", "verification_status"),
    )

    type: Mapped[str] = mapped_column(String(16), nullable=False)
    value: Mapped[str] = mapped_column(String(435), nullable=False)
    display_value: Mapped[str] = mapped_column(String(435), nullable=False)
    labels: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict, server_default="{}")
    verification_status: Mapped[str] = mapped_column(
        String(24), nullable=False, default=VerificationStatus.PENDING.value, index=True
    )


class AssetVerification(UUIDPrimaryKeyMixin, TimestampMixin, OrganizationOwnedMixin, Base):
    __tablename__ = "assets_verifications"
    __table_args__ = (
        Index("ix_assets_verifications_asset", "asset_id", "created_at"),
        Index("ix_assets_verifications_token", "token_hash"),
    )

    asset_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
    )
    method: Mapped[str] = mapped_column(String(32), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    challenge_target: Mapped[str] = mapped_column(Text, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(nullable=False)
    verified_at: Mapped[datetime | None] = mapped_column(nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(nullable=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default=VerificationStatus.PENDING.value)
    evidence: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict, server_default="{}")
    verified_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )


class AuthorizationGrant(UUIDPrimaryKeyMixin, TimestampMixin, OrganizationOwnedMixin, Base):
    __tablename__ = "authorization_grants"
    __table_args__ = (
        Index("ix_authorization_grants_asset", "asset_id", "expires_at"),
        Index("ix_authorization_grants_active", "organization_id", "revoked_at", "expires_at"),
    )

    asset_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
    )
    verification_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("assets_verifications.id", ondelete="SET NULL"), nullable=True
    )
    scope: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list, server_default="[]")
    issued_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    expires_at: Mapped[datetime] = mapped_column(nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(nullable=True)


class ScanPolicy(UUIDPrimaryKeyMixin, TimestampMixin, OrganizationOwnedMixin, Base):
    __tablename__ = "scan_policies"

    allowed_modules: Mapped[list[str]] = mapped_column(JSONB, nullable=False, default=list, server_default="[]")
    max_scans_per_day: Mapped[int] = mapped_column(Integer, nullable=False, default=10, server_default="10")
    max_concurrent_scans: Mapped[int] = mapped_column(Integer, nullable=False, default=2, server_default="2")
    max_duration_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=900, server_default="900")
    limits: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, default=dict, server_default="{}")
    updated_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
