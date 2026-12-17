"""Asset, verification challenge and authorization grant data access."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.assets import Asset, AssetVerification, AuthorizationGrant
from app.repositories.base import TenantRepository


class AssetRepository(TenantRepository):
    model = Asset

    def __init__(self, session: Session, organization_id: uuid.UUID) -> None:
        super().__init__(session, organization_id)

    def create(self, *, asset_type: str, value: str, display_value: str, labels: dict[str, str]) -> Asset:
        asset = Asset(
            organization_id=self.organization_id,
            type=asset_type,
            value=value,
            display_value=display_value,
            labels=labels,
        )
        self.session.add(asset)
        self.session.flush()
        return asset

    def list(self, *, offset: int, limit: int, asset_type: str | None = None) -> tuple[list[Asset], int]:
        base = self.select()
        if asset_type:
            base = base.where(Asset.type == asset_type)
        total = int(self.session.scalar(select(func.count()).select_from(base.subquery())) or 0)
        rows = list(self.session.scalars(base.order_by(Asset.created_at.desc()).offset(offset).limit(limit)).all())
        return rows, total

    def create_verification(
        self,
        *,
        asset_id: uuid.UUID,
        method: str,
        token_hash: str,
        challenge_target: str,
        expires_at: datetime,
    ) -> AssetVerification:
        verification = AssetVerification(
            organization_id=self.organization_id,
            asset_id=asset_id,
            method=method,
            token_hash=token_hash,
            challenge_target=challenge_target,
            expires_at=expires_at,
        )
        self.session.add(verification)
        self.session.flush()
        return verification

    def verifications(self, asset_id: uuid.UUID, *, limit: int = 20) -> list[AssetVerification]:
        return list(
            self.session.scalars(
                select(AssetVerification)
                .where(
                    AssetVerification.organization_id == self.organization_id,
                    AssetVerification.asset_id == asset_id,
                )
                .order_by(AssetVerification.created_at.desc())
                .limit(limit)
            ).all()
        )

    def latest_verification(self, asset_id: uuid.UUID) -> AssetVerification | None:
        return self.session.execute(
            select(AssetVerification)
            .where(
                AssetVerification.organization_id == self.organization_id,
                AssetVerification.asset_id == asset_id,
            )
            .order_by(AssetVerification.created_at.desc())
        ).scalars().first()

    def active_grant(self, asset_id: uuid.UUID) -> AuthorizationGrant | None:
        now = datetime.now(tz=UTC)
        return self.session.execute(
            select(AuthorizationGrant)
            .where(
                AuthorizationGrant.organization_id == self.organization_id,
                AuthorizationGrant.asset_id == asset_id,
                AuthorizationGrant.revoked_at.is_(None),
                AuthorizationGrant.expires_at > now,
            )
            .order_by(AuthorizationGrant.created_at.desc())
        ).scalars().first()

    def create_grant(
        self,
        *,
        asset_id: uuid.UUID,
        verification_id: uuid.UUID,
        scope: list[str],
        issued_by: uuid.UUID,
        expires_at: datetime,
    ) -> AuthorizationGrant:
        grant = AuthorizationGrant(
            organization_id=self.organization_id,
            asset_id=asset_id,
            verification_id=verification_id,
            scope=scope,
            issued_by=issued_by,
            expires_at=expires_at,
        )
        self.session.add(grant)
        self.session.flush()
        return grant

    def revoke_grants(self, asset_id: uuid.UUID, *, reason: str | None = None) -> int:
        now = datetime.now(tz=UTC)
        grants = list(
            self.session.scalars(
                select(AuthorizationGrant).where(
                    AuthorizationGrant.organization_id == self.organization_id,
                    AuthorizationGrant.asset_id == asset_id,
                    AuthorizationGrant.revoked_at.is_(None),
                )
            ).all()
        )
        for grant in grants:
            grant.revoked_at = now
        self.session.flush()
        return len(grants)
