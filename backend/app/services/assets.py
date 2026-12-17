"""Asset lifecycle and ownership-verification orchestration."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import settings
from app.errors import ConflictError, ValidationError
from app.models.assets import Asset, AssetVerification, AuthorizationGrant
from app.models.enums import AssetType, AuditAction, VerificationMethod, VerificationStatus
from app.repositories.assets import AssetRepository
from app.repositories.billing import PlanRepository, SubscriptionRepository
from app.schemas.asset import (
    AssetCreate,
    AssetOut,
    AuthorizationGrantOut,
    VerificationIssuedOut,
    VerificationOut,
    VerificationRequest,
    VerificationStatusOut,
)
from app.security.audit import append_audit_log
from app.security.context import AuthContext
from app.security.refresh import hash_token
from app.services.permissions import require_admin_role
from app.services.verification import (
    check_dns_txt,
    check_http_well_known,
    display_target,
    generate_challenge,
    normalize_target,
)


class AssetService:
    def __init__(self, session: Session, ctx: AuthContext) -> None:
        self.session = session
        self.ctx = ctx
        self.assets = AssetRepository(session, ctx.organization_id)

    @staticmethod
    def _asset_out(asset: Asset) -> AssetOut:
        return AssetOut.model_validate(asset)

    @staticmethod
    def _verification_out(verification: AssetVerification) -> VerificationOut:
        return VerificationOut.model_validate(verification)

    @staticmethod
    def _verification_issued(
        verification: AssetVerification, token: str | None
    ) -> VerificationIssuedOut:
        payload = VerificationOut.model_validate(verification).model_dump()
        payload["challenge_token"] = token
        return VerificationIssuedOut.model_validate(payload)

    def create(self, request: AssetCreate) -> AssetOut:
        canonical = normalize_target(request.type.value, request.value)
        existing = self.session.execute(
            self.assets.select().where(
                Asset.organization_id == self.ctx.organization_id,
                Asset.type == request.type.value,
                Asset.value == canonical,
            )
        ).scalar_one_or_none()
        if existing is not None:
            raise ConflictError("Asset already exists", code="ASSET_EXISTS")
        subscription = SubscriptionRepository(self.session, self.ctx.organization_id).current()
        plans = PlanRepository(self.session)
        plan = plans.get_by_code(subscription.plan_code) if subscription else plans.get_by_code("free")
        max_assets = int((plan.limits or {}).get("max_assets", 0)) if plan else 0
        if max_assets:
            active_count = int(
                self.session.scalar(
                    select(func.count())
                    .select_from(Asset)
                    .where(
                        Asset.organization_id == self.ctx.organization_id,
                        Asset.deleted_at.is_(None),
                    )
                )
                or 0
            )
            if active_count >= max_assets:
                raise ConflictError("Plan asset limit reached", code="PLAN_LIMIT_EXCEEDED")
        asset = self.assets.create(
            asset_type=request.type.value,
            value=canonical,
            display_value=display_target(request.type.value, request.value),
            labels=request.labels,
        )
        append_audit_log(
            self.session,
            action=AuditAction.ASSET_CREATED.value,
            organization_id=self.ctx.organization_id,
            actor_id=self.ctx.user_id,
            target_type="asset",
            target_id=str(asset.id),
        )
        if subscription is not None:
            SubscriptionRepository(self.session, self.ctx.organization_id).record_usage(
                organization_id=self.ctx.organization_id,
                metric="assets",
                quantity=1,
                source_id=asset.id,
            )
        return self._asset_out(asset)

    def list(self, *, page: int, page_size: int, asset_type: str | None = None) -> tuple[list[AssetOut], int]:
        rows, total = self.assets.list(
            offset=(page - 1) * page_size, limit=page_size, asset_type=asset_type
        )
        return [self._asset_out(row) for row in rows], total

    def get(self, asset_id: uuid.UUID) -> AssetOut:
        return self._asset_out(self.assets.get(asset_id))

    def delete(self, asset_id: uuid.UUID) -> None:
        asset = self.assets.get(asset_id)
        require_admin_role(self.ctx.role)
        asset.deleted_at = datetime.now(tz=UTC)
        asset.verification_status = VerificationStatus.REVOKED.value
        self.assets.revoke_grants(asset_id)
        self.session.flush()
        append_audit_log(
            self.session,
            action=AuditAction.ASSET_DELETED.value,
            organization_id=self.ctx.organization_id,
            actor_id=self.ctx.user_id,
            target_type="asset",
            target_id=str(asset_id),
        )

    def _create_challenge(
        self, asset: Asset, request: VerificationRequest
    ) -> tuple[AssetVerification, str | None]:
        if request.target and request.method != VerificationMethod.MANUAL_IP:
            raise ValidationError("target is only accepted for manual_ip verification")
        token, challenge_target = generate_challenge(asset.type, asset.value, request.method.value)
        verification = self.assets.create_verification(
            asset_id=asset.id,
            method=request.method.value,
            token_hash=hash_token(token),
            challenge_target=challenge_target,
            expires_at=datetime.now(tz=UTC)
            + timedelta(minutes=settings.verification_challenge_ttl_minutes),
        )
        # Manual approval needs no published value; only return the raw token for
        # DNS/HTTP challenges where the owner must publish it themselves.
        return verification, None if request.method == VerificationMethod.MANUAL_IP else token

    def start_verification(self, asset_id: uuid.UUID, request: VerificationRequest) -> VerificationIssuedOut:
        asset = self.assets.get(asset_id)
        verification, token = self._create_challenge(asset, request)
        return self._verification_issued(verification, token)

    def verify(
        self, asset_id: uuid.UUID, request: VerificationRequest
    ) -> VerificationOut | VerificationIssuedOut:
        asset = self.assets.get(asset_id)
        verification = self._latest_pending(asset_id, request.method.value)
        token: str | None = None
        if verification is None or verification.expires_at <= datetime.now(tz=UTC):
            verification, token = self._create_challenge(asset, request)

        evidence: dict[str, Any]
        if request.method == VerificationMethod.DNS_TXT:
            if asset.type != AssetType.DOMAIN.value:
                raise ValidationError("DNS verification requires a domain asset")
            challenge_host = verification.challenge_target
            evidence = check_dns_txt(challenge_host, verification.token_hash)
        elif request.method == VerificationMethod.HTTP_WELL_KNOWN:
            if asset.type != AssetType.DOMAIN.value:
                raise ValidationError("HTTP verification requires a domain asset")
            evidence = check_http_well_known(asset.value, verification.token_hash)
        elif request.method == VerificationMethod.MANUAL_IP:
            if asset.type != AssetType.IP.value:
                raise ValidationError("Manual verification requires an IP asset")
            evidence = {
                "status": "pending_admin_review",
                "target": verification.challenge_target,
                "review_required": True,
            }
        else:
            raise ValidationError("Unknown verification method")

        verification.evidence = evidence
        if evidence.get("matched"):
            self._complete_verification(asset, verification, evidence)
            return self._verification_out(verification)
        self.session.flush()
        if token is not None:
            return self._verification_issued(verification, token)
        return self._verification_out(verification)

    def _latest_pending(self, asset_id: uuid.UUID, method: str) -> AssetVerification | None:
        for verification in self.assets.verifications(asset_id, limit=50):
            if (
                verification.method == method
                and verification.status == VerificationStatus.PENDING.value
                and verification.revoked_at is None
                and verification.verified_at is None
            ):
                return verification
        return None

    def _complete_verification(
        self, asset: Asset, verification: AssetVerification, evidence: dict[str, Any]
    ) -> None:
        now = datetime.now(tz=UTC)
        verification.verified_at = now
        verification.status = VerificationStatus.VERIFIED.value
        verification.verified_by = self.ctx.user_id
        verification.evidence = evidence
        asset.verification_status = VerificationStatus.VERIFIED.value
        grant = AuthorizationGrant(
            organization_id=self.ctx.organization_id,
            asset_id=asset.id,
            verification_id=verification.id,
            scope=[asset.value],
            issued_by=self.ctx.user_id,
            expires_at=now + timedelta(days=settings.authorization_grant_ttl_days),
        )
        self.session.add(grant)
        self.session.flush()
        append_audit_log(
            self.session,
            action=AuditAction.ASSET_VERIFIED.value,
            organization_id=self.ctx.organization_id,
            actor_id=self.ctx.user_id,
            target_type="asset_verification",
            target_id=str(verification.id),
            details={"method": verification.method, "grant_id": str(grant.id)},
        )

    def approve_manual_verification(
        self, verification_id: uuid.UUID, *, is_platform_admin: bool, note: str | None = None
    ) -> VerificationOut:
        if not is_platform_admin:
            raise ValidationError("Manual approval requires a platform administrator", code="FORBIDDEN")
        verification = self.session.query(AssetVerification).filter(
            AssetVerification.id == verification_id,
            AssetVerification.organization_id == self.ctx.organization_id,
            AssetVerification.method == VerificationMethod.MANUAL_IP.value,
        ).first()
        if verification is None:
            raise ValidationError("Verification not found")
        if verification.verified_at or verification.revoked_at or verification.expires_at <= datetime.now(tz=UTC):
            raise ValidationError("Verification is no longer pending")
        evidence = {
            "status": "approved_by_platform_admin",
            "reviewer_id": str(self.ctx.user_id),
            "note": (note or "")[:500],
            "timestamp": datetime.now(tz=UTC).isoformat(),
            "matched": True,
        }
        asset = self.assets.get(verification.asset_id)
        self._complete_verification(asset, verification, evidence)
        self.session.flush()
        return self._verification_out(verification)

    def verification_status(self, asset_id: uuid.UUID) -> VerificationStatusOut:
        asset = self.assets.get(asset_id)
        latest = self.assets.latest_verification(asset_id)
        grant = self.assets.active_grant(asset_id)
        return VerificationStatusOut(
            asset_id=asset_id,
            status=VerificationStatus(asset.verification_status),
            latest_verification=self._verification_out(latest) if latest else None,
            authorization_grant=(
                AuthorizationGrantOut.model_validate(grant) if grant is not None else None
            ),
        )

    def verifications(self, asset_id: uuid.UUID) -> list[VerificationOut]:
        self.assets.get(asset_id)
        return [self._verification_out(item) for item in self.assets.verifications(asset_id)]

    def revoke_authorization(self, asset_id: uuid.UUID) -> None:
        asset = self.assets.get(asset_id)
        require_admin_role(self.ctx.role)
        count = self.assets.revoke_grants(asset_id)
        latest = self.assets.latest_verification(asset_id)
        if latest is not None and latest.verified_at is not None:
            latest.revoked_at = datetime.now(tz=UTC)
            latest.status = VerificationStatus.REVOKED.value
        asset.verification_status = VerificationStatus.REVOKED.value
        self.session.flush()
        append_audit_log(
            self.session,
            action=AuditAction.AUTHORIZATION_REVOKED.value,
            organization_id=self.ctx.organization_id,
            actor_id=self.ctx.user_id,
            target_type="asset",
            target_id=str(asset_id),
            details={"grants_revoked": count},
        )
