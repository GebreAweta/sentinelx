"""Shared authorization checks used by the isolated gate application.

This module intentionally depends only on configuration, models and primitive
services; it never imports ``app.main`` or the API dependency graph.
"""

from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.config import settings
from app.errors import AuthorizationError, ValidationError
from app.models.assets import Asset, AssetVerification, AuthorizationGrant, ScanPolicy
from app.models.billing import Plan, Subscription
from app.models.enums import MODULE_NAMES, ScanStatus, VerificationStatus
from app.models.scans import Scan
from app.schemas.gate import GateAuthorizeRequest
from app.services.verification import normalize_target


def gate_signing_key() -> str:
    return hashlib.sha256(settings.scanner_service_token.encode("utf-8")).hexdigest()


def issue_gate_token(
    *,
    job_id: uuid.UUID,
    scan_id: uuid.UUID,
    organization_id: uuid.UUID,
    asset_id: uuid.UUID,
    target: str,
    expires_at: datetime,
) -> str:
    now = datetime.now(tz=UTC)
    payload = {
        "job_id": str(job_id),
        "scan_id": str(scan_id),
        "org": str(organization_id),
        "asset": str(asset_id),
        "target": target,
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
        "aud": "scanner",
        "iss": "sentinelx-gate",
        "jti": str(uuid.uuid4()),
    }
    return jwt.encode(payload, gate_signing_key(), algorithm="HS256")


def verify_gate_token(token: str) -> dict[str, Any]:
    try:
        return jwt.decode(
            token,
            gate_signing_key(),
            algorithms=["HS256"],
            audience="scanner",
            issuer="sentinelx-gate",
        )
    except jwt.PyJWTError as exc:
        raise AuthorizationError("Invalid scanner authorization token", code="INVALID_GATE_TOKEN") from exc


def authorize_job(session: Session, request: GateAuthorizeRequest) -> dict[str, Any]:
    """Revalidate ownership, grant, scope, expiry and plan/policy limits."""
    if not request.modules or set(request.modules) - set(MODULE_NAMES):
        raise ValidationError("Invalid module set")
    canonical = normalize_target(request.target.type, request.target.value)
    if canonical != request.target.value:
        raise AuthorizationError("Target is not in canonical form", code="TARGET_SCOPE_MISMATCH")
    if list(request.target.authorized_scope) != [canonical]:
        raise AuthorizationError("Target is outside the authorized scope", code="TARGET_SCOPE_MISMATCH")

    asset = session.execute(
        select(Asset).where(
            Asset.id == request.asset_id,
            Asset.organization_id == request.organization_id,
            Asset.deleted_at.is_(None),
            Asset.value == canonical,
            Asset.type == request.target.type,
        )
    ).scalar_one_or_none()
    if asset is None:
        raise AuthorizationError("Asset is not authorized", code="ASSET_NOT_AUTHORIZED")

    now = datetime.now(tz=UTC)
    verification = session.execute(
        select(AssetVerification)
        .where(
            AssetVerification.asset_id == asset.id,
            AssetVerification.organization_id == asset.organization_id,
            AssetVerification.verified_at.is_not(None),
            AssetVerification.revoked_at.is_(None),
            AssetVerification.status == VerificationStatus.VERIFIED.value,
        )
        .order_by(AssetVerification.verified_at.desc())
    ).scalars().first()
    if verification is None:
        raise AuthorizationError("Asset ownership is not verified", code="ASSET_NOT_VERIFIED")

    grant = session.execute(
        select(AuthorizationGrant)
        .where(
            AuthorizationGrant.asset_id == asset.id,
            AuthorizationGrant.organization_id == asset.organization_id,
            AuthorizationGrant.revoked_at.is_(None),
            AuthorizationGrant.expires_at > now,
        )
        .order_by(AuthorizationGrant.expires_at.desc())
    ).scalars().first()
    if grant is None or canonical not in list(grant.scope or []):
        raise AuthorizationError("Authorization grant is missing, revoked or expired", code="AUTHORIZATION_REQUIRED")

    subscription = session.execute(
        select(Subscription).where(
            Subscription.organization_id == asset.organization_id,
            Subscription.status == "active",
        )
    ).scalars().first()
    if subscription is None or (subscription.period_end and subscription.period_end <= now):
        raise AuthorizationError("Subscription is not active", code="SUBSCRIPTION_INACTIVE")
    plan = session.execute(select(Plan).where(Plan.id == subscription.plan_id)).scalar_one_or_none()
    policy = session.execute(
        select(ScanPolicy).where(ScanPolicy.organization_id == asset.organization_id)
    ).scalar_one_or_none()
    if plan is None or policy is None:
        raise AuthorizationError("Plan or scan policy is missing", code="POLICY_MISSING")
    allowed = set(policy.allowed_modules) & set(plan.limits.get("allowed_modules", MODULE_NAMES))
    if set(request.modules) - allowed:
        raise AuthorizationError("Module is not permitted", code="MODULE_NOT_ALLOWED")
    active_scans = int(
        session.scalar(
            select(func.count()).select_from(
                select(Scan)
                .where(
                    Scan.organization_id == asset.organization_id,
                    Scan.status.in_(
                        [ScanStatus.PENDING.value, ScanStatus.DISPATCHED.value, ScanStatus.RUNNING.value]
                    ),
                )
                .subquery()
            )
        )
        or 0
    )
    max_concurrent = min(
        int(plan.limits.get("max_concurrent_scans", policy.max_concurrent_scans)),
        policy.max_concurrent_scans,
    )
    if active_scans > max_concurrent:
        raise AuthorizationError("Concurrent scan limit exceeded", code="LIMIT_EXCEEDED")

    expires_at = min(
        now + timedelta(seconds=settings.scanner_gate_token_ttl_seconds),
        grant.expires_at,
    )
    token = issue_gate_token(
        job_id=request.job_id,
        scan_id=request.scan_id,
        organization_id=asset.organization_id,
        asset_id=asset.id,
        target=canonical,
        expires_at=expires_at,
    )
    return {
        "token": token,
        "job_id": request.job_id,
        "organization_id": asset.organization_id,
        "asset_id": asset.id,
        "target": canonical,
        "expires_at": expires_at,
    }
