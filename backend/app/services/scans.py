"""Scan policy enforcement, dispatch and lifecycle."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import redis
from sqlalchemy.orm import Session

from app.config import settings
from app.errors import AuthorizationError, ConflictError, RateLimitError
from app.integrations.gate import GateClient
from app.models.assets import AuthorizationGrant
from app.models.enums import AuditAction, JobStatus, ScanStatus, VerificationStatus
from app.repositories.assets import AssetRepository
from app.repositories.billing import PlanRepository, SubscriptionRepository
from app.repositories.organizations import OrganizationRepository
from app.repositories.scans import ScanRepository
from app.schemas.scan import ScanCreate, ScanOut, ScanResultOut, ScanResultsOut
from app.security.audit import append_audit_log
from app.security.context import AuthContext
from app.security.rate_limit import enforce_rate_limit

_SORT_FIELDS = {"created_at", "-created_at", "status", "-status"}


class ScanService:
    def __init__(self, session: Session, ctx: AuthContext, gate_client: GateClient | None = None) -> None:
        self.session = session
        self.ctx = ctx
        self.assets = AssetRepository(session, ctx.organization_id)
        self.scans = ScanRepository(session, ctx.organization_id)
        self.subscriptions = SubscriptionRepository(session, ctx.organization_id)
        self.organizations = OrganizationRepository(session, ctx.organization_id)
        self.gate_client = gate_client or GateClient()

    def _require_authorized_asset(self, asset_id: uuid.UUID) -> tuple[Any, AuthorizationGrant]:
        asset = self.assets.get(asset_id)
        latest = self.assets.latest_verification(asset_id)
        if (
            asset.deleted_at is not None
            or asset.verification_status != VerificationStatus.VERIFIED.value
            or latest is None
            or latest.verified_at is None
            or latest.revoked_at is not None
        ):
            raise AuthorizationError(
                "Asset ownership is not verified", code="ASSET_NOT_VERIFIED"
            )
        grant = self.assets.active_grant(asset_id)
        if grant is None or asset.value not in list(grant.scope or []):
            raise AuthorizationError(
                "No active authorization grant covers this target", code="AUTHORIZATION_REQUIRED"
            )
        return asset, grant

    def _effective_limits(self, modules: list[str]) -> dict[str, Any]:
        subscription = self.subscriptions.current()
        plans = PlanRepository(self.session)
        plan = plans.get_by_code(subscription.plan_code) if subscription else plans.get_by_code("free")
        if plan is None:
            raise ConflictError("No plan is assigned", code="NO_PLAN")
        policy = self.organizations.get_or_create_scan_policy(self.ctx.organization_id)
        limits = dict(plan.limits or {})
        limits.update(
            {
                "max_scans_per_day": min(
                    int(limits.get("max_scans_per_day", policy.max_scans_per_day)),
                    policy.max_scans_per_day,
                ),
                "max_concurrent_scans": min(
                    int(limits.get("max_concurrent_scans", policy.max_concurrent_scans)),
                    policy.max_concurrent_scans,
                ),
                "max_duration_seconds": min(
                    int(limits.get("max_duration_seconds", policy.max_duration_seconds)),
                    policy.max_duration_seconds,
                ),
            }
        )
        allowed = set(policy.allowed_modules)
        plan_allowed = plan.limits.get("allowed_modules")
        if plan_allowed:
            allowed &= set(plan_allowed)
        if set(modules) - allowed:
            raise AuthorizationError("Requested module is not permitted by plan or policy", code="MODULE_NOT_ALLOWED")
        limits["allowed_modules"] = sorted(allowed)
        return limits

    def create(self, request: ScanCreate) -> ScanOut:
        try:
            enforce_rate_limit(f"scans:{self.ctx.organization_id}", settings.scan_rate_limit, 60)
        except redis.RedisError as exc:
            raise RateLimitError("Rate limiter unavailable", retry_after=30) from exc
        asset, grant = self._require_authorized_asset(request.asset_id)
        limits = self._effective_limits(request.modules)

        period_start = datetime.now(tz=UTC).replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        used = sum(self.subscriptions.usage(period_start).values())
        max_scans = int(limits.get("max_scans_per_month", limits["max_scans_per_day"] * 30))
        if used >= max_scans:
            raise ConflictError("Plan scan limit reached", code="PLAN_LIMIT_EXCEEDED")
        if self.scans.active_count() >= int(limits["max_concurrent_scans"]):
            raise ConflictError("Concurrent scan limit reached", code="CONCURRENCY_LIMIT_EXCEEDED")
        if request.scheduled_for and request.scheduled_for <= datetime.now(tz=UTC):
            raise ConflictError("scheduled_for must be in the future", code="INVALID_SCHEDULE")

        policy_snapshot = {
            "modules": request.modules,
            "max_duration_seconds": min(
                int(limits["max_duration_seconds"]), settings.scan_max_duration_seconds
            ),
            "http_rate_limit_per_second": settings.scan_http_rate_limit,
            "max_concurrency": min(int(limits["max_concurrent_scans"]), settings.scan_max_concurrency),
            "max_redirects": settings.scan_max_redirects,
            "max_response_bytes": settings.scan_max_response_bytes,
            "max_discovered_assets": settings.scan_max_discovered_assets,
            "ports": [80, 443],
            "nmap_profile": "safe",
            "zap_enabled": settings.zap_enabled,
            "plan_code": getattr(self.subscriptions.current(), "plan_code", "free"),
        }
        scan = self.scans.create(
            asset_id=asset.id,
            requested_by=self.ctx.user_id,
            modules=request.modules,
            policy_snapshot=policy_snapshot,
            scheduled_for=request.scheduled_for,
        )
        self.subscriptions.record_usage(
            organization_id=self.ctx.organization_id,
            metric="scans",
            quantity=1,
            source_id=scan.id,
        )
        append_audit_log(
            self.session,
            action=AuditAction.SCAN_CREATED.value,
            organization_id=self.ctx.organization_id,
            actor_id=self.ctx.user_id,
            target_type="scan",
            target_id=str(scan.id),
            details={"asset_id": str(asset.id), "modules": request.modules},
        )
        self.session.flush()
        if request.scheduled_for is None:
            self.dispatch(scan, asset, grant, policy_snapshot)
        return ScanOut.model_validate(scan)

    def dispatch(self, scan: Any, asset: Any, grant: Any, policy: dict[str, Any]) -> None:
        """Request a gate token and enqueue one job per module."""
        from app.workers.tasks import dispatch_scan_job

        for module in scan.requested_modules:
            job = self.scans.create_job(scan.id, module)
            try:
                authorization = self.gate_client.authorize(
                    job_id=job.id,
                    scan_id=scan.id,
                    organization_id=self.ctx.organization_id,
                    asset_id=asset.id,
                    target_type=asset.type,
                    target_value=asset.value,
                    authorized_scope=[asset.value],
                    modules=[module],
                )
            except Exception:
                job.status = JobStatus.FAILED.value
                job.error = "Authorization gate refused the job"
                scan.status = ScanStatus.FAILED.value
                self.session.flush()
                append_audit_log(
                    self.session,
                    action=AuditAction.SCAN_REJECTED.value,
                    organization_id=self.ctx.organization_id,
                    actor_id=self.ctx.user_id,
                    target_type="scan",
                    target_id=str(scan.id),
                )
                raise
            payload = {
                "job_id": str(job.id),
                "scan_id": str(scan.id),
                "organization_id": str(self.ctx.organization_id),
                "asset_id": str(asset.id),
                "target": {
                    "type": asset.type,
                    "value": asset.value,
                    "authorized_scope": [asset.value],
                },
                "authorization": {
                    "grant_id": str(grant.id),
                    "token": authorization["token"],
                    "expires_at": authorization["expires_at"],
                },
                "policy": policy,
                "deadline": (
                    datetime.now(tz=UTC)
                    + timedelta(seconds=int(policy["max_duration_seconds"]))
                ).isoformat(),
            }
            dispatch_scan_job.apply_async(args=[payload], task_id=str(job.id), queue="scanner")
            job.status = JobStatus.DISPATCHED.value
            job.dispatched_at = datetime.now(tz=UTC)
            self.session.flush()

    def list(
        self, *, page: int, page_size: int, status: str | None = None, asset_id: uuid.UUID | None = None,
        sort: str | None = None,
    ) -> tuple[list[ScanOut], int]:
        if sort and sort not in _SORT_FIELDS:
            from app.errors import ValidationError

            raise ValidationError("Invalid sort field")
        rows, total = self.scans.list(
            offset=(page - 1) * page_size, limit=page_size, status=status, asset_id=asset_id, sort=sort
        )
        return [ScanOut.model_validate(row) for row in rows], total

    def get(self, scan_id: uuid.UUID) -> ScanOut:
        return ScanOut.model_validate(self.scans.get(scan_id))

    def cancel(self, scan_id: uuid.UUID) -> ScanOut:
        scan = self.scans.get(scan_id)
        if scan.status in {ScanStatus.COMPLETED.value, ScanStatus.CANCELLED.value, ScanStatus.FAILED.value}:
            raise ConflictError("Scan cannot be cancelled in its current state", code="SCAN_NOT_CANCELLABLE")
        now = datetime.now(tz=UTC)
        scan.status = ScanStatus.CANCELLED.value
        scan.cancelled_at = now
        for job in self.scans.jobs(scan_id):
            if job.status in {JobStatus.PENDING.value, JobStatus.DISPATCHED.value, JobStatus.RUNNING.value}:
                job.status = JobStatus.CANCELLED.value
                job.finished_at = now
        self.session.flush()
        append_audit_log(
            self.session,
            action=AuditAction.SCAN_CANCELLED.value,
            organization_id=self.ctx.organization_id,
            actor_id=self.ctx.user_id,
            target_type="scan",
            target_id=str(scan_id),
        )
        return ScanOut.model_validate(scan)

    def results(self, scan_id: uuid.UUID) -> ScanResultsOut:
        scan = self.scans.get(scan_id)
        return ScanResultsOut(
            scan_id=scan.id,
            status=scan.status,
            results=[ScanResultOut.model_validate(item) for item in self.scans.results(scan_id)],
        )
