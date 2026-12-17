"""Celery task wrappers: dispatch, ingestion, reports, AI and maintenance."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select, text

from app.database import session_scope, tenant_context
from app.integrations.gate import GateClient
from app.integrations.storage import get_artifact_store
from app.logging import get_logger
from app.models.assets import Asset, AuthorizationGrant
from app.models.enums import JobStatus, ScanStatus
from app.models.reports import Report
from app.models.scans import Scan, ScanJob, ScanResult
from app.repositories.scans import ScanRepository
from app.schemas.scan import ScanCreate
from app.security.audit import append_audit_log
from app.security.context import AuthContext
from app.services.findings import VulnerabilityIngestionService
from app.services.report_generation import render
from app.services.reports import build_report_payload
from app.workers.celery_app import celery_app, dispatch_app

logger = get_logger(__name__)


@dispatch_app.task(name="scanner.execute_scan", bind=True, queue="scanner")
def dispatch_scan_job(_task: Any, job: dict[str, Any]) -> dict[str, Any]:
    """Enqueue a contract-compatible job on the isolated scanner broker."""
    try:
        from scanner.api import execute_scan
    except ImportError as exc:
        raise RuntimeError("Scanner engine is unavailable in this worker image") from exc
    result = execute_scan(job)
    if not isinstance(result, dict):
        raise RuntimeError("Scanner engine returned an invalid result")
    return result


def _terminal(status: str) -> bool:
    return status in {JobStatus.COMPLETED.value, JobStatus.FAILED.value, JobStatus.CANCELLED.value}


@celery_app.task(name="app.workers.tasks.ingest_scan_result", bind=True, max_retries=3)
def ingest_scan_result(_task: Any, payload: dict[str, Any]) -> dict[str, object]:
    """Persist scanner output and deduplicate findings into vulnerabilities."""
    job_id = uuid.UUID(str(payload["job_id"]))
    organization_id = uuid.UUID(str(payload["organization_id"]))
    scan_id = uuid.UUID(str(payload["scan_id"]))
    status = str(payload.get("status") or "completed")
    with session_scope(organization_id) as session:
        job = session.execute(
            select(ScanJob).where(ScanJob.id == job_id, ScanJob.organization_id == organization_id)
        ).scalar_one_or_none()
        scan = session.execute(
            select(Scan).where(Scan.id == scan_id, Scan.organization_id == organization_id)
        ).scalar_one_or_none()
        if job is None or scan is None:
            return {"ingested": False, "reason": "job_or_scan_missing"}
        if scan.status == ScanStatus.CANCELLED.value:
            job.status = JobStatus.CANCELLED.value
            return {"ingested": False, "reason": "scan_cancelled"}

        created_count = 0
        for module_result in payload.get("module_results") or []:
            if not isinstance(module_result, dict):
                continue
            module = str(module_result.get("module") or job.module)
            result_blob = {
                "status": str(module_result.get("status") or "ok"),
                "data": module_result.get("data") or {},
                "errors": module_result.get("errors") or [],
                "metrics": payload.get("metrics") or {},
            }
            session.add(
                ScanResult(
                    organization_id=organization_id,
                    job_id=job_id,
                    scan_id=scan_id,
                    module=module,
                    result=result_blob,
                )
            )
            ingestion = VulnerabilityIngestionService(session, organization_id)
            for finding in module_result.get("findings") or []:
                if isinstance(finding, dict) and ingestion.ingest_finding(
                    scan_id=scan_id, asset_id=scan.asset_id, finding=finding
                ):
                    created_count += 1

        job.status = (
            JobStatus.COMPLETED.value
            if status == "completed"
            else JobStatus.CANCELLED.value if status == "cancelled" else JobStatus.FAILED.value
        )
        job.finished_at = datetime.now(tz=UTC)
        if job.error and status == "failed":
            job.error = str(payload.get("errors") or job.error)[:500]
        repository = ScanRepository(session, organization_id)
        pending = [item for item in repository.jobs(scan_id) if not _terminal(item.status)]
        if not pending:
            failed = any(
                item.status == JobStatus.FAILED.value for item in repository.jobs(scan_id)
            )
            scan.status = ScanStatus.FAILED.value if failed else (
                ScanStatus.CANCELLED.value if status == "cancelled" else ScanStatus.COMPLETED.value
            )
            scan.finished_at = datetime.now(tz=UTC)
        append_audit_log(
            session,
            action="SCAN_COMPLETED" if status == "completed" else "SCAN_FAILED",
            organization_id=organization_id,
            target_type="scan",
            target_id=str(scan_id),
            details={"job_id": str(job_id), "new_findings": created_count},
        )
        return {"ingested": True, "new_findings": created_count}


@celery_app.task(name="app.workers.tasks.poll_scan_results", bind=True)
def poll_scan_results(_task: Any) -> dict[str, int]:
    """Poll the scanner result backend and ingest completed jobs."""
    ingested = 0
    with session_scope(is_admin=True) as session:
        jobs = list(
            session.execute(
                select(ScanJob).where(
                    ScanJob.status.in_(
                        [JobStatus.PENDING.value, JobStatus.DISPATCHED.value, JobStatus.RUNNING.value]
                    ),
                    ScanJob.created_at >= datetime.now(tz=UTC) - timedelta(hours=24),
                ).limit(50)
            ).scalars().all()
        )
        for job in jobs:
            async_result = dispatch_app.AsyncResult(str(job.id))
            if async_result.state == "SUCCESS":
                result = async_result.result
                if isinstance(result, dict):
                    # The scanner result contract is scan output, not an ingestion
                    # envelope. Add the tenant IDs recorded in our own database so
                    # ingestion never has to trust or guess them from the result.
                    payload = dict(result)
                    payload.setdefault("job_id", str(job.id))
                    payload.setdefault("scan_id", str(job.scan_id))
                    payload.setdefault("organization_id", str(job.organization_id))
                    ingest_scan_result.apply_async(
                        args=[payload], queue="scans", task_id=f"ingest-{job.id}"
                    )
                    ingested += 1
            elif async_result.state == "FAILURE":
                job.status = JobStatus.FAILED.value
                job.error = "Scanner job failed"
                job.finished_at = datetime.now(tz=UTC)
    return {"ingested": ingested}


@celery_app.task(name="app.workers.tasks.generate_report", bind=True, max_retries=3)
def generate_report(_task: Any, report_id: str, organization_id: str) -> dict[str, object]:
    org_id = uuid.UUID(organization_id)
    with session_scope(org_id) as session:
        report = session.execute(
            select(Report).where(Report.id == uuid.UUID(report_id), Report.organization_id == org_id)
        ).scalar_one_or_none()
        if report is None:
            return {"generated": False, "reason": "missing"}
        report.status = "generating"
        session.flush()
        try:
            payload = build_report_payload(session, org_id, report.scan_id)
            content = render(
                report.report_type,
                payload,
                title=report.file_name,
                organization_id=org_id,
            )
            store = get_artifact_store()
            path = store.save(org_id, report.file_name, content)
            report.status = "ready"
            report.artifact_path = path
            report.checksum = store.checksum(content)
        except Exception as exc:
            report.status = "failed"
            report.error = f"{type(exc).__name__}: {str(exc)[:300]}"
            logger.error("report_generation_failed", report_id=report_id, error_type=type(exc).__name__)
        return {"generated": report.status == "ready", "status": report.status}


@celery_app.task(name="app.workers.tasks.ai_analysis", bind=True, max_retries=2)
def ai_analysis(_task: Any, payload: dict[str, Any]) -> dict[str, Any]:
    """Thin AI wrapper; provider logic is owned by ``app.ai``."""
    from app.services.ai import AIService

    org_id = uuid.UUID(str(payload["organization_id"]))
    user_id = uuid.UUID(str(payload["user_id"]))
    ctx = AuthContext(
        user_id=user_id,
        organization_id=org_id,
        role="MEMBER",
        email=str(payload.get("email") or ""),
        token_version=int(payload.get("token_version") or 1),
        jti="worker",
    )
    with session_scope(org_id) as session:
        service = AIService(session, ctx)
        function_name = "remediate" if payload.get("mode") == "remediation" else "analyze"
        return service._call(function_name, payload)


@celery_app.task(name="app.workers.tasks.run_scheduled_scans")
def run_scheduled_scans() -> dict[str, int]:
    now = datetime.now(tz=UTC)
    dispatched = 0
    with session_scope(is_admin=True) as session:
        scans = list(
            session.execute(
                select(Scan).where(
                    Scan.status == ScanStatus.PENDING.value,
                    Scan.scheduled_for.is_not(None),
                    Scan.scheduled_for <= now,
                ).limit(50)
            ).scalars().all()
        )
        for scan in scans:
            with tenant_context(scan.organization_id):
                asset = session.execute(select(Asset).where(Asset.id == scan.asset_id)).scalar_one_or_none()
                grant = session.execute(
                    select(AuthorizationGrant).where(
                        AuthorizationGrant.asset_id == scan.asset_id,
                        AuthorizationGrant.revoked_at.is_(None),
                        AuthorizationGrant.expires_at > now,
                    )
                ).scalars().first()
                if asset is None or grant is None:
                    scan.status = ScanStatus.FAILED.value
                    continue
                ctx = AuthContext(
                    user_id=scan.requested_by or uuid.UUID(int=0),
                    organization_id=scan.organization_id,
                    role="ADMIN",
                    email="",
                    token_version=1,
                    jti="scheduler",
                )
                from app.services.scans import ScanService

                ScanService(session, ctx, GateClient()).dispatch(scan, asset, grant, scan.policy_snapshot)
                scan.status = ScanStatus.DISPATCHED.value
                dispatched += 1
    return {"dispatched": dispatched}


@celery_app.task(name="app.workers.tasks.run_monitoring_rules")
def run_monitoring_rules() -> dict[str, int]:
    now = datetime.now(tz=UTC)
    created = 0
    with session_scope(is_admin=True) as session:
        from croniter import croniter

        from app.models.operations import MonitoringRule

        rules = list(
            session.execute(
                select(MonitoringRule).where(
                    MonitoringRule.enabled.is_(True),
                    MonitoringRule.next_run_at.is_not(None),
                    MonitoringRule.next_run_at <= now,
                ).limit(50)
            ).scalars().all()
        )
        for rule in rules:
            with tenant_context(rule.organization_id):
                if rule.created_by is None:
                    continue
                ctx = AuthContext(
                    user_id=rule.created_by,
                    organization_id=rule.organization_id,
                    role="ADMIN",
                    email="",
                    token_version=1,
                    jti="monitoring",
                )
                from app.services.scans import ScanService

                try:
                    ScanService(session, ctx, GateClient()).create(
                        ScanCreate(asset_id=rule.asset_id, modules=rule.modules)
                    )
                    created += 1
                except Exception:
                    logger.warning("monitoring_scan_failed", rule_id=str(rule.id))
                rule.last_run_at = now
                try:
                    rule.next_run_at = croniter(rule.cron, now).get_next(datetime)
                except Exception:
                    rule.enabled = False
                    rule.next_run_at = None
    return {"created": created}


@celery_app.task(name="app.workers.tasks.verify_audit_chain")
def verify_audit_chain() -> dict[str, bool]:
    with session_scope(is_admin=True) as session:
        valid = bool(session.execute(text("SELECT verify_audit_chain()")).scalar())
        logger.info("audit_chain_verified", valid=valid)
        return {"valid": valid}


@celery_app.task(name="app.workers.tasks.expire_reports")
def expire_reports() -> dict[str, int]:
    removed = 0
    with session_scope(is_admin=True) as session:
        reports = list(
            session.execute(
                select(Report).where(Report.expires_at.is_not(None), Report.expires_at < datetime.now(tz=UTC))
            ).scalars().all()
        )
        store = get_artifact_store()
        for report in reports:
            if report.artifact_path:
                try:
                    store.delete(report.organization_id, report.artifact_path)
                except Exception:
                    logger.warning("artifact_delete_failed", report_id=str(report.id))
            report.deleted_at = datetime.now(tz=UTC)
            report.artifact_path = None
            removed += 1
    return {"removed": removed}


__all__ = ["dispatch_scan_job", "ingest_scan_result", "generate_report", "ai_analysis"]
