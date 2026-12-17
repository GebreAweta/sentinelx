"""Celery applications: API/scan orchestration and isolated scanner dispatch."""

from __future__ import annotations

import os

from celery import Celery

from app.config import settings

# Celery's broker_url and result_backend properties read CELERY_BROKER_URL and
# CELERY_RESULT_BACKEND directly from the process environment, ignoring any
# per-app namespace. Those variables point at the application broker, so they
# must be removed before constructing the two apps; each app then uses the
# broker/backend passed explicitly below. This is what keeps scan dispatch on
# the isolated scanner Redis instead of silently falling back to the app Redis.
os.environ.pop("CELERY_BROKER_URL", None)
os.environ.pop("CELERY_RESULT_BACKEND", None)

celery_app = Celery(
    "sentinelx",
    broker=settings.celery_broker_url,
    backend=settings.celery_result_backend,
    include=["app.workers.tasks"],
)
celery_app.conf.update(
    task_default_queue="api",
    task_track_started=True,
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    task_routes={
        "app.workers.tasks.generate_report": {"queue": "api"},
        "app.workers.tasks.ai_analysis": {"queue": "api"},
        "app.workers.tasks.verify_audit_chain": {"queue": "beat"},
        "app.workers.tasks.poll_scan_results": {"queue": "api"},
        "app.workers.tasks.run_scheduled_scans": {"queue": "beat"},
        "app.workers.tasks.run_monitoring_rules": {"queue": "beat"},
        "app.workers.tasks.expire_reports": {"queue": "beat"},
        "app.workers.tasks.ingest_scan_result": {"queue": "scans"},
    },
    beat_schedule={
        "scheduled-scans-every-minute": {
            "task": "app.workers.tasks.run_scheduled_scans",
            "schedule": 60.0,
        },
        "monitoring-rules-every-minute": {
            "task": "app.workers.tasks.run_monitoring_rules",
            "schedule": 60.0,
        },
        "audit-chain-hourly": {
            "task": "app.workers.tasks.verify_audit_chain",
            "schedule": 3600.0,
        },
        "poll-scan-results-every-5s": {
            "task": "app.workers.tasks.poll_scan_results",
            "schedule": 5.0,
        },
        "expire-reports-daily": {
            "task": "app.workers.tasks.expire_reports",
            "schedule": 86400.0,
        },
    },
    timezone="UTC",
    enable_utc=True,
)

# Separate broker/backend: the scanner zone never shares Redis with the API zone.
dispatch_app = Celery(
    "sentinelx-dispatch",
    broker=settings.scanner_redis_url,
    backend=settings.scanner_result_backend,
    include=["app.workers.tasks"],
)
dispatch_app.conf.update(
    broker_url=settings.scanner_redis_url,
    result_backend=settings.scanner_result_backend,
    task_default_queue="scanner",
    task_track_started=True,
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    result_expires=86400,
    timezone="UTC",
    enable_utc=True,
)

__all__ = ["celery_app", "dispatch_app"]
