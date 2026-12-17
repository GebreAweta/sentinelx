"""Restricted scanner Celery worker.

Consumes only the dedicated scanner broker/result backend. It has no database
credentials and no internal service access beyond the authorization gate,
egress proxy, and broker configured by the deployment environment.
"""

from __future__ import annotations

import os
from contextlib import suppress
from typing import Any

from celery import Celery

from scanner import config
from scanner.api import execute_scan

_DEFAULT_BROKER = "redis://127.0.0.1:6379/0"

broker_url = os.environ.get(config.BROKER_ENV, _DEFAULT_BROKER)
result_backend = os.environ.get(config.RESULT_BACKEND_ENV, broker_url)

# Celery reads CELERY_BROKER_URL/CELERY_RESULT_BACKEND directly from the
# environment with higher precedence than conf.update(). A shared .env file may
# also contain the *application* broker URLs, so force these to the dedicated
# scanner values before the app is constructed. This keeps the scanner on its
# isolated broker even when other Celery variables are present in the process
# environment.
os.environ["CELERY_BROKER_URL"] = broker_url
os.environ["CELERY_RESULT_BACKEND"] = result_backend

celery_app = Celery(
    "sentinelx_scanner",
    broker=broker_url,
    backend=result_backend,
)
celery_app.conf.update(
    # Celery also reads CELERY_BROKER_URL/CELERY_RESULT_BACKEND from the
    # environment. The scanner must never use the application broker, so the
    # dedicated scanner URLs are applied last and win over those defaults.
    broker_url=broker_url,
    result_backend=result_backend,
    task_default_queue="scanner",
    task_routes={"scanner.execute_scan": {"queue": "scanner"}},
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    task_time_limit=config.HARD_DURATION_SECONDS + 60,
    task_soft_time_limit=config.HARD_DURATION_SECONDS + 30,
    result_expires=3600,
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    timezone="UTC",
    enable_utc=True,
)


@celery_app.task(name="scanner.execute_scan", bind=True)
def execute_scan_task(self: Any, job: dict) -> dict:
    """Run one scan and persist the contract JSON in the result backend."""
    result = execute_scan(job)
    # Celery also writes the return value under the task id; storing under
    # the stable job id makes lookup by API job id deterministic. Result
    # delivery is retried by Celery, so never mask the scan result.
    with suppress(Exception):
        job_id = job.get("job_id") if isinstance(job, dict) else None
        if isinstance(job_id, str) and job_id:
            self.backend.store_result(job_id, result, "SUCCESS")
    return result


def health_ok() -> bool:
    """Liveness check used by the Compose healthcheck (no network calls)."""
    with suppress(Exception):
        return bool(celery_app.conf.broker_url) and bool(celery_app.conf.result_backend)
    return False


if __name__ == "__main__":
    celery_app.worker_main(
        [
            "worker",
            "-Q",
            "scanner",
            "-n",
            "scanner@%h",
            "--concurrency=4",
            "--loglevel=INFO",
        ]
    )
