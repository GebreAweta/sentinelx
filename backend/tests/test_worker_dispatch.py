"""Celery dispatch task registration contract."""

from __future__ import annotations

from app.workers.tasks import dispatch_scan_job


def test_dispatch_task_name_matches_scanner_worker() -> None:
    """The published message task name must match `scanner.execute_scan`."""
    assert dispatch_scan_job.name == "scanner.execute_scan"
    assert dispatch_scan_job.__name__ == "dispatch_scan_job"
