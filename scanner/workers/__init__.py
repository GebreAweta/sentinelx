"""Restricted Celery worker for scanner jobs."""

from scanner.workers.worker import celery_app, execute_scan_task, health_ok

__all__ = ["celery_app", "execute_scan_task", "health_ok"]
