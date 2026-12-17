"""Liveness and readiness contract tests."""

from __future__ import annotations

import pytest

pytestmark = pytest.mark.integration


def test_health_is_public(make_client) -> None:
    with make_client() as client:
        response = client.get("/health")
        assert response.status_code == 200
        assert response.json()["status"] == "ok"
        assert client.cookies.get("csrf")


def test_ready_reports_all_dependencies(make_client) -> None:
    with make_client() as client:
        response = client.get("/ready")
        assert response.status_code in {200, 503}
        assert response.json()["status"] == ("ready" if response.status_code == 200 else "not_ready")
        checks = response.json()["checks"]
        assert set(checks) >= {"database", "redis", "migrations_current", "celery_broker"}
