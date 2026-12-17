"""Scan authorization gates and subscription limits."""

from __future__ import annotations

import uuid

import pytest

from app.integrations.gate import GateClient
from app.workers.tasks import dispatch_scan_job
from tests.conftest import (
    create_asset,
    csrf_headers,
    record_scan_usage,
    register_user,
    set_plan_limits,
    verify_asset,
)

pytestmark = pytest.mark.integration


def _request_scan(client, asset_id: str, modules: list[str] | None = None):
    return client.post(
        "/api/v1/scans",
        json={"asset_id": asset_id, "modules": modules or ["dns"]},
        headers=csrf_headers(client),
    )


def test_scan_requires_verified_ownership(make_client) -> None:
    with make_client() as client:
        register_user(client)
        asset = create_asset(client)

        response = _request_scan(client, asset["id"])

        assert response.status_code == 403
        assert response.json()["error"]["code"] == "ASSET_NOT_VERIFIED"


def test_scan_rejects_revoked_authorization(make_client) -> None:
    with make_client() as client:
        user = register_user(client)
        asset = create_asset(client)
        verify_asset(
            organization_id=uuid.UUID(user["organization"]["id"]),
            asset_id=uuid.UUID(asset["id"]),
            user_id=uuid.UUID(user["user"]["id"]),
            value=asset["value"],
            revoked=True,
        )

        response = _request_scan(client, asset["id"])

        assert response.status_code == 403
        assert response.json()["error"]["code"] == "AUTHORIZATION_REQUIRED"


def test_monthly_scan_limit_is_enforced(make_client) -> None:
    with make_client() as client:
        user = register_user(client)
        asset = create_asset(client)
        verify_asset(
            organization_id=uuid.UUID(user["organization"]["id"]),
            asset_id=uuid.UUID(asset["id"]),
            user_id=uuid.UUID(user["user"]["id"]),
            value=asset["value"],
        )
        record_scan_usage(uuid.UUID(user["organization"]["id"]), 10)

        response = _request_scan(client, asset["id"])

        assert response.status_code == 409
        assert response.json()["error"]["code"] == "PLAN_LIMIT_EXCEEDED"


def test_asset_limit_is_enforced(make_client) -> None:
    with make_client() as client:
        user = register_user(client)
        set_plan_limits(uuid.UUID(user["organization"]["id"]), max_assets=1)

        first = create_asset(client)
        second = client.post(
            "/api/v1/assets",
            json={"type": "domain", "value": f"second-{uuid.uuid4().hex[:10]}.example.test"},
            headers=csrf_headers(client),
        )

        assert first["id"]
        assert second.status_code == 409
        assert second.json()["error"]["code"] == "PLAN_LIMIT_EXCEEDED"


def test_authorized_scan_is_dispatched(make_client, monkeypatch) -> None:
    dispatched: list[dict[str, object]] = []

    def fake_authorize(self, **kwargs) -> dict[str, object]:
        return {
            "token": "test-gate-token",
            "job_id": str(kwargs["job_id"]),
            "organization_id": str(kwargs["organization_id"]),
            "asset_id": str(kwargs["asset_id"]),
            "target": kwargs["target_value"],
            "expires_at": "2026-01-01T00:00:00Z",
        }

    def fake_apply_async(*, args, task_id, queue) -> None:
        dispatched.append({"args": args, "task_id": task_id, "queue": queue})

    monkeypatch.setattr(GateClient, "authorize", fake_authorize)
    monkeypatch.setattr(dispatch_scan_job, "apply_async", fake_apply_async)

    with make_client() as client:
        user = register_user(client)
        asset = create_asset(client)
        verify_asset(
            organization_id=uuid.UUID(user["organization"]["id"]),
            asset_id=uuid.UUID(asset["id"]),
            user_id=uuid.UUID(user["user"]["id"]),
            value=asset["value"],
        )

        response = _request_scan(client, asset["id"])

        assert response.status_code == 202, response.text
        assert len(dispatched) == 1
        assert dispatched[0]["queue"] == "scanner"
        assert dispatched[0]["task_id"]
