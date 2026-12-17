"""Isolated authorization gate contract tests."""

from __future__ import annotations

import uuid

import pytest
from starlette.testclient import TestClient

from app.config import settings
from app.gate import app as gate_app
from app.services.gate_authorization import verify_gate_token
from tests.conftest import create_asset, register_user, verify_asset

pytestmark = pytest.mark.integration


@pytest.fixture
def gate_client() -> TestClient:
    with TestClient(app=gate_app, base_url="http://gate.test") as client:
        yield client


def _authorize(
    client: TestClient,
    *,
    organization_id: str,
    asset_id: str,
    value: str,
    scan_id: str | None = None,
    token: str | None = None,
):
    return client.post(
        "/internal/authorize",
        headers={"X-Scanner-Service-Token": token or settings.scanner_service_token},
        json={
            "job_id": str(uuid.uuid4()),
            "scan_id": scan_id or str(uuid.uuid4()),
            "organization_id": organization_id,
            "asset_id": asset_id,
            "target": {
                "type": "domain",
                "value": value,
                "authorized_scope": [value],
            },
            "modules": ["dns"],
        },
    )


def test_gate_rejects_invalid_service_token(make_client, gate_client) -> None:
    with make_client() as client:
        register_user(client)
        response = _authorize(gate_client, organization_id=str(uuid.uuid4()), asset_id=str(uuid.uuid4()), value="x.example.test", token="wrong")

        assert response.status_code == 401
        assert response.json()["error"]["code"] == "INVALID_SERVICE_TOKEN"


def test_gate_issues_job_bound_token(make_client, gate_client) -> None:
    with make_client() as client:
        user = register_user(client)
        asset = create_asset(client)
        verify_asset(
            organization_id=uuid.UUID(user["organization"]["id"]),
            asset_id=uuid.UUID(asset["id"]),
            user_id=uuid.UUID(user["user"]["id"]),
            value=asset["value"],
        )

        scan_id = str(uuid.uuid4())
        response = _authorize(
            gate_client,
            organization_id=user["organization"]["id"],
            asset_id=asset["id"],
            value=asset["value"],
            scan_id=scan_id,
        )

        assert response.status_code == 200, response.text
        data = response.json()
        claims = verify_gate_token(data["token"])
        assert claims["scan_id"] == scan_id
        assert claims["org"] == user["organization"]["id"]
        assert claims["asset"] == asset["id"]
        assert claims["target"] == asset["value"]
        assert claims["aud"] == "scanner"


def test_gate_rejects_revoked_grant(make_client, gate_client) -> None:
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

        response = _authorize(
            gate_client,
            organization_id=user["organization"]["id"],
            asset_id=asset["id"],
            value=asset["value"],
        )

        assert response.status_code == 403
        assert response.json()["error"]["code"] == "AUTHORIZATION_REQUIRED"


def test_gate_rejects_cross_organization_asset(make_client, gate_client) -> None:
    with make_client() as owner_client, make_client() as attacker_client:
        owner = register_user(owner_client)
        register_user(attacker_client)
        asset = create_asset(owner_client)
        verify_asset(
            organization_id=uuid.UUID(owner["organization"]["id"]),
            asset_id=uuid.UUID(asset["id"]),
            user_id=uuid.UUID(owner["user"]["id"]),
            value=asset["value"],
        )
        attacker_org = register_user(attacker_client)["organization"]["id"]

        response = _authorize(
            gate_client,
            organization_id=attacker_org,
            asset_id=asset["id"],
            value=asset["value"],
        )

        assert response.status_code == 403
        assert response.json()["error"]["code"] == "ASSET_NOT_AUTHORIZED"
