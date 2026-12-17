"""CSRF enforcement and strict request validation."""

from __future__ import annotations

import uuid

import pytest

from tests.conftest import csrf_headers, register_user

pytestmark = [pytest.mark.integration, pytest.mark.security]


def test_mutations_require_matching_csrf_token(make_client) -> None:
    with make_client() as client:
        register_user(client)
        payload = {"type": "domain", "value": f"csrf-{uuid.uuid4().hex[:10]}.example.test"}

        missing = client.post("/api/v1/assets", json=payload)
        assert missing.status_code == 403
        assert missing.json()["error"]["code"] == "CSRF_FAILED"

        mismatched = client.post(
            "/api/v1/assets", json=payload, headers={"X-CSRF-Token": "invalid.token"}
        )
        assert mismatched.status_code == 403
        assert mismatched.json()["error"]["code"] == "CSRF_FAILED"

        valid = client.post("/api/v1/assets", json=payload, headers=csrf_headers(client))
        assert valid.status_code == 201


def test_malformed_input_is_rejected_with_field_details(make_client) -> None:
    with make_client() as client:
        register_user(client)

        response = client.post(
            "/api/v1/assets",
            json={
                "type": "domain",
                "value": "",
                "organization_id": str(uuid.uuid4()),
            },
            headers=csrf_headers(client),
        )

        assert response.status_code == 400
        error = response.json()["error"]
        assert error["code"] == "VALIDATION_ERROR"
        assert "value" in error["details"]
        assert "organization_id" in error["details"]


def test_health_sets_csrf_cookie_without_authentication(make_client) -> None:
    with make_client() as client:
        response = client.get("/health")
        assert response.status_code == 200
        assert response.json()["status"] == "ok"
        assert client.cookies.get("csrf")
