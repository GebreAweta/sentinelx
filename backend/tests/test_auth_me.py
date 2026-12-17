"""``GET /api/v1/auth/me`` contract tests."""

from __future__ import annotations

import pytest

from tests.conftest import register_user

pytestmark = pytest.mark.integration

EXPECTED_FIELDS = {
    "id",
    "email",
    "full_name",
    "role",
    "is_platform_admin",
    "mfa_enabled",
    "created_at",
    "organizations",
}


def test_auth_me_requires_authentication(make_client) -> None:
    with make_client() as client:
        assert client.get("/api/v1/auth/me").status_code == 401


def test_auth_me_returns_safe_current_user(make_client) -> None:
    with make_client() as client:
        user = register_user(client)

        response = client.get("/api/v1/auth/me")

        assert response.status_code == 200, response.text
        data = response.json()["data"]
        assert set(data) == EXPECTED_FIELDS
        assert data["id"] == user["user"]["id"]
        assert data["email"] == user["user"]["email"]
        assert data["full_name"] == user["user"]["full_name"]
        assert data["role"] == "OWNER"
        assert data["is_platform_admin"] is False
        assert data["mfa_enabled"] is False
        assert data["created_at"]
        assert data["organizations"] == [
            {
                "id": user["organization"]["id"],
                "name": user["organization"]["name"],
                "role": "OWNER",
            }
        ]
        assert "password_hash" not in response.text
        assert "password" not in response.text.lower()


def test_auth_me_is_scoped_to_authenticated_organization(make_client) -> None:
    with make_client() as org_a, make_client() as org_b:
        user_a = register_user(org_a)
        user_b = register_user(org_b)

        response_a = org_a.get("/api/v1/auth/me")
        response_b = org_b.get("/api/v1/auth/me")

        assert response_a.status_code == 200
        assert response_b.status_code == 200
        data_a = response_a.json()["data"]
        data_b = response_b.json()["data"]
        assert data_a["id"] == user_a["user"]["id"]
        assert data_b["id"] == user_b["user"]["id"]
        assert [item["id"] for item in data_a["organizations"]] == [user_a["organization"]["id"]]
        assert [item["id"] for item in data_b["organizations"]] == [user_b["organization"]["id"]]
