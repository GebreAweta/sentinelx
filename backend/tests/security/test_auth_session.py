"""Access-token and refresh-token security regressions."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import jwt
import pytest

from app.config import settings
from tests.conftest import csrf_headers, register_user, revoke_access, set_access_cookie

pytestmark = [pytest.mark.integration, pytest.mark.security]


def test_expired_access_token_is_rejected(make_client) -> None:
    with make_client() as client:
        now = datetime.now(tz=UTC)
        token = jwt.encode(
            {
                "sub": str(uuid.uuid4()),
                "org": str(uuid.uuid4()),
                "ver": 1,
                "jti": str(uuid.uuid4()),
                "typ": "access",
                "iss": "sentinelx",
                "iat": int((now - timedelta(minutes=5)).timestamp()),
                "nbf": int((now - timedelta(minutes=5)).timestamp()),
                "exp": int((now - timedelta(minutes=1)).timestamp()),
            },
            settings.jwt_secret_key,
            algorithm="HS256",
        )
        set_access_cookie(client, token)

        response = client.get("/api/v1/organizations")

        assert response.status_code == 401
        assert response.json()["error"]["code"] == "INVALID_TOKEN"


def test_revoked_token_version_is_rejected(make_client) -> None:
    with make_client() as client:
        user = register_user(client)
        revoke_access(uuid.UUID(user["user"]["id"]))

        response = client.get("/api/v1/organizations")

        assert response.status_code == 401
        assert response.json()["error"]["code"] == "SESSION_REVOKED"


def test_refresh_reuse_revokes_the_session(make_client) -> None:
    with make_client() as client:
        register_user(client)
        old_refresh = client.cookies.get("refresh")
        assert old_refresh

        rotated = client.post("/api/v1/auth/refresh", headers=csrf_headers(client))
        assert rotated.status_code == 200, rotated.text

        client.cookies.set("refresh", old_refresh)
        reused = client.post("/api/v1/auth/refresh", headers=csrf_headers(client))

        assert reused.status_code == 401
        assert reused.json()["error"]["code"] == "REFRESH_REUSE_DETECTED"
