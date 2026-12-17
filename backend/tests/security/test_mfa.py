"""MFA activation and single-use recovery-code enforcement."""

from __future__ import annotations

import uuid

import pyotp
import pytest
from sqlalchemy import select

from app.database import session_scope
from app.models.auth import MfaCredential
from tests.conftest import csrf_headers, ensure_csrf, register_user

pytestmark = [pytest.mark.integration, pytest.mark.security]


def test_mfa_recovery_codes_are_single_use_and_secret_is_encrypted(make_client) -> None:
    email = f"mfa-{uuid.uuid4().hex[:12]}@example.com"
    password = "Mfa-Harness-Passw0rd!"

    with make_client() as client:
        user = register_user(client, email=email, password=password)
        organization_id = uuid.UUID(user["organization"]["id"])
        user_id = uuid.UUID(user["user"]["id"])

        setup = client.post("/api/v1/auth/mfa/setup", headers=csrf_headers(client))
        assert setup.status_code == 200, setup.text
        secret = setup.json()["data"]["secret"]
        assert secret

        with session_scope(organization_id) as session:
            credential = session.execute(
                select(MfaCredential).where(MfaCredential.user_id == user_id)
            ).scalar_one()
            assert credential.secret_encrypted != secret
            assert secret not in credential.secret_encrypted

        wrong = client.post(
            "/api/v1/auth/mfa/activate",
            json={"code": "000000"},
            headers=csrf_headers(client),
        )
        assert wrong.status_code in (401, 403, 422), wrong.text

        activation = client.post(
            "/api/v1/auth/mfa/activate",
            json={"code": pyotp.TOTP(secret).now()},
            headers=csrf_headers(client),
        )
        assert activation.status_code == 200, activation.text
        recovery_codes = activation.json()["data"]["recovery_codes"]
        assert len(recovery_codes) == 8
        recovery_code = recovery_codes[0]

        client.cookies.clear()
        ensure_csrf(client)
        rejected = client.post(
            "/api/v1/auth/login",
            json={"email": email, "password": password, "mfa_code": "000000"},
            headers=csrf_headers(client),
        )
        assert rejected.status_code in (401, 403), rejected.text

        client.cookies.clear()
        ensure_csrf(client)
        accepted = client.post(
            "/api/v1/auth/login",
            json={"email": email, "password": password, "mfa_code": recovery_code.lower()},
            headers=csrf_headers(client),
        )
        assert accepted.status_code == 200, accepted.text

        client.cookies.clear()
        ensure_csrf(client)
        replayed = client.post(
            "/api/v1/auth/login",
            json={"email": email, "password": password, "mfa_code": recovery_code},
            headers=csrf_headers(client),
        )
        assert replayed.status_code in (401, 403), replayed.text
