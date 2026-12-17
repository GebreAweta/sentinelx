"""Ownership challenges are returned once and never persisted in readable form."""

from __future__ import annotations

import pytest
from starlette.testclient import TestClient

from tests.conftest import csrf_headers, register_user

pytestmark = pytest.mark.integration


def _create_asset(client: TestClient, asset_type: str, value: str) -> str:
    response = client.post(
        "/api/v1/assets",
        json={"type": asset_type, "value": value, "labels": {}},
        headers=csrf_headers(client),
    )
    assert response.status_code == 201, response.text
    return str(response.json()["data"]["id"])


def test_challenge_token_is_issued_once_and_never_relisted(
    make_client, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "app.services.assets.check_dns_txt", lambda *_args, **_kwargs: {"matched": False}
    )

    with make_client() as client:
        register_user(client)
        asset_id = _create_asset(client, "domain", "example.com")

        issued = client.post(
            f"/api/v1/assets/{asset_id}/verify",
            json={"method": "dns_txt"},
            headers=csrf_headers(client),
        )
        assert issued.status_code == 200, issued.text
        payload = issued.json()["data"]
        token = payload.get("challenge_token")
        assert isinstance(token, str) and token.startswith("sentinelx-verify-")
        assert payload["challenge_target"] == "sentinelx-verify.example.com"

        # The pending challenge is reused for the next check, so the raw value is
        # deliberately not repeated once it has been handed to the owner.
        recheck = client.post(
            f"/api/v1/assets/{asset_id}/verify",
            json={"method": "dns_txt"},
            headers=csrf_headers(client),
        )
        assert recheck.status_code == 200, recheck.text
        assert "challenge_token" not in recheck.json()["data"]

        status = client.get(f"/api/v1/assets/{asset_id}/verification")
        assert status.status_code == 200, status.text
        assert "challenge_token" not in str(status.json()["data"])

        history = client.get(f"/api/v1/assets/{asset_id}/verifications")
        assert history.status_code == 200, history.text
        for attempt in history.json()["data"]:
            assert "challenge_token" not in attempt
            assert "token_hash" not in attempt
            assert token not in str(attempt)


def test_manual_ip_challenge_does_not_expose_a_token(
    make_client, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "app.services.assets.check_dns_txt", lambda *_args, **_kwargs: {"matched": False}
    )

    with make_client() as client:
        register_user(client)
        asset_id = _create_asset(client, "ip", "192.0.2.10")

        issued = client.post(
            f"/api/v1/assets/{asset_id}/verify",
            json={"method": "manual_ip", "target": "192.0.2.10"},
            headers=csrf_headers(client),
        )
        assert issued.status_code == 200, issued.text
        assert "challenge_token" not in issued.json()["data"]
