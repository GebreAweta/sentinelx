"""``GET /api/v1/integrations`` contract tests."""

from __future__ import annotations

import pytest

from app.config import settings
from tests.conftest import csrf_headers, register_user

pytestmark = pytest.mark.integration

EXPECTED_FIELDS = {"id", "name", "provider", "status", "enabled", "configured", "description"}
ALLOWED_STATUSES = {"configured", "not_configured", "disabled", "unavailable"}


def _by_id(items: list[dict[str, object]]) -> dict[str, dict[str, object]]:
    return {str(item["id"]): item for item in items}


def test_integrations_requires_authentication(make_client) -> None:
    with make_client() as client:
        assert client.get("/api/v1/integrations").status_code == 401


def test_integrations_reports_provider_neutral_status(make_client, monkeypatch) -> None:
    monkeypatch.setattr(settings, "email_provider", "console")
    monkeypatch.setattr(settings, "ai_provider", "none")
    monkeypatch.setattr(settings, "zap_enabled", False)

    with make_client() as client:
        register_user(client)
        response = client.get("/api/v1/integrations")

        assert response.status_code == 200, response.text
        items = response.json()["items"]
        assert {item["id"] for item in items} >= {
            "email",
            "ai-analysis",
            "payments",
            "scanner-gate",
            "zap",
        }
        for item in items:
            assert set(item) == EXPECTED_FIELDS
            assert item["status"] in ALLOWED_STATUSES

        by_id = _by_id(items)
        assert by_id["email"]["provider"] == "console"
        assert by_id["email"]["configured"] is True
        assert by_id["email"]["status"] == "configured"
        assert by_id["ai-analysis"]["status"] == "disabled"
        assert by_id["payments"]["status"] == "not_configured"
        assert by_id["payments"]["configured"] is False
        assert by_id["zap"]["status"] == "disabled"


def test_checkout_fails_explicitly_without_a_payment_provider(make_client) -> None:
    with make_client() as client:
        register_user(client)
        response = client.post(
            "/api/v1/billing/checkout",
            json={
                "plan_code": "starter",
                "success_url": f"{settings.frontend_origin}/billing",
            },
            headers=csrf_headers(client),
        )

        assert response.status_code == 501, response.text
        assert response.json()["error"]["code"] == "NOT_CONFIGURED"


def test_integrations_never_leaks_secrets(make_client, monkeypatch) -> None:
    secret = "integration-secret-do-not-leak"
    secret_hosts = (
        "smtp.internal.invalid",
        "ai.internal.invalid",
        "gate.internal.invalid",
        "egress.internal.invalid",
    )
    monkeypatch.setattr(settings, "email_provider", "smtp")
    monkeypatch.setattr(settings, "smtp_host", secret_hosts[0])
    monkeypatch.setattr(settings, "smtp_username", "svc")
    monkeypatch.setattr(settings, "smtp_password", secret)
    monkeypatch.setattr(settings, "ai_provider", "openai-compatible")
    monkeypatch.setattr(settings, "ai_base_url", "https://ai.internal.invalid/v1")
    monkeypatch.setattr(settings, "ai_api_key", secret)
    monkeypatch.setattr(settings, "ai_allowed_host", secret_hosts[1])
    monkeypatch.setattr(settings, "scanner_gate_url", "http://gate.internal.invalid")
    monkeypatch.setattr(settings, "egress_proxy_url", "http://egress.internal.invalid")
    monkeypatch.setattr(settings, "scanner_service_token", secret)
    monkeypatch.setattr(settings, "zap_enabled", True)

    with make_client() as client:
        register_user(client)
        response = client.get("/api/v1/integrations")

        assert response.status_code == 200, response.text
        body = response.text
        for needle in (secret, *secret_hosts):
            assert needle not in body

        by_id = _by_id(response.json()["items"])
        assert by_id["email"]["status"] == "configured"
        assert by_id["ai-analysis"]["status"] == "configured"
        assert by_id["scanner-gate"]["status"] == "configured"
        assert by_id["zap"]["status"] == "configured"
