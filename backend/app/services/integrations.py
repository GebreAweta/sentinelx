"""Deployment integration status derived only from safe configuration flags."""

from __future__ import annotations

from app.config import settings
from app.schemas.integration import IntegrationOut


def list_integrations() -> list[IntegrationOut]:
    """Report provider-neutral status without exposing URLs, tokens or keys."""

    email_provider = settings.email_provider
    smtp_configured = bool(settings.smtp_host and settings.smtp_username and settings.smtp_password)
    email_configured = email_provider == "console" or smtp_configured

    ai_enabled = settings.ai_provider != "none"
    ai_configured = ai_enabled and bool(
        settings.ai_base_url and settings.ai_api_key and settings.ai_allowed_host
    )
    gate_configured = bool(
        settings.scanner_gate_url and settings.egress_proxy_url and settings.scanner_service_token
    )

    return [
        IntegrationOut(
            id="email",
            name="Email",
            provider=email_provider,
            status="configured" if email_configured else "not_configured",
            enabled=True,
            configured=email_configured,
            description=(
                "Console email transport is active."
                if email_provider == "console"
                else "SMTP delivery is configured."
                if email_configured
                else "SMTP delivery is not configured."
            ),
        ),
        IntegrationOut(
            id="ai-analysis",
            name="AI analysis",
            provider=settings.ai_provider,
            status="disabled" if not ai_enabled else "configured" if ai_configured else "not_configured",
            enabled=ai_enabled,
            configured=ai_configured,
            description=(
                "AI analysis is disabled."
                if not ai_enabled
                else "AI analysis is configured."
                if ai_configured
                else "AI analysis is not configured."
            ),
        ),
        IntegrationOut(
            id="payments",
            name="Payments",
            provider="none",
            status="not_configured",
            enabled=False,
            configured=False,
            description="Billing is not configured for this deployment.",
        ),
        IntegrationOut(
            id="scanner-gate",
            name="Scanner gate",
            provider="scanner-gate",
            status="configured" if gate_configured else "not_configured",
            enabled=gate_configured,
            configured=gate_configured,
            description=(
                "Authorization gate and egress proxy are configured."
                if gate_configured
                else "Authorization gate or egress proxy is not configured."
            ),
        ),
        IntegrationOut(
            id="zap",
            name="ZAP",
            provider="zap",
            status="configured" if settings.zap_enabled else "disabled",
            enabled=settings.zap_enabled,
            configured=settings.zap_enabled,
            description="ZAP scanning is enabled." if settings.zap_enabled else "ZAP scanning is disabled.",
        ),
    ]
