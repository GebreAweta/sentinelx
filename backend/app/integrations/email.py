"""Email adapters with explicit console and SMTP implementations."""

from __future__ import annotations

import smtplib
from email.message import EmailMessage
from typing import Protocol

from app.config import settings
from app.errors import NotConfiguredError
from app.logging import get_logger

logger = get_logger(__name__)


class EmailAdapter(Protocol):
    def send(self, *, to: str, subject: str, body: str) -> None: ...


class ConsoleEmailAdapter:
    """Development adapter: records delivery metadata, never the message body."""

    def send(self, *, to: str, subject: str, body: str) -> None:
        logger.info("email_console_delivery", provider="console", subject=subject, recipient_domain=to.rsplit("@", 1)[-1])


class SMTPEmailAdapter:
    def send(self, *, to: str, subject: str, body: str) -> None:
        if not settings.smtp_host or not settings.smtp_username or not settings.smtp_password:
            raise NotConfiguredError("SMTP is not configured", code="EMAIL_NOT_CONFIGURED")
        message = EmailMessage()
        message["From"] = settings.email_from
        message["To"] = to
        message["Subject"] = subject
        message.set_content(body)
        try:
            with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=10) as client:
                client.starttls()
                client.login(settings.smtp_username, settings.smtp_password)
                client.send_message(message)
        except (smtplib.SMTPException, OSError) as exc:
            logger.error("email_delivery_failed", error_type=type(exc).__name__, subject=subject)
            raise NotConfiguredError("Email delivery failed", code="EMAIL_DELIVERY_FAILED") from exc
        logger.info("email_delivered", provider="smtp", subject=subject)


def get_email_adapter() -> EmailAdapter:
    if settings.email_provider == "smtp":
        return SMTPEmailAdapter()
    return ConsoleEmailAdapter()
