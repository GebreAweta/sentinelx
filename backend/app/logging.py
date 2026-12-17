"""Structured JSON logging with request/tenant correlation and redaction."""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from typing import Any

import structlog

from app.config import settings
from app.database import current_org_id, request_id

_REDACTED_KEYS = frozenset(
    {
        "password",
        "password_hash",
        "new_password",
        "token",
        "access_token",
        "refresh_token",
        "authorization",
        "cookie",
        "set_cookie",
        "secret",
        "secret_key",
        "jwt_secret_key",
        "encryption_key",
        "csrf_secret",
        "api_key",
        "ai_api_key",
        "totp",
        "mfa_code",
        "recovery_code",
        "verification_token",
        "challenge",
    }
)


def _redact(value: Any, key: str | None = None) -> Any:
    if key and key.lower().replace("-", "_") in _REDACTED_KEYS:
        return "***REDACTED***"
    if isinstance(value, dict):
        return {k: _redact(v, k) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redact(item) for item in value]
    return value


def add_context(
    logger: logging.Logger, method_name: str, event_dict: dict[str, Any]
) -> dict[str, Any]:
    org = current_org_id()
    rid = request_id()
    if org is not None:
        event_dict["org_id"] = str(org)
    if rid:
        event_dict["request_id"] = rid
    return event_dict


def configure_logging() -> None:
    level = getattr(logging, settings.log_level.upper(), logging.INFO)
    logging.basicConfig(
        level=level,
        format="%(message)s",
        handlers=[logging.StreamHandler()],
        force=True,
    )
    structlog.configure(
        processors=[
            structlog.stdlib.add_log_level,
            structlog.stdlib.add_logger_name,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            add_context,
            structlog.processors.StackInfoRenderer(),
            structlog.processors.format_exc_info,
            structlog.processors.JSONRenderer(default=str),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(level),
        logger_factory=structlog.stdlib.LoggerFactory(),
        cache_logger_on_first_use=True,
    )


def get_logger(name: str) -> Any:
    return structlog.get_logger(name)


class JsonFormatter(logging.Formatter):
    """JSON formatter for stdlib loggers owned by uvicorn/celery."""

    def format(self, record: logging.LogRecord) -> str:
        org = current_org_id()
        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "event": record.getMessage(),
        }
        if org is not None:
            payload["org_id"] = str(org)
        rid = request_id()
        if rid:
            payload["request_id"] = rid
        if record.exc_info and not settings.is_production:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(_redact(payload), default=str)
